use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaintenanceSnapshot {
    pub ran_at: u64,
    pub ok: bool,
    pub changed: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskUsageSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_file_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeCounters {
    pub uptime_secs: u64,
    pub rate_limited_requests: u64,
    pub admin_auth_failures: u64,
    pub mail_failures: u64,
    pub lock_conflicts: u64,
}

pub struct RuntimeMetrics {
    started_at: u64,
    rate_limited_requests: AtomicU64,
    admin_auth_failures: AtomicU64,
    mail_failures: AtomicU64,
    lock_conflicts: AtomicU64,
    last_maintenance: Mutex<Option<MaintenanceSnapshot>>,
}

impl RuntimeMetrics {
    pub fn new(started_at: u64) -> Self {
        Self {
            started_at,
            rate_limited_requests: AtomicU64::new(0),
            admin_auth_failures: AtomicU64::new(0),
            mail_failures: AtomicU64::new(0),
            lock_conflicts: AtomicU64::new(0),
            last_maintenance: Mutex::new(None),
        }
    }

    pub fn inc_rate_limited(&self) {
        self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_admin_auth_failure(&self) {
        self.admin_auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_mail_failure(&self) {
        self.mail_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_lock_conflict(&self) {
        self.lock_conflicts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_maintenance(&self, snapshot: MaintenanceSnapshot) {
        *self.last_maintenance.lock() = Some(snapshot);
    }

    pub fn last_maintenance(&self) -> Option<MaintenanceSnapshot> {
        self.last_maintenance.lock().clone()
    }

    pub fn counters(&self, now_secs: u64) -> RuntimeCounters {
        RuntimeCounters {
            uptime_secs: now_secs.saturating_sub(self.started_at),
            rate_limited_requests: self.rate_limited_requests.load(Ordering::Relaxed),
            admin_auth_failures: self.admin_auth_failures.load(Ordering::Relaxed),
            mail_failures: self.mail_failures.load(Ordering::Relaxed),
            lock_conflicts: self.lock_conflicts.load(Ordering::Relaxed),
        }
    }
}

/// Probes the on-disk size of the `redb` file (`std::fs::metadata`) and best-effort
/// host filesystem capacity (`df -kP`) without requiring `unsafe` syscalls.
pub fn probe_db_and_disk_bytes(db_path: &Path) -> DiskUsageSnapshot {
    let db_file_bytes = std::fs::metadata(db_path).ok().map(|m| m.len());
    let (disk_free_bytes, disk_total_bytes) = probe_disk_space_df(db_path);
    DiskUsageSnapshot {
        db_file_bytes,
        disk_free_bytes,
        disk_total_bytes,
    }
}

#[cfg(unix)]
fn probe_disk_space_df(db_path: &Path) -> (Option<u64>, Option<u64>) {
    let target = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && p.exists())
        .or_else(|| db_path.exists().then_some(db_path));
    let Some(target_path) = target else {
        return (None, None);
    };
    let Ok(output) = std::process::Command::new("df")
        .arg("-kP")
        .arg("--")
        .arg(target_path)
        .output()
    else {
        return (None, None);
    };
    if !output.status.success() {
        return (None, None);
    }
    let text = match std::str::from_utf8(&output.stdout) {
        Ok(s) => s,
        Err(_) => return (None, None),
    };
    parse_df_kp_output(text)
}

#[cfg(not(unix))]
fn probe_disk_space_df(_db_path: &Path) -> (Option<u64>, Option<u64>) {
    (None, None)
}

/// Parses POSIX `df -kP` output (header + filesystem line).
/// Columns: Filesystem, 1024-blocks, Used, Available, Capacity, Mounted on.
pub fn parse_df_kp_output(text: &str) -> (Option<u64>, Option<u64>) {
    let Some(line) = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .nth_back(0)
    else {
        return (None, None);
    };
    if line.starts_with("Filesystem") {
        return (None, None);
    }
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 6 {
        return (None, None);
    }
    let total = cols[1].parse::<u64>().ok().map(|k| k.saturating_mul(1024));
    let avail = cols[3].parse::<u64>().ok().map(|k| k.saturating_mul(1024));
    (avail, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_df_kp_output_extracts_avail_and_total_bytes() {
        let sample = "\
Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/sda1        104857600 20971520  83886080      20% /
";
        let (free, total) = parse_df_kp_output(sample);
        assert_eq!(free, Some(83_886_080 * 1024));
        assert_eq!(total, Some(104_857_600 * 1024));
    }

    #[test]
    fn parse_df_kp_output_rejects_header_only_or_truncated() {
        assert_eq!(
            parse_df_kp_output("Filesystem 1024-blocks Used Available Capacity Mounted on\n"),
            (None, None)
        );
        assert_eq!(parse_df_kp_output("broken line"), (None, None));
    }

    #[test]
    fn runtime_metrics_counters_and_maintenance_snapshot() {
        let m = RuntimeMetrics::new(1_000);
        m.inc_rate_limited();
        m.inc_rate_limited();
        m.inc_admin_auth_failure();
        m.inc_mail_failure();
        m.inc_lock_conflict();
        let c = m.counters(1_125);
        assert_eq!(c.uptime_secs, 125);
        assert_eq!(c.rate_limited_requests, 2);
        assert_eq!(c.admin_auth_failures, 1);
        assert_eq!(c.mail_failures, 1);
        assert_eq!(c.lock_conflicts, 1);
        assert!(m.last_maintenance().is_none());
        m.record_maintenance(MaintenanceSnapshot {
            ran_at: 1_100,
            ok: true,
            changed: false,
            summary: "idle".to_string(),
            error: None,
        });
        assert_eq!(m.last_maintenance().unwrap().ran_at, 1_100);
    }
}
