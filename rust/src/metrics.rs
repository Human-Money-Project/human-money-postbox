use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

const MAX_SECURITY_EVENTS: usize = 30;
const SECURITY_EVENT_COALESCE_SECS: u64 = 60;
const ACTIVITY_CAT_COUNT: usize = 8;
const ACTIVITY_RING_HOURS: usize = 168;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEventKind {
    RegSubnetLimit,
    IpRateLimit,
    AdminAuthFail,
    RegLimitReset,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityEvent {
    pub first_ts: u64,
    pub last_ts: u64,
    pub kind: SecurityEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityCategory {
    Lock = 0,
    Post = 1,
    Card = 2,
    Backup = 3,
    Wot = 4,
    Media = 5,
    Seal = 6,
    Register = 7,
}

impl ActivityCategory {
    pub const ALL: [Self; ACTIVITY_CAT_COUNT] = [
        Self::Lock,
        Self::Post,
        Self::Card,
        Self::Backup,
        Self::Wot,
        Self::Media,
        Self::Seal,
        Self::Register,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::Post => "post",
            Self::Card => "card",
            Self::Backup => "backup",
            Self::Wot => "wot",
            Self::Media => "media",
            Self::Seal => "seal",
            Self::Register => "register",
        }
    }
}

pub fn activity_category_from_channel(channel: &str) -> Option<ActivityCategory> {
    match channel.trim() {
        "card" | "card_delta" => Some(ActivityCategory::Card),
        "backup" | "backup_delta" => Some(ActivityCategory::Backup),
        "wot" => Some(ActivityCategory::Wot),
        "post" => Some(ActivityCategory::Post),
        "media" => Some(ActivityCategory::Media),
        "seal" => Some(ActivityCategory::Seal),
        "lock" => Some(ActivityCategory::Lock),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActivityRow {
    pub key: String,
    pub last_24h: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_avg_7d: Option<f64>,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ActivitySnapshot {
    pub uptime_secs: u64,
    pub total: ActivityRow,
    pub categories: Vec<ActivityRow>,
}

#[derive(Debug, Clone, Copy)]
struct HourBucket {
    hour_epoch: u64,
    counts: [u64; ACTIVITY_CAT_COUNT],
}

impl HourBucket {
    const EMPTY: Self = Self {
        hour_epoch: 0,
        counts: [0; ACTIVITY_CAT_COUNT],
    };
}

struct ActivityTracker {
    buckets: [HourBucket; ACTIVITY_RING_HOURS],
    totals: [u64; ACTIVITY_CAT_COUNT],
}

impl ActivityTracker {
    fn new() -> Self {
        Self {
            buckets: [HourBucket::EMPTY; ACTIVITY_RING_HOURS],
            totals: [0; ACTIVITY_CAT_COUNT],
        }
    }

    fn record_at(&mut self, cat: ActivityCategory, now_secs: u64) {
        let cat_idx = cat as usize;
        self.totals[cat_idx] = self.totals[cat_idx].saturating_add(1);
        let hour = now_secs / 3600;
        if hour == 0 {
            return;
        }
        let idx = (hour as usize) % ACTIVITY_RING_HOURS;
        if self.buckets[idx].hour_epoch != hour {
            self.buckets[idx] = HourBucket {
                hour_epoch: hour,
                counts: [0; ACTIVITY_CAT_COUNT],
            };
        }
        self.buckets[idx].counts[cat_idx] = self.buckets[idx].counts[cat_idx].saturating_add(1);
    }

    fn snapshot_at(&self, now_secs: u64, uptime_secs: u64) -> ActivitySnapshot {
        let current_hour = now_secs / 3600;
        let mut last_24h = [0u64; ACTIVITY_CAT_COUNT];
        let mut last_7d = [0u64; ACTIVITY_CAT_COUNT];

        for bucket in &self.buckets {
            if bucket.hour_epoch == 0 || bucket.hour_epoch > current_hour {
                continue;
            }
            let age_hours = current_hour - bucket.hour_epoch;
            if age_hours < 24 {
                for (i, c) in bucket.counts.iter().enumerate() {
                    last_24h[i] = last_24h[i].saturating_add(*c);
                }
            }
            if age_hours < ACTIVITY_RING_HOURS as u64 {
                for (i, c) in bucket.counts.iter().enumerate() {
                    last_7d[i] = last_7d[i].saturating_add(*c);
                }
            }
        }

        let daily_avg = |count_7d: u64| -> Option<f64> {
            if uptime_secs < 86_400 {
                return None;
            }
            let days = (uptime_secs as f64 / 86_400.0).min(7.0);
            Some(((count_7d as f64 / days) * 10.0).round() / 10.0)
        };

        let mut total_24h = 0u64;
        let mut total_7d = 0u64;
        let mut total_all = 0u64;
        let categories = ActivityCategory::ALL
            .iter()
            .map(|cat| {
                let i = *cat as usize;
                total_24h = total_24h.saturating_add(last_24h[i]);
                total_7d = total_7d.saturating_add(last_7d[i]);
                total_all = total_all.saturating_add(self.totals[i]);
                ActivityRow {
                    key: cat.key().to_string(),
                    last_24h: last_24h[i],
                    daily_avg_7d: daily_avg(last_7d[i]),
                    total: self.totals[i],
                }
            })
            .collect();

        ActivitySnapshot {
            uptime_secs,
            total: ActivityRow {
                key: "total".to_string(),
                last_24h: total_24h,
                daily_avg_7d: daily_avg(total_7d),
                total: total_all,
            },
            categories,
        }
    }
}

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
    pub registration_limit_hits: u64,
    pub admin_auth_failures: u64,
    pub mail_failures: u64,
    pub lock_conflicts: u64,
}

pub struct RuntimeMetrics {
    started_at: u64,
    rate_limited_requests: AtomicU64,
    registration_limit_hits: AtomicU64,
    admin_auth_failures: AtomicU64,
    mail_failures: AtomicU64,
    lock_conflicts: AtomicU64,
    last_maintenance: Mutex<Option<MaintenanceSnapshot>>,
    security_events: Mutex<VecDeque<SecurityEvent>>,
    activity: Mutex<ActivityTracker>,
}

impl RuntimeMetrics {
    pub fn new(started_at: u64) -> Self {
        Self {
            started_at,
            rate_limited_requests: AtomicU64::new(0),
            registration_limit_hits: AtomicU64::new(0),
            admin_auth_failures: AtomicU64::new(0),
            mail_failures: AtomicU64::new(0),
            lock_conflicts: AtomicU64::new(0),
            last_maintenance: Mutex::new(None),
            security_events: Mutex::new(VecDeque::new()),
            activity: Mutex::new(ActivityTracker::new()),
        }
    }

    pub fn inc_rate_limited(&self) {
        self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_registration_limit_hit(&self) {
        self.registration_limit_hits.fetch_add(1, Ordering::Relaxed);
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

    /// Records a strictly Zero-PII security/limit event. Accepting only `&'static str`
    /// prevents dynamic user identifiers (IPs, emails, pubkeys) from entering the RAM log.
    pub fn record_security_event(&self, kind: SecurityEventKind, detail: Option<&'static str>) {
        self.record_security_event_at(crate::crypto::unix_now(), kind, detail);
    }

    pub fn record_security_event_at(
        &self,
        now_secs: u64,
        kind: SecurityEventKind,
        detail: Option<&'static str>,
    ) {
        let mut guard = self.security_events.lock();
        if let Some(front) = guard.front_mut() {
            if front.kind == kind
                && front.detail.as_deref() == detail
                && now_secs >= front.first_ts
                && now_secs.saturating_sub(front.last_ts) <= SECURITY_EVENT_COALESCE_SECS
            {
                front.count = front.count.saturating_add(1);
                front.last_ts = front.last_ts.max(now_secs);
                return;
            }
        }
        guard.push_front(SecurityEvent {
            first_ts: now_secs,
            last_ts: now_secs,
            kind,
            detail: detail.map(str::to_string),
            count: 1,
        });
        while guard.len() > MAX_SECURITY_EVENTS {
            guard.pop_back();
        }
    }

    pub fn recent_security_events(&self) -> Vec<SecurityEvent> {
        self.security_events.lock().iter().cloned().collect()
    }

    pub fn record_activity(&self, cat: ActivityCategory) {
        self.record_activity_at(cat, crate::crypto::unix_now());
    }

    pub fn record_activity_at(&self, cat: ActivityCategory, now_secs: u64) {
        self.activity.lock().record_at(cat, now_secs);
    }

    pub fn activity_snapshot(&self, now_secs: u64) -> ActivitySnapshot {
        let uptime_secs = now_secs.saturating_sub(self.started_at);
        self.activity.lock().snapshot_at(now_secs, uptime_secs)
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
            registration_limit_hits: self.registration_limit_hits.load(Ordering::Relaxed),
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

    #[test]
    fn security_event_log_coalesces_within_60s_and_caps_at_30() {
        let m = RuntimeMetrics::new(1_000);
        m.record_security_event_at(1_000, SecurityEventKind::RegSubnetLimit, Some("pow"));
        m.record_security_event_at(1_020, SecurityEventKind::RegSubnetLimit, Some("pow"));
        m.record_security_event_at(1_060, SecurityEventKind::RegSubnetLimit, Some("pow"));
        // 61s after last_ts starts a new entry
        m.record_security_event_at(1_121, SecurityEventKind::RegSubnetLimit, Some("pow"));
        // Different gate starts a new entry
        m.record_security_event_at(1_122, SecurityEventKind::RegSubnetLimit, Some("email"));
        // Different kind starts a new entry
        m.record_security_event_at(1_123, SecurityEventKind::IpRateLimit, None);

        let events = m.recent_security_events();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].kind, SecurityEventKind::IpRateLimit);
        assert_eq!(events[1].detail.as_deref(), Some("email"));
        assert_eq!(events[2].count, 1);
        assert_eq!(events[3].count, 3);
        assert_eq!(events[3].first_ts, 1_000);
        assert_eq!(events[3].last_ts, 1_060);

        // Verify fixed ring cap of 30 entries
        for i in 0..40u64 {
            let kind = if i % 2 == 0 {
                SecurityEventKind::IpRateLimit
            } else {
                SecurityEventKind::AdminAuthFail
            };
            m.record_security_event_at(2_000 + i * 10, kind, None);
        }
        assert_eq!(m.recent_security_events().len(), MAX_SECURITY_EVENTS);
    }

    #[test]
    fn activity_tracker_windows_averages_eviction_and_clock_rollback() {
        let base = 1_700_000_400u64; // aligned away from 0
        let m = RuntimeMetrics::new(base);

        // Early events at t=base
        m.record_activity_at(ActivityCategory::Lock, base);
        m.record_activity_at(ActivityCategory::Lock, base + 10);
        m.record_activity_at(ActivityCategory::Card, base + 20);

        // Uptime < 24h => daily_avg_7d is None
        let snap_early = m.activity_snapshot(base + 3_600);
        assert_eq!(snap_early.total.last_24h, 3);
        assert_eq!(snap_early.total.total, 3);
        assert_eq!(snap_early.total.daily_avg_7d, None);

        // At 48h: add 1 event in current hour; earlier 3 drop out of 24h window but stay in 7d
        let t_48h = base + 48 * 3_600;
        m.record_activity_at(ActivityCategory::Post, t_48h);
        let snap_48h = m.activity_snapshot(t_48h);
        assert_eq!(snap_48h.total.last_24h, 1);
        assert_eq!(snap_48h.total.total, 4);
        assert_eq!(snap_48h.total.daily_avg_7d, Some(2.0));

        // Backwards NTP clock jump ignores future bucket hours without panic/underflow
        let snap_back = m.activity_snapshot(base + 12 * 3_600);
        assert_eq!(snap_back.total.last_24h, 3);
        assert_eq!(snap_back.total.total, 4);

        // After 168h, old buckets at t=base are outside the 7d window and evicted on reuse
        let t_8d = base + 192 * 3_600;
        m.record_activity_at(ActivityCategory::Media, t_8d);
        let snap_8d = m.activity_snapshot(t_8d);
        assert_eq!(snap_8d.total.last_24h, 1);
        assert_eq!(snap_8d.total.total, 5);
        // 1 event from t_48h (144h ago) + 1 from t_8d => 2 / 7.0 ~= 0.3
        assert_eq!(snap_8d.total.daily_avg_7d, Some(0.3));
        let lock_row = snap_8d
            .categories
            .iter()
            .find(|r| r.key == "lock")
            .unwrap();
        assert_eq!(lock_row.last_24h, 0);
        assert_eq!(lock_row.daily_avg_7d, Some(0.0));
        assert_eq!(lock_row.total, 2);
    }

    #[test]
    fn activity_category_maps_delta_channels_and_rejects_unknown() {
        assert_eq!(
            activity_category_from_channel("card_delta"),
            Some(ActivityCategory::Card)
        );
        assert_eq!(
            activity_category_from_channel("backup_delta"),
            Some(ActivityCategory::Backup)
        );
        assert_eq!(
            activity_category_from_channel("post"),
            Some(ActivityCategory::Post)
        );
        assert_eq!(
            activity_category_from_channel("lock"),
            Some(ActivityCategory::Lock)
        );
        assert_eq!(activity_category_from_channel("unknown"), None);
    }
}
