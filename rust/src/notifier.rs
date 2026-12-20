use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls;
use tracing::{info, warn};
use url::Url;

use crate::config::{Config, NotificationsConfig};
use crate::crypto::unix_now;
use crate::db::{AdminStatusResponse, NotificationState, NotificationSummary, RustOpsStats};
use crate::mailer::build_tls_connector;
use crate::state::AppState;

const WEBHOOK_IO_TIMEOUT: Duration = Duration::from_secs(10);
const WEBHOOK_MAX_RESP_BYTES: usize = 4096;
const FAILURE_BACKOFF_SECS: u64 = 6 * 3600;
const DISCORD_MAX_CHARS: usize = 1950;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationKind {
    Alert { key: String, critical: bool },
    Report { period: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingNotification {
    pub kind: NotificationKind,
    pub subject: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationOutcome {
    pub notifications: Vec<PendingNotification>,
    pub state_changed: bool,
}

/// Validates a webhook URL: rejects control/whitespace chars, non-URL strings,
/// credentials, fragments, and plain `http://` unless targeting loopback.
pub fn validate_webhook_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("webhook_url is empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("webhook_url must not contain whitespace or control characters".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|_| "webhook_url is not a valid URL".to_string())?;
    if !parsed.has_host()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(
            "webhook_url must include a host and must not contain credentials or fragment"
                .to_string(),
        );
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            if is_loopback_host(parsed.host_str().unwrap_or("")) {
                Ok(parsed)
            } else {
                Err("webhook_url must use https:// (plain http:// is only allowed for localhost/127.0.0.1/::1)".to_string())
            }
        }
        _ => Err("webhook_url scheme must be https (or http for loopback)".to_string()),
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "::1"
}

pub fn webhook_host_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match Url::parse(trimmed) {
        Ok(u) => u.host_str().unwrap_or("").to_string(),
        Err(_) => "invalid".to_string(),
    }
}

pub fn build_notification_summary(
    cfg: &NotificationsConfig,
    state: &NotificationState,
) -> NotificationSummary {
    NotificationSummary {
        enabled: cfg.enabled,
        language: cfg.language.clone(),
        email_configured: !cfg.admin_email.trim().is_empty(),
        admin_email: cfg.admin_email.trim().to_string(),
        webhook_configured: !cfg.webhook_url.trim().is_empty(),
        webhook_host: webhook_host_display(&cfg.webhook_url),
        webhook_format: cfg.webhook_format.clone(),
        report_schedule: cfg.report_schedule.clone(),
        last_report_period: state.last_report_period.clone(),
        last_sent_at: state.last_sent_at,
        last_error: state.last_error.clone(),
    }
}

/// Pure UTC calendar conversion (Howard Hinnant civil_from_days) — avoids extra date crates.
pub fn utc_date_from_unix(ts: u64) -> (i64, u32, u32) {
    let days = (ts / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

pub fn format_report_period(schedule: &str, now_secs: u64) -> Option<String> {
    match schedule {
        "monthly" => {
            let (y, m, _) = utc_date_from_unix(now_secs);
            Some(format!("{:04}-{:02}", y, m))
        }
        "weekly" => {
            // Simple monotonic ISO-style week key from Unix days (Monday = day 0).
            let days = (now_secs / 86_400) as i64;
            let thursday_day = days + (3 - ((days + 3).rem_euclid(7)));
            let (iso_y, _, _) = utc_date_from_unix((thursday_day as u64).saturating_mul(86_400));
            let jan1_days = days_from_civil(iso_y, 1, 1);
            let week = ((thursday_day - jan1_days) / 7) + 1;
            Some(format!("{:04}-W{:02}", iso_y, week))
        }
        _ => None,
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn cooldown_ready(
    last_sent: Option<u64>,
    last_failed: Option<u64>,
    cooldown_secs: u64,
    now_secs: u64,
) -> bool {
    if let Some(sent_at) = last_sent {
        if now_secs < sent_at.saturating_add(cooldown_secs) {
            return false;
        }
    }
    if let Some(failed_at) = last_failed {
        if now_secs < failed_at.saturating_add(FAILURE_BACKOFF_SECS) {
            return false;
        }
    }
    true
}

fn percent_used(used: u64, max: u64) -> Option<u64> {
    if max == 0 {
        None
    } else {
        Some(used.saturating_mul(100) / max)
    }
}

fn fmt_bytes_short(b: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if b >= GIB {
        format!("{:.2} GiB", b as f64 / GIB as f64)
    } else if b >= MIB {
        format!("{:.2} MiB", b as f64 / MIB as f64)
    } else if b >= KIB {
        format!("{:.1} KiB", b as f64 / KIB as f64)
    } else {
        format!("{} B", b)
    }
}

fn fmt_quarter_opt(q: Option<u16>) -> String {
    q.and_then(|v| humoco_proto::format_quarter(v).ok())
        .unwrap_or_else(|| "-".to_string())
}

/// Pure functional evaluator: determines which alerts/reports should be dispatched right now.
/// Initializes `state.last_report_period` on first run without emitting a day-1 report.
pub fn evaluate_notifications(
    cfg: &Config,
    status: &AdminStatusResponse,
    ops: &RustOpsStats,
    state: &mut NotificationState,
    now_secs: u64,
) -> EvaluationOutcome {
    let ncfg = &cfg.notifications;
    let mut out = Vec::new();
    let mut state_changed = false;

    if !ncfg.enabled {
        return EvaluationOutcome {
            notifications: out,
            state_changed: false,
        };
    }

    let is_de = ncfg.language == "de";
    let cooldown_secs = (ncfg.alert_cooldown_hours.max(1) as u64).saturating_mul(3600);
    let warn_pct = ncfg.storage_warn_percent as u64;
    let disk_warn_pct = ncfg.disk_warn_percent as u64;
    let service = &cfg.mode.service_name;

    let mut push_alert = |key: &str, critical: bool, subject: String, body: String| {
        let ready = cooldown_ready(
            state.last_alert_sent.get(key).copied(),
            state.last_alert_failed.get(key).copied(),
            cooldown_secs,
            now_secs,
        );
        if ready {
            out.push(PendingNotification {
                kind: NotificationKind::Alert {
                    key: key.to_string(),
                    critical,
                },
                subject,
                body,
            });
        }
    };

    // 1. Lock Self-Freeze (CRITICAL)
    if status.lock_frozen_buckets > 0 {
        let (subj, body) = if is_de {
            (
                format!(
                    "[KRITISCH] {} — {} Lock-Bucket(s) eingefroren",
                    service, status.lock_frozen_buckets
                ),
                format!(
                    "Auf {} ({}) wurden {} Lock-Bucket(s) wegen eines erkannten Rollbacks selbst eingefroren (Self-Freeze).\nBitte prüfe sofort die Backups/Snapshots und den Operator Guide.\n\nSpeicher: {} / {}\nLock-Inodes: {} / {}\n",
                    service,
                    cfg.server.public_base_url,
                    status.lock_frozen_buckets,
                    fmt_bytes_short(status.used_bytes),
                    fmt_bytes_short(status.max_bytes),
                    status.lock_used_inodes,
                    status.lock_max_inodes
                ),
            )
        } else {
            (
                format!(
                    "[CRITICAL] {} — {} lock bucket(s) self-frozen",
                    service, status.lock_frozen_buckets
                ),
                format!(
                    "{} ({}) has {} self-frozen lock bucket(s) due to a detected rollback.\nPlease check host snapshots/backups immediately and review OPERATOR_GUIDE.md.\n\nStorage: {} / {}\nLock inodes: {} / {}\n",
                    service,
                    cfg.server.public_base_url,
                    status.lock_frozen_buckets,
                    fmt_bytes_short(status.used_bytes),
                    fmt_bytes_short(status.max_bytes),
                    status.lock_used_inodes,
                    status.lock_max_inodes
                ),
            )
        };
        push_alert("lock_self_frozen", true, subj, body);
    }

    // 2. Lock Selftest Failed (CRITICAL)
    if cfg.lock.enabled && status.lock_selftest_passed == Some(false) {
        let (subj, body) = if is_de {
            (
                format!("[KRITISCH] {} — Lock-Selftest fehlgeschlagen", service),
                format!(
                    "Der letzte Lock-Selftest auf {} ({}) ist fehlgeschlagen.\nBitte öffne das Admin-Dashboard und prüfe die einzelnen Selftest-Punkte.\n",
                    service, cfg.server.public_base_url
                ),
            )
        } else {
            (
                format!("[CRITICAL] {} — lock selftest failed", service),
                format!(
                    "The latest lock selftest on {} ({}) failed.\nPlease open the admin dashboard and inspect the individual selftest checks.\n",
                    service, cfg.server.public_base_url
                ),
            )
        };
        push_alert("lock_selftest_failed", true, subj, body);
    }

    // 3. Host Disk High (CRITICAL)
    if let (Some(free), Some(total)) = (ops.disk_free_bytes, ops.disk_total_bytes) {
        if total > 0 {
            let used = total.saturating_sub(free);
            if let Some(pct) = percent_used(used, total) {
                if pct >= disk_warn_pct {
                    let (subj, body) = if is_de {
                        (
                            format!("[KRITISCH] {} — Festplatte zu {}% belegt", service, pct),
                            format!(
                                "Auf {} ({}) sind nur noch {} von {} frei ({}% belegt, Grenze {}%).\nDatenbankdatei: {}\n",
                                service,
                                cfg.server.public_base_url,
                                fmt_bytes_short(free),
                                fmt_bytes_short(total),
                                pct,
                                disk_warn_pct,
                                ops.db_file_bytes.map(fmt_bytes_short).unwrap_or_else(|| "-".to_string())
                            ),
                        )
                    } else {
                        (
                            format!("[CRITICAL] {} — disk {}% full", service, pct),
                            format!(
                                "{} ({}) has only {} of {} free ({}% used, threshold {}%).\nDatabase file: {}\n",
                                service,
                                cfg.server.public_base_url,
                                fmt_bytes_short(free),
                                fmt_bytes_short(total),
                                pct,
                                disk_warn_pct,
                                ops.db_file_bytes.map(fmt_bytes_short).unwrap_or_else(|| "-".to_string())
                            ),
                        )
                    };
                    push_alert("disk_high", true, subj, body);
                }
            }
        }
    }

    // 4. Logical Storage OR DB File Size High (WARNING)
    let logical_pct = percent_used(status.used_bytes, status.max_bytes).unwrap_or(0);
    let db_over_max = ops
        .db_file_bytes
        .is_some_and(|db_sz| status.max_bytes > 0 && db_sz >= status.max_bytes);
    if logical_pct >= warn_pct || db_over_max {
        let (subj, body) = if is_de {
            (
                format!("[WARNUNG] {} — Speicher zu {}% belegt", service, logical_pct),
                format!(
                    "Logischer Speicher auf {} ({}): {} / {} ({}%, Grenze {}%).\nDatenbankdatei: {}\n",
                    service,
                    cfg.server.public_base_url,
                    fmt_bytes_short(status.used_bytes),
                    fmt_bytes_short(status.max_bytes),
                    logical_pct,
                    warn_pct,
                    ops.db_file_bytes.map(fmt_bytes_short).unwrap_or_else(|| "-".to_string())
                ),
            )
        } else {
            (
                format!("[WARNING] {} — storage {}% full", service, logical_pct),
                format!(
                    "Logical storage on {} ({}): {} / {} ({}%, threshold {}%).\nDatabase file: {}\n",
                    service,
                    cfg.server.public_base_url,
                    fmt_bytes_short(status.used_bytes),
                    fmt_bytes_short(status.max_bytes),
                    logical_pct,
                    warn_pct,
                    ops.db_file_bytes.map(fmt_bytes_short).unwrap_or_else(|| "-".to_string())
                ),
            )
        };
        push_alert("storage_high", false, subj, body);
    }

    // 5. Free Pool High (WARNING)
    if let Some(pct) = percent_used(status.free_pool_used_bytes, status.free_pool_max_bytes) {
        if pct >= warn_pct {
            let (subj, body) = if is_de {
                (
                    format!("[WARNUNG] {} — Free-Pool zu {}% belegt", service, pct),
                    format!(
                        "Der Free-Pool auf {} ({}) liegt bei {} / {} ({}%, Grenze {}%).\n",
                        service,
                        cfg.server.public_base_url,
                        fmt_bytes_short(status.free_pool_used_bytes),
                        fmt_bytes_short(status.free_pool_max_bytes),
                        pct,
                        warn_pct
                    ),
                )
            } else {
                (
                    format!("[WARNING] {} — free pool {}% full", service, pct),
                    format!(
                        "Free pool on {} ({}) is at {} / {} ({}%, threshold {}%).\n",
                        service,
                        cfg.server.public_base_url,
                        fmt_bytes_short(status.free_pool_used_bytes),
                        fmt_bytes_short(status.free_pool_max_bytes),
                        pct,
                        warn_pct
                    ),
                )
            };
            push_alert("free_pool_high", false, subj, body);
        }
    }

    // 6. Lock Inodes High (WARNING)
    if cfg.lock.enabled {
        if let Some(pct) = percent_used(status.lock_used_inodes, status.lock_max_inodes) {
            if pct >= warn_pct {
                let (subj, body) = if is_de {
                    (
                        format!("[WARNUNG] {} — Lock-Inodes zu {}% belegt", service, pct),
                        format!(
                            "Die Lock-Inodes auf {} ({}) liegen bei {} / {} ({}%, Grenze {}%).\n",
                            service,
                            cfg.server.public_base_url,
                            status.lock_used_inodes,
                            status.lock_max_inodes,
                            pct,
                            warn_pct
                        ),
                    )
                } else {
                    (
                        format!("[WARNING] {} — lock inodes {}% full", service, pct),
                        format!(
                            "Lock inodes on {} ({}) are at {} / {} ({}%, threshold {}%).\n",
                            service,
                            cfg.server.public_base_url,
                            status.lock_used_inodes,
                            status.lock_max_inodes,
                            pct,
                            warn_pct
                        ),
                    )
                };
                push_alert("lock_inodes_high", false, subj, body);
            }
        }
    }

    // 7. Periodic Report (weekly / monthly)
    if let Some(period) = format_report_period(&ncfg.report_schedule, now_secs) {
        if state.last_report_period.is_none() {
            // Initialize baseline period on first run so a brand-new server doesn't send an empty day-1 report.
            state.last_report_period = Some(period);
            state_changed = true;
        } else if state.last_report_period.as_deref() != Some(period.as_str()) {
            let failed_recently = state
                .last_report_failed_at
                .is_some_and(|t| now_secs < t.saturating_add(FAILURE_BACKOFF_SECS));
            if !failed_recently {
                let (subj, body) = format_stats_report(cfg, status, ops, &period, now_secs);
                out.push(PendingNotification {
                    kind: NotificationKind::Report { period },
                    subject: subj,
                    body,
                });
            }
        }
    }

    EvaluationOutcome {
        notifications: out,
        state_changed,
    }
}

pub fn format_stats_report(
    cfg: &Config,
    status: &AdminStatusResponse,
    ops: &RustOpsStats,
    period: &str,
    now_secs: u64,
) -> (String, String) {
    let is_de = cfg.notifications.language == "de";
    let (y, m, d) = utc_date_from_unix(now_secs);
    let date_str = format!("{:04}-{:02}-{:02} UTC", y, m, d);

    let mut channels_lines = String::new();
    for (ch, count) in &status.channel_counts {
        let bytes = status.channel_bytes.get(ch).copied().unwrap_or(0);
        channels_lines.push_str(&format!(
            "  - {}: {} ({})\n",
            ch,
            count,
            fmt_bytes_short(bytes)
        ));
    }
    if channels_lines.is_empty() {
        channels_lines.push_str("  - (none)\n");
    }

    let disk_line = match (ops.disk_free_bytes, ops.disk_total_bytes) {
        (Some(free), Some(total)) if total > 0 => format!(
            "{} / {} ({}%)",
            fmt_bytes_short(total.saturating_sub(free)),
            fmt_bytes_short(total),
            percent_used(total.saturating_sub(free), total).unwrap_or(0)
        ),
        _ => "-".to_string(),
    };
    let db_line = ops
        .db_file_bytes
        .map(fmt_bytes_short)
        .unwrap_or_else(|| "-".to_string());
    let selftest_str = match status.lock_selftest_passed {
        Some(true) => "PASS",
        Some(false) => "FAIL",
        None => "-",
    };

    let uptime_days = ops.uptime_secs / 86_400;
    let uptime_hours = (ops.uptime_secs % 86_400) / 3600;

    if is_de {
        let subj = format!(
            "[Bericht {}] {} — Statusübersicht",
            period, cfg.mode.service_name
        );
        let body = format!(
            "{} ({})\nDatum: {}\nZeitraum: {}\n\n\
            Nutzer (Zero-Knowledge-Zähler):\n\
              - App-Freunde: {} / {}\n\
              - Registriert: {}\n\
              - Free-Pool-Nutzer: {} / {}\n\n\
            Speicher:\n\
              - Logisch: {} / {} ({}%)\n\
              - Free-Pool: {} / {}\n\
              - Datenbankdatei: {}\n\
              - Festplatte belegt: {}\n\
            Kanäle:\n{}\n\
            Sync-Locks:\n\
              - Buckets: {} / {}\n\
              - Inodes: {} / {}\n\
              - Eingefroren (Self-Freeze): {}\n\
              - Selftest: {}\n\
              - Spätestes aktives Quartal: {}\n\n\
            Betrieb & Sicherheit (seit Start):\n\
              - Laufzeit: {}d {}h\n\
              - Rate-Limits (429): {}\n\
              - Fehlgeschlagene Admin-Logins: {}\n\
              - Mail-Fehler: {}\n\
              - Lock-Konflikte: {}\n\n\
            Alle Angaben sind strikt Zero-Knowledge (keine Inhalte, Beträge, Nutzer-E-Mails oder IPs).\n",
            cfg.mode.service_name,
            cfg.server.public_base_url,
            date_str,
            period,
            status.admin_members_count,
            status.max_members,
            status.registered_users_count,
            ops.users.free_users_count,
            ops.users.max_free_users,
            fmt_bytes_short(status.used_bytes),
            fmt_bytes_short(status.max_bytes),
            percent_used(status.used_bytes, status.max_bytes).unwrap_or(0),
            fmt_bytes_short(status.free_pool_used_bytes),
            fmt_bytes_short(status.free_pool_max_bytes),
            db_line,
            disk_line,
            channels_lines,
            status.lock_used_buckets,
            status.lock_max_buckets,
            status.lock_used_inodes,
            status.lock_max_inodes,
            status.lock_frozen_buckets,
            selftest_str,
            fmt_quarter_opt(status.max_active_lock_quarter),
            uptime_days,
            uptime_hours,
            ops.rate_limited_requests,
            ops.admin_auth_failures,
            ops.mail_failures,
            ops.lock_conflicts
        );
        (subj, body)
    } else {
        let subj = format!(
            "[Report {}] {} — Status Summary",
            period, cfg.mode.service_name
        );
        let body = format!(
            "{} ({})\nDate: {}\nPeriod: {}\n\n\
            Users (Zero-Knowledge counts):\n\
              - App friends: {} / {}\n\
              - Registered: {}\n\
              - Free-pool users: {} / {}\n\n\
            Storage:\n\
              - Logical: {} / {} ({}%)\n\
              - Free pool: {} / {}\n\
              - Database file: {}\n\
              - Host disk used: {}\n\
            Channels:\n{}\n\
            Sync Locks:\n\
              - Buckets: {} / {}\n\
              - Inodes: {} / {}\n\
              - Self-frozen: {}\n\
              - Selftest: {}\n\
              - Latest active quarter: {}\n\n\
            Operations & Security (since start):\n\
              - Uptime: {}d {}h\n\
              - Rate limits (429): {}\n\
              - Admin auth failures: {}\n\
              - Mail failures: {}\n\
              - Lock conflicts: {}\n\n\
            All metrics are strictly zero-knowledge (no contents, amounts, user emails, or IPs).\n",
            cfg.mode.service_name,
            cfg.server.public_base_url,
            date_str,
            period,
            status.admin_members_count,
            status.max_members,
            status.registered_users_count,
            ops.users.free_users_count,
            ops.users.max_free_users,
            fmt_bytes_short(status.used_bytes),
            fmt_bytes_short(status.max_bytes),
            percent_used(status.used_bytes, status.max_bytes).unwrap_or(0),
            fmt_bytes_short(status.free_pool_used_bytes),
            fmt_bytes_short(status.free_pool_max_bytes),
            db_line,
            disk_line,
            channels_lines,
            status.lock_used_buckets,
            status.lock_max_buckets,
            status.lock_used_inodes,
            status.lock_max_inodes,
            status.lock_frozen_buckets,
            selftest_str,
            fmt_quarter_opt(status.max_active_lock_quarter),
            uptime_days,
            uptime_hours,
            ops.rate_limited_requests,
            ops.admin_auth_failures,
            ops.mail_failures,
            ops.lock_conflicts
        );
        (subj, body)
    }
}

pub struct WebhookPayload {
    pub content_type: &'static str,
    pub extra_title: Option<String>,
    pub body: String,
}

fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>()
        .trim()
        .to_string()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

pub fn build_webhook_payload(
    format: &str,
    service: &str,
    title: &str,
    body: &str,
    now_secs: u64,
) -> WebhookPayload {
    match format {
        "ntfy" => WebhookPayload {
            content_type: "text/plain; charset=utf-8",
            extra_title: Some(sanitize_header_value(title)),
            body: body.to_string(),
        },
        "slack" => WebhookPayload {
            content_type: "application/json",
            extra_title: None,
            body: serde_json::json!({
                "text": format!("*{}*\n{}", title, body)
            })
            .to_string(),
        },
        "discord" => WebhookPayload {
            content_type: "application/json",
            extra_title: None,
            body: serde_json::json!({
                "content": truncate_chars(&format!("**{}**\n{}", title, body), DISCORD_MAX_CHARS)
            })
            .to_string(),
        },
        "gotify" => WebhookPayload {
            content_type: "application/json",
            extra_title: None,
            body: serde_json::json!({
                "title": title,
                "message": body,
                "priority": 5
            })
            .to_string(),
        },
        _ => WebhookPayload {
            content_type: "application/json",
            extra_title: None,
            body: serde_json::json!({
                "service": service,
                "title": title,
                "body": body,
                "timestamp": now_secs
            })
            .to_string(),
        },
    }
}

/// Zero-dependency async HTTP/1.1 POST webhook sender using existing `tokio-rustls`.
/// Strictly rejects redirects (`3xx`) and non-`2xx` statuses.
pub async fn send_webhook(
    url_raw: &str,
    format: &str,
    bearer_token: &str,
    service: &str,
    title: &str,
    body: &str,
    now_secs: u64,
) -> Result<(), String> {
    let url = validate_webhook_url(url_raw)?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing webhook host".to_string())?;
    let use_tls = url.scheme() == "https";
    let port = url
        .port_or_known_default()
        .unwrap_or(if use_tls { 443 } else { 80 });
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
        if clean_host.contains(':') {
            format!("[{}]", clean_host)
        } else {
            clean_host.to_string()
        }
    } else if clean_host.contains(':') {
        format!("[{}]:{}", clean_host, port)
    } else {
        format!("{}:{}", clean_host, port)
    };
    let mut path_and_query = url.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let payload = build_webhook_payload(format, service, title, body, now_secs);
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nUser-Agent: human-money-postbox\r\nConnection: close\r\n",
        path_and_query,
        host_header,
        payload.content_type,
        payload.body.len()
    );
    if let Some(t) = payload.extra_title.as_deref() {
        if !t.is_empty() {
            req.push_str(&format!(
                "Title: {}\r\n",
                crate::mailer::encode_rfc2047_utf8(t)
            ));
        }
    }
    let token = bearer_token.trim();
    if !token.is_empty() {
        if token.chars().any(|c| c.is_control()) {
            return Err("Invalid webhook bearer token characters".to_string());
        }
        req.push_str(&format!("Authorization: Bearer {}\r\n", token));
    }
    req.push_str("\r\n");
    req.push_str(&payload.body);

    let connect_addr = if clean_host.contains(':') {
        format!("[{}]:{}", clean_host, port)
    } else {
        format!("{}:{}", clean_host, port)
    };

    tokio::time::timeout(WEBHOOK_IO_TIMEOUT, async {
        let stream = TcpStream::connect(&connect_addr)
            .await
            .map_err(|e| format!("Webhook connect failed: {}", e))?;
        let resp_bytes = if use_tls {
            let connector = build_tls_connector();
            let server_name = rustls::pki_types::ServerName::try_from(
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string(),
            )
            .map_err(|_| "Invalid webhook TLS hostname".to_string())?;
            let mut tls = connector
                .connect(server_name, stream)
                .await
                .map_err(|e| format!("Webhook TLS handshake failed: {}", e))?;
            tls.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("Webhook write failed: {}", e))?;
            tls.flush()
                .await
                .map_err(|e| format!("Webhook flush failed: {}", e))?;
            read_bounded_http_head(&mut tls).await?
        } else {
            let mut plain = stream;
            plain
                .write_all(req.as_bytes())
                .await
                .map_err(|e| format!("Webhook write failed: {}", e))?;
            plain
                .flush()
                .await
                .map_err(|e| format!("Webhook flush failed: {}", e))?;
            read_bounded_http_head(&mut plain).await?
        };
        parse_http_status_code(&resp_bytes)
    })
    .await
    .map_err(|_| "Webhook request timed out".to_string())?
}

async fn read_bounded_http_head<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; WEBHOOK_MAX_RESP_BYTES];
    let mut total = 0usize;
    loop {
        if total >= WEBHOOK_MAX_RESP_BYTES {
            break;
        }
        let n = stream
            .read(&mut buf[total..])
            .await
            .map_err(|e| format!("Webhook read failed: {}", e))?;
        if n == 0 {
            break;
        }
        total += n;
        if buf[..total].windows(2).any(|w| w == b"\r\n") {
            break;
        }
    }
    buf.truncate(total);
    Ok(buf)
}

fn parse_http_status_code(raw: &[u8]) -> Result<(), String> {
    let first_line = raw.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let line = std::str::from_utf8(first_line)
        .map_err(|_| "Invalid HTTP response from webhook".to_string())?
        .trim();
    let code: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("Malformed HTTP status line from webhook: '{}'", line))?;
    if (200..=299).contains(&code) {
        Ok(())
    } else if (300..=399).contains(&code) {
        Err(format!(
            "Webhook returned redirect HTTP {} (redirects are rejected)",
            code
        ))
    } else {
        Err(format!("Webhook returned HTTP {}", code))
    }
}

struct DispatchOutcome {
    sent_via: Vec<String>,
    errors: Vec<String>,
}

async fn dispatch_to_channels(
    state: &AppState,
    subject: &str,
    body: &str,
    now_secs: u64,
) -> DispatchOutcome {
    let ncfg = &state.config.notifications;
    let admin_email = ncfg.admin_email.trim();
    let webhook_url = ncfg.webhook_url.trim();
    if admin_email.is_empty() && webhook_url.is_empty() {
        return DispatchOutcome {
            sent_via: Vec::new(),
            errors: vec!["No notification target configured (set notifications.admin_email and/or notifications.webhook_url)".to_string()],
        };
    }

    let mut sent_via = Vec::new();
    let mut errors = Vec::new();

    if !admin_email.is_empty() {
        match state.send_mail_tracked(admin_email, subject, body).await {
            Ok(()) => sent_via.push("email".to_string()),
            Err(e) => errors.push(format!("email: {}", e)),
        }
    }
    if !webhook_url.is_empty() {
        match send_webhook(
            webhook_url,
            &ncfg.webhook_format,
            &ncfg.webhook_bearer_token,
            &state.config.mode.service_name,
            subject,
            body,
            now_secs,
        )
        .await
        {
            Ok(()) => sent_via.push(format!("webhook({})", ncfg.webhook_format)),
            Err(e) => {
                state.metrics.inc_mail_failure();
                errors.push(format!("webhook: {}", e));
            }
        }
    }

    DispatchOutcome { sent_via, errors }
}

/// Evaluates and sends any due operator alerts or periodic reports.
pub async fn run_notification_pass(state: &AppState, now_secs: u64) {
    if !state.config.notifications.enabled {
        return;
    }
    let snapshot = match state.collect_ops_snapshot_async(now_secs).await {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "Failed to collect status snapshot for notifications");
            return;
        }
    };
    let ops = match snapshot.ops.as_ref() {
        Some(o) => o,
        None => return,
    };
    let mut nstate = match state.db.load_notification_state() {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "Failed to load notification state");
            return;
        }
    };

    let eval = evaluate_notifications(&state.config, &snapshot, ops, &mut nstate, now_secs);
    let mut dirty = eval.state_changed;

    for notif in eval.notifications {
        let out = dispatch_to_channels(state, &notif.subject, &notif.body, now_secs).await;
        if !out.sent_via.is_empty() {
            // Advance cooldown/period as soon as >= 1 channel succeeded so a broken secondary
            // channel cannot spam the healthy channel every 6h; still surface partial errors.
            info!(via = %out.sent_via.join(","), subject = %notif.subject, "Operator notification sent");
            nstate.last_sent_at = Some(now_secs);
            if out.errors.is_empty() {
                nstate.last_error = None;
            } else {
                let err_msg = out.errors.join("; ");
                warn!(error = %err_msg, subject = %notif.subject, "Partial operator notification failure");
                nstate.last_error = Some(err_msg);
            }
            match notif.kind {
                NotificationKind::Alert { key, .. } => {
                    nstate.last_alert_sent.insert(key.clone(), now_secs);
                    nstate.last_alert_failed.remove(&key);
                }
                NotificationKind::Report { period } => {
                    nstate.last_report_period = Some(period);
                    nstate.last_report_sent_at = Some(now_secs);
                    nstate.last_report_failed_at = None;
                }
            }
            dirty = true;
        } else {
            let err_msg = out.errors.join("; ");
            warn!(error = %err_msg, subject = %notif.subject, "Operator notification delivery failed");
            nstate.last_error = Some(err_msg);
            match notif.kind {
                NotificationKind::Alert { key, .. } => {
                    nstate.last_alert_failed.insert(key, now_secs);
                }
                NotificationKind::Report { .. } => {
                    nstate.last_report_failed_at = Some(now_secs);
                }
            }
            dirty = true;
        }
    }

    if dirty {
        if let Err(e) = state.db.save_notification_state(&nstate) {
            warn!(error = %e, "Failed to persist notification state");
        }
    }
}

/// Immediately sends a test notification to configured `admin_email` and/or `webhook_url`.
pub async fn send_test_notification(state: &AppState) -> Result<String, String> {
    let now = unix_now();
    let snapshot = state
        .collect_ops_snapshot_async(now)
        .await
        .map_err(|e| format!("Failed to collect stats: {}", e))?;
    let ops = snapshot
        .ops
        .as_ref()
        .ok_or_else(|| "Missing ops snapshot".to_string())?;
    let (_, report_body) = format_stats_report(&state.config, &snapshot, ops, "TEST", now);
    let subj = if state.config.notifications.language == "de" {
        format!(
            "[TEST] {} — Benachrichtigungstest erfolgreich",
            state.config.mode.service_name
        )
    } else {
        format!(
            "[TEST] {} — notification test succeeded",
            state.config.mode.service_name
        )
    };
    let out = dispatch_to_channels(state, &subj, &report_body, now).await;
    if let Ok(mut nstate) = state.db.load_notification_state() {
        if out.errors.is_empty() {
            nstate.last_sent_at = Some(now);
            nstate.last_error = None;
        } else {
            if !out.sent_via.is_empty() {
                nstate.last_sent_at = Some(now);
            }
            nstate.last_error = Some(out.errors.join("; "));
        }
        let _ = state.db.save_notification_state(&nstate);
    }
    if out.errors.is_empty() {
        Ok(format!("Sent via {}", out.sent_via.join(", ")))
    } else {
        Err(out.errors.join("; "))
    }
}

/// Sends a one-shot operator alert when a verified `security: true` release is newer than
/// the running server version. Returns `true` if at least one notification channel succeeded.
pub async fn send_security_update_alert(
    state: &AppState,
    version: &str,
    notes_de: &str,
    notes_en: &str,
    release_url: &str,
    now_secs: u64,
) -> bool {
    if !state.config.notifications.enabled {
        return false;
    }
    let service = &state.config.mode.service_name;
    let is_de = state.config.notifications.language == "de";
    let (subject, body) = if is_de {
        (
            format!("[{}] Sicherheitsupdate verfügbar: v{}", service, version),
            format!(
                "Für den Postfach-Server \"{service}\" wurde ein signiertes Sicherheitsupdate veröffentlicht.\n\n\
                 Neue Version: v{version}\n\
                 Hinweise: {notes_de}\n\
                 Release: {release_url}\n\n\
                 Update per SSH einspielen (Linux / Docker mit install.sh):\n\
                 sudo human-money-postbox-update\n"
            ),
        )
    } else {
        (
            format!("[{}] Security update available: v{}", service, version),
            format!(
                "A signed security update has been published for \"{service}\".\n\n\
                 New version: v{version}\n\
                 Notes: {notes_en}\n\
                 Release: {release_url}\n\n\
                 Update via SSH (Linux / Docker installed with install.sh):\n\
                 sudo human-money-postbox-update\n"
            ),
        )
    };
    let out = dispatch_to_channels(state, &subject, &body, now_secs).await;
    if let Ok(mut nstate) = state.db.load_notification_state() {
        if out.errors.is_empty() {
            nstate.last_sent_at = Some(now_secs);
            nstate.last_error = None;
        } else {
            if !out.sent_via.is_empty() {
                nstate.last_sent_at = Some(now_secs);
            }
            nstate.last_error = Some(out.errors.join("; "));
        }
        let _ = state.db.save_notification_state(&nstate);
    }
    !out.sent_via.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_cfg(lang: &str, schedule: &str) -> Config {
        let mut cfg = Config::default();
        cfg.server.public_base_url = "https://sync.example.org".to_string();
        cfg.mode.service_name = "Test Postbox".to_string();
        cfg.notifications.enabled = true;
        cfg.notifications.language = lang.to_string();
        cfg.notifications.admin_email = "ops@example.org".to_string();
        cfg.notifications.report_schedule = schedule.to_string();
        cfg.notifications.alert_cooldown_hours = 24;
        cfg.notifications.storage_warn_percent = 80;
        cfg.notifications.disk_warn_percent = 90;
        cfg
    }

    fn sample_status() -> AdminStatusResponse {
        AdminStatusResponse {
            used_bytes: 100,
            max_bytes: 10 * 1024 * 1024,
            soft_limit_bytes: 8 * 1024 * 1024,
            soft_warning: false,
            slot_count: 1,
            channel_counts: BTreeMap::from([("card".to_string(), 1)]),
            channel_bytes: BTreeMap::from([("card".to_string(), 100)]),
            admin_pubkey: "a".repeat(64),
            max_members: 100,
            max_user_bytes: 25 * 1024 * 1024,
            admin_members_count: 5,
            registered_users_count: 12,
            free_pool_used_bytes: 10,
            free_pool_max_bytes: 5 * 1024 * 1024,
            protocol_version: 1,
            server_version: "0.4.3".to_string(),
            runtime: "rust".to_string(),
            max_active_lock_quarter: Some(8110),
            lock_used_inodes: 10,
            lock_max_inodes: 1000,
            lock_used_buckets: 2,
            lock_max_buckets: 1000,
            lock_frozen_buckets: 0,
            lock_selftest_passed: Some(true),
            ops: None,
        }
    }

    fn sample_ops() -> RustOpsStats {
        RustOpsStats {
            db_file_bytes: Some(4096),
            disk_free_bytes: Some(500 * 1024 * 1024),
            disk_total_bytes: Some(1000 * 1024 * 1024),
            media_channel_max_bytes: 512 * 1024 * 1024,
            users: crate::db::UserPoolBreakdown::default(),
            uptime_secs: 90_000,
            rate_limited_requests: 3,
            registration_limit_hits: 0,
            blocked_registration_subnets_today: 0,
            admin_auth_failures: 1,
            mail_failures: 0,
            lock_conflicts: 2,
            security_events: Vec::new(),
            activity: None,
            last_maintenance: None,
            notifications: NotificationSummary::default(),
        }
    }

    #[test]
    fn validate_webhook_url_accepts_https_and_loopback_http_only() {
        assert!(validate_webhook_url("https://ntfy.sh/humoco-test").is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:8089/hook").is_ok());
        assert!(validate_webhook_url("http://localhost:8089/hook").is_ok());

        let remote_http = validate_webhook_url("http://example.org/hook");
        assert_eq!(
            remote_http.unwrap_err(),
            "webhook_url must use https:// (plain http:// is only allowed for localhost/127.0.0.1/::1)"
        );
        let with_creds = validate_webhook_url("https://user:pass@example.org/hook");
        assert_eq!(
            with_creds.unwrap_err(),
            "webhook_url must include a host and must not contain credentials or fragment"
        );
        let with_ctrl = validate_webhook_url("https://example.org/\r\nX-Evil: 1");
        assert_eq!(
            with_ctrl.unwrap_err(),
            "webhook_url must not contain whitespace or control characters"
        );
    }

    #[test]
    fn evaluate_notifications_cooldown_and_failure_backoff() {
        let cfg = sample_cfg("de", "off");
        let mut status = sample_status();
        status.lock_frozen_buckets = 2;
        let ops = sample_ops();
        let mut state = NotificationState::default();
        let t0 = 1_767_225_600u64; // 2026-01-01 00:00 UTC

        let first = evaluate_notifications(&cfg, &status, &ops, &mut state, t0);
        assert_eq!(first.notifications.len(), 1);
        assert_eq!(
            first.notifications[0].kind,
            NotificationKind::Alert {
                key: "lock_self_frozen".to_string(),
                critical: true,
            }
        );
        assert!(first.notifications[0].subject.contains("[KRITISCH]"));

        // Inside 24h cooldown -> suppressed
        state
            .last_alert_sent
            .insert("lock_self_frozen".to_string(), t0);
        let suppressed = evaluate_notifications(&cfg, &status, &ops, &mut state, t0 + 23 * 3600);
        assert!(suppressed.notifications.is_empty());

        // Past 24h cooldown -> emitted again
        let after = evaluate_notifications(&cfg, &status, &ops, &mut state, t0 + 24 * 3600);
        assert_eq!(after.notifications.len(), 1);

        // Failure backoff (6h)
        let mut fail_state = NotificationState::default();
        fail_state
            .last_alert_failed
            .insert("lock_self_frozen".to_string(), t0);
        assert!(
            evaluate_notifications(&cfg, &status, &ops, &mut fail_state, t0 + 5 * 3600)
                .notifications
                .is_empty()
        );
        assert_eq!(
            evaluate_notifications(&cfg, &status, &ops, &mut fail_state, t0 + 6 * 3600)
                .notifications
                .len(),
            1
        );
    }

    #[test]
    fn evaluate_notifications_monthly_report_skips_day_one_and_fires_on_rollover() {
        let cfg = sample_cfg("en", "monthly");
        let status = sample_status();
        let ops = sample_ops();
        let mut state = NotificationState::default();
        let jan = 1_767_225_600u64; // 2026-01-01 UTC
        let feb = 1_769_904_000u64; // 2026-02-01 UTC

        let init = evaluate_notifications(&cfg, &status, &ops, &mut state, jan);
        assert!(init.notifications.is_empty());
        assert!(init.state_changed);
        assert_eq!(state.last_report_period.as_deref(), Some("2026-01"));

        let same_month = evaluate_notifications(&cfg, &status, &ops, &mut state, jan + 10 * 86_400);
        assert!(same_month.notifications.is_empty());

        let next_month = evaluate_notifications(&cfg, &status, &ops, &mut state, feb);
        assert_eq!(next_month.notifications.len(), 1);
        assert_eq!(
            next_month.notifications[0].kind,
            NotificationKind::Report {
                period: "2026-02".to_string(),
            }
        );
        assert!(next_month.notifications[0].body.contains("Zero-Knowledge"));
        assert!(!next_month.notifications[0].body.contains("ops@example.org"));
    }

    #[test]
    fn build_webhook_payload_formats_and_discord_truncation() {
        let ntfy = build_webhook_payload("ntfy", "Svc", "Title\r\nBad", "Hello", 10);
        assert_eq!(ntfy.content_type, "text/plain; charset=utf-8");
        assert_eq!(ntfy.extra_title.as_deref(), Some("TitleBad"));
        assert_eq!(ntfy.body, "Hello");

        let slack: serde_json::Value =
            serde_json::from_str(&build_webhook_payload("slack", "Svc", "T", "B", 10).body)
                .unwrap();
        assert_eq!(slack["text"], "*T*\nB");

        let long_body = "x".repeat(3000);
        let discord: serde_json::Value = serde_json::from_str(
            &build_webhook_payload("discord", "Svc", "T", &long_body, 10).body,
        )
        .unwrap();
        assert!(discord["content"].as_str().unwrap().chars().count() <= DISCORD_MAX_CHARS);

        let gotify: serde_json::Value =
            serde_json::from_str(&build_webhook_payload("gotify", "Svc", "T", "B", 10).body)
                .unwrap();
        assert_eq!(gotify["title"], "T");
        assert_eq!(gotify["message"], "B");
        assert_eq!(gotify["priority"], 5);

        let json: serde_json::Value =
            serde_json::from_str(&build_webhook_payload("json", "Svc", "T", "B", 10).body).unwrap();
        assert_eq!(json["service"], "Svc");
        assert_eq!(json["timestamp"], 10);
    }

    #[test]
    fn parse_http_status_code_rejects_redirects_and_errors() {
        assert!(parse_http_status_code(b"HTTP/1.1 200 OK\r\n\r\n").is_ok());
        assert!(parse_http_status_code(b"HTTP/1.1 204 No Content\r\n\r\n").is_ok());
        assert_eq!(
            parse_http_status_code(b"HTTP/1.1 302 Found\r\nLocation: http://evil\r\n\r\n")
                .unwrap_err(),
            "Webhook returned redirect HTTP 302 (redirects are rejected)"
        );
        assert_eq!(
            parse_http_status_code(b"HTTP/1.1 500 Internal Server Error\r\n\r\n").unwrap_err(),
            "Webhook returned HTTP 500"
        );
    }

    #[test]
    fn evaluate_notifications_db_file_over_max_triggers_storage_high() {
        let cfg = sample_cfg("en", "off");
        let status = sample_status();
        let mut ops = sample_ops();
        ops.db_file_bytes = Some(status.max_bytes);
        let mut state = NotificationState::default();
        let outcome = evaluate_notifications(&cfg, &status, &ops, &mut state, 1_767_225_600);
        assert_eq!(outcome.notifications.len(), 1);
        assert_eq!(
            outcome.notifications[0].kind,
            NotificationKind::Alert {
                key: "storage_high".to_string(),
                critical: false,
            }
        );
        assert!(outcome.notifications[0].subject.contains("[WARNING]"));
    }
}
