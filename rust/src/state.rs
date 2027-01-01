use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::config::Config;
use crate::crypto::{unix_now, TokenVerifierCache};
use crate::db::{AdminStatusResponse, DbError, RustOpsStats, SyncDb};
use crate::mailer::Mailer;
use crate::metrics::{probe_db_and_disk_bytes, RuntimeMetrics};
use crate::ratelimit::RateLimiter;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: Arc<SyncDb>,
    pub rate_limiter: Arc<RateLimiter>,
    pub token_verifier: Arc<TokenVerifierCache>,
    pub mailer: Arc<Mailer>,
    pub metrics: Arc<RuntimeMetrics>,
    pub alert_notify: Arc<tokio::sync::Notify>,
    pub update_state: Arc<parking_lot::RwLock<crate::update::ReleaseUpdateState>>,
    pub last_manual_update_check: Arc<parking_lot::Mutex<Option<u64>>>,
    pub admin_login_ticket_min_age_secs: u64,
    pub admin_auth_fail_delay: std::time::Duration,
}

impl AppState {
    pub fn from_config(cfg: Config) -> Result<Self, DbError> {
        let db = Arc::new(SyncDb::open(
            &cfg.server.db_path,
            &cfg.server.server_pepper_hex,
        )?);
        if cfg.lock.enabled {
            let _ = db.get_or_run_lock_selftest(&cfg, unix_now())?;
        }
        let rate_limiter = Arc::new(RateLimiter::new_with_seal_limits(
            cfg.security.ip_requests_per_minute,
            cfg.security.pubkey_requests_per_minute,
            cfg.security.seal_ip_requests_per_minute,
            cfg.security.seal_pubkey_requests_per_minute,
            cfg.security.max_registrations_per_ipv4_24_per_day,
            cfg.security.max_registrations_per_ipv6_48_per_day,
        ));
        let mailer = Arc::new(Mailer::new(cfg.email.clone()));
        let update_state = Arc::new(parking_lot::RwLock::new(
            db.load_release_update_state().unwrap_or_default(),
        ));
        Ok(Self {
            config: Arc::new(cfg),
            db,
            rate_limiter,
            token_verifier: Arc::new(TokenVerifierCache::default()),
            mailer,
            metrics: Arc::new(RuntimeMetrics::new(unix_now())),
            alert_notify: Arc::new(tokio::sync::Notify::new()),
            update_state,
            last_manual_update_check: Arc::new(parking_lot::Mutex::new(None)),
            admin_login_ticket_min_age_secs: crate::crypto::ADMIN_LOGIN_TICKET_MIN_AGE_SECS,
            admin_auth_fail_delay: std::time::Duration::from_secs(2),
        })
    }

    pub async fn send_mail_tracked(
        &self,
        to: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), String> {
        let res = self.mailer.send_mail(to, subject, body).await;
        if res.is_err() {
            self.metrics.inc_mail_failure();
        }
        res
    }

    /// Single source of truth feeding `/admin`, `/api/v1/admin/stats`, and `notifier.rs`.
    pub fn collect_ops_snapshot(&self, now_secs: u64) -> Result<AdminStatusResponse, DbError> {
        let mut status = self.db.admin_status(&self.config, now_secs)?;
        let users = self.db.user_pool_breakdown(&self.config, now_secs)?;
        let disk = probe_db_and_disk_bytes(&self.config.server.db_path);
        let counters = self.metrics.counters(now_secs);
        let nstate = self.db.load_notification_state().unwrap_or_default();
        let notifications =
            crate::notifier::build_notification_summary(&self.config.notifications, &nstate);
        status.ops = Some(RustOpsStats {
            db_file_bytes: disk.db_file_bytes,
            disk_free_bytes: disk.disk_free_bytes,
            disk_total_bytes: disk.disk_total_bytes,
            media_channel_max_bytes: self.config.media_channel_max_bytes(),
            users,
            uptime_secs: counters.uptime_secs,
            rate_limited_requests: counters.rate_limited_requests,
            registration_limit_hits: counters.registration_limit_hits,
            blocked_registration_subnets_today: self
                .rate_limiter
                .blocked_registration_subnets_today(),
            admin_auth_failures: counters.admin_auth_failures,
            mail_failures: counters.mail_failures,
            lock_conflicts: counters.lock_conflicts,
            security_events: self.metrics.recent_security_events(),
            activity: Some(self.metrics.activity_snapshot(now_secs)),
            last_maintenance: self.metrics.last_maintenance(),
            notifications,
        });
        Ok(status)
    }

    /// Runs `collect_ops_snapshot` on Tokio's blocking thread pool so `redb` scans and `df -kP`
    /// never stall async worker threads.
    pub async fn collect_ops_snapshot_async(
        &self,
        now_secs: u64,
    ) -> Result<AdminStatusResponse, DbError> {
        let state = self.clone();
        tokio::task::spawn_blocking(move || state.collect_ops_snapshot(now_secs))
            .await
            .map_err(|e| DbError::Backend(format!("ops snapshot task failed: {}", e)))?
    }

    /// Runs a maintenance pass synchronously and records the result in `RuntimeMetrics`.
    pub fn run_maintenance_tracked(
        &self,
        now_secs: u64,
    ) -> Result<crate::db::MaintenanceReport, DbError> {
        match self.db.run_maintenance(&self.config, now_secs) {
            Ok(report) => {
                self.metrics
                    .record_maintenance(crate::metrics::MaintenanceSnapshot {
                        ran_at: now_secs,
                        ok: true,
                        changed: report.changed(),
                        summary: report.summary(),
                        error: None,
                    });
                Ok(report)
            }
            Err(e) => {
                let err_str = e.to_string();
                self.metrics
                    .record_maintenance(crate::metrics::MaintenanceSnapshot {
                        ran_at: now_secs,
                        ok: false,
                        changed: false,
                        summary: "failed".to_string(),
                        error: Some(err_str),
                    });
                Err(e)
            }
        }
    }
}

#[derive(Serialize)]
pub struct ErrorBody<'a> {
    pub error: &'a str,
}

#[derive(Serialize)]
pub struct ErrorBodyWithCode<'a> {
    pub error: &'a str,
    pub code: &'a str,
}

pub fn json_error(status: StatusCode, msg: &str) -> Response {
    (status, Json(ErrorBody { error: msg })).into_response()
}

pub fn json_error_with_code(status: StatusCode, msg: &str, code: &str) -> Response {
    (status, Json(ErrorBodyWithCode { error: msg, code })).into_response()
}

pub fn db_err_to_response(err: DbError) -> Response {
    match err {
        DbError::Http { status, message } => {
            if status == 412 {
                if let Some(current_etag) = message.strip_prefix("ETAG_MISMATCH:") {
                    let mut resp = (
                        StatusCode::PRECONDITION_FAILED,
                        Json(serde_json::json!({
                            "error": "Precondition failed (ETag mismatch)",
                            "current_etag": if current_etag.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(current_etag.to_string()) },
                        })),
                    )
                        .into_response();
                    if !current_etag.is_empty() {
                        if let Ok(hv) = format!("\"{}\"", current_etag).parse() {
                            resp.headers_mut().insert(axum::http::header::ETAG, hv);
                        }
                    }
                    return resp;
                }
                if let Some(comp_etag) = message.strip_prefix("COMPANION_ETAG_MISMATCH:") {
                    let mut resp = (
                        StatusCode::PRECONDITION_FAILED,
                        Json(serde_json::json!({
                            "error": "Precondition failed (companion ETag mismatch)",
                            "companion_etag": if comp_etag.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(comp_etag.to_string()) },
                        })),
                    )
                        .into_response();
                    let header_val = if comp_etag.is_empty() {
                        "\"\"".to_string()
                    } else {
                        format!("\"{}\"", comp_etag)
                    };
                    if let Ok(hv) = header_val.parse() {
                        resp.headers_mut().insert(
                            axum::http::header::HeaderName::from_static("x-companion-etag"),
                            hv,
                        );
                    }
                    return resp;
                }
            }
            if status == 507 {
                if let Some((err_code, reason)) = message.split_once(':') {
                    if matches!(
                        err_code,
                        "inbox_full" | "ticket_quota_exceeded" | "open_token_quota_exceeded"
                    ) && !reason.is_empty()
                    {
                        return (
                            StatusCode::INSUFFICIENT_STORAGE,
                            Json(serde_json::json!({
                                "error": err_code,
                                "reason": reason,
                            })),
                        )
                            .into_response();
                    }
                }
            }
            if status == 429 && message == "open_token_ip_quota_exceeded" {
                let mut resp = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "error": "open_token_ip_quota_exceeded",
                        "reason": "count",
                    })),
                )
                    .into_response();
                resp.headers_mut().insert(
                    axum::http::header::RETRY_AFTER,
                    axum::http::HeaderValue::from_static("15"),
                );
                return resp;
            }
            let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            json_error(code, &message)
        }
        DbError::Revoked(notice) => (
            StatusCode::GONE,
            Json(serde_json::json!({
                "error": "This sync service has been revoked",
                "revocation": notice,
            })),
        )
            .into_response(),
        DbError::ServerDraining => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": "server_draining" })),
        )
            .into_response(),
        other => {
            tracing::error!(error = %other, "Database internal error");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Internal storage error")
        }
    }
}
