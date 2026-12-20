use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::map_response;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::crypto::{normalize_pubkey_hex, unix_now};
use crate::db::{AccountStatus, DbError, ExpiryUpdate, LabelUpdate};
use crate::ratelimit::extract_client_ip;
use crate::state::{db_err_to_response, json_error, AppState};
use crate::web_routes::format_short_pubkey;

const ADMIN_API_MAX_BODY_BYTES: usize = 65_536;

pub fn admin_api_router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/admin/stats", get(api_stats))
        .route("/api/v1/admin/users", get(api_list_users))
        .route(
            "/api/v1/admin/users/:pubkey",
            get(api_get_user).delete(api_delete_user),
        )
        .route(
            "/api/v1/admin/users/:pubkey/profile",
            post(api_set_user_profile),
        )
        .route(
            "/api/v1/admin/users/:pubkey/status",
            post(api_set_user_status),
        )
        .route(
            "/api/v1/admin/users/:pubkey/label",
            post(api_set_user_label),
        )
        .route(
            "/api/v1/admin/codes",
            get(api_list_codes).post(api_create_codes),
        )
        .route("/api/v1/admin/codes/:code", delete(api_delete_code))
        .route("/api/v1/admin/members", get(api_list_members))
        .route("/api/v1/admin/lock", get(api_get_lock_info))
        .route("/api/v1/admin/lock/selftest", post(api_run_lock_selftest))
        .route("/api/v1/admin/lock/gc", post(api_run_lock_gc))
        .route("/api/v1/admin/maintenance/run", post(api_run_maintenance))
        .route(
            "/api/v1/admin/notifications/test",
            post(api_test_notifications),
        )
        .route("/api/v1/admin/audit", get(api_list_audit))
        .layer(map_response(add_no_store))
}

async fn add_no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn authorize_admin_api(
    state: &AppState,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
) -> Option<Response> {
    let ip = extract_client_ip(
        peer.map(|ConnectInfo(s)| s),
        headers,
        state.config.server.trusted_proxy_hops,
    );
    if !state.rate_limiter.allow_admin_auth_ip(ip) {
        return Some(json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many failed admin authentication attempts; try again later",
        ));
    }
    let configured_hash = if !state
        .config
        .security
        .api_bearer_token_hash
        .trim()
        .is_empty()
    {
        &state.config.security.api_bearer_token_hash
    } else {
        &state.config.security.admin_token_hash
    };
    if configured_hash.trim().is_empty() {
        return Some(json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Admin API token not configured",
        ));
    }
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Some(json_error(
            StatusCode::UNAUTHORIZED,
            "Missing Authorization header",
        ));
    };
    let Some(token) = auth.strip_prefix("Bearer ").map(str::trim) else {
        return Some(json_error(
            StatusCode::UNAUTHORIZED,
            "Expected Bearer token",
        ));
    };
    if !state
        .token_verifier
        .verify_token_async(configured_hash.clone(), token.to_string())
        .await
    {
        state.rate_limiter.record_admin_auth_failure(ip);
        state.metrics.inc_admin_auth_failure();
        state.metrics.record_security_event(
            crate::metrics::SecurityEventKind::AdminAuthFail,
            Some("api"),
        );
        tracing::warn!(%ip, "Rejected invalid admin API bearer token");
        // Strictly after the Argon2 semaphore permit has been dropped.
        if !state.admin_auth_fail_delay.is_zero() {
            tokio::time::sleep(state.admin_auth_fail_delay).await;
        }
        return Some(json_error(StatusCode::FORBIDDEN, "Invalid Bearer token"));
    }
    state.rate_limiter.clear_admin_auth_failures(ip);
    None
}

async fn read_admin_json<T: DeserializeOwned>(body: Body) -> Result<T, Response> {
    let bytes = axum::body::to_bytes(body, ADMIN_API_MAX_BODY_BYTES)
        .await
        .map_err(|_| json_error(StatusCode::PAYLOAD_TOO_LARGE, "Admin API payload too large"))?;
    serde_json::from_slice::<T>(&bytes)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "Invalid JSON payload"))
}

async fn api_stats(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let now = unix_now();
    match state.collect_ops_snapshot_async(now).await {
        Ok(stats) => (StatusCode::OK, Json(stats)).into_response(),
        Err(e) => db_err_to_response(e),
    }
}

async fn api_list_users(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let now = unix_now();
    match state.db.list_admin_users(&state.config, now) {
        Ok(users) => (StatusCode::OK, Json(serde_json::json!({ "users": users }))).into_response(),
        Err(e) => db_err_to_response(e),
    }
}

async fn api_get_user(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Path(raw_pk): Path<String>,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let Some(pk) = normalize_pubkey_hex(&raw_pk) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid pubkey hex");
    };
    let now = unix_now();
    match state.db.get_admin_user_summary(&state.config, &pk, now) {
        Ok(Some(u)) => (StatusCode::OK, Json(u)).into_response(),
        Ok(None) => json_error(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => db_err_to_response(e),
    }
}

#[derive(Deserialize)]
struct SetProfilePayload {
    profile: String,
    #[serde(default)]
    duration_days: Option<u32>,
    #[serde(default)]
    expiry_mode: Option<String>,
    #[serde(default)]
    contact_email: Option<String>,
    #[serde(default)]
    label_action: Option<String>,
    #[serde(default)]
    encrypted_admin_label: Option<String>,
}

async fn api_set_user_profile(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Path(raw_pk): Path<String>,
    body: Body,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let Some(pk) = normalize_pubkey_hex(&raw_pk) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid pubkey hex");
    };
    let payload: SetProfilePayload = match read_admin_json(body).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if payload.duration_days == Some(0) {
        return json_error(StatusCode::BAD_REQUEST, "duration_days must be >= 1");
    }
    let expiry = match payload.expiry_mode.as_deref() {
        Some("keep") => ExpiryUpdate::Keep,
        Some("permanent") => ExpiryUpdate::SetPermanent,
        Some("days") => match payload.duration_days {
            Some(d) => ExpiryUpdate::ExtendOrSetDays(d),
            None => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "duration_days is required when expiry_mode is 'days'",
                );
            }
        },
        Some(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Invalid expiry_mode (expected 'keep', 'permanent', or 'days')",
            );
        }
        None => match payload.duration_days {
            Some(d) => ExpiryUpdate::ExtendOrSetDays(d),
            None => ExpiryUpdate::SetPermanent,
        },
    };
    let label_update = match payload.label_action.as_deref() {
        None | Some("keep") => match payload.encrypted_admin_label {
            Some(ref s) if !s.trim().is_empty() && payload.label_action.is_none() => {
                LabelUpdate::Set(s.clone())
            }
            _ => LabelUpdate::Keep,
        },
        Some("clear") => LabelUpdate::Clear,
        Some("set") => match payload.encrypted_admin_label {
            Some(s) if !s.trim().is_empty() => LabelUpdate::Set(s),
            _ => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "encrypted_admin_label is required when label_action is 'set'",
                );
            }
        },
        Some(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Invalid label_action (expected 'keep', 'clear', or 'set')",
            );
        }
    };
    let now = unix_now();
    if let Err(e) = state.db.register_or_upgrade_user_admin(
        &state.config,
        &pk,
        payload.profile.trim(),
        payload.contact_email.as_deref(),
        expiry,
        label_update,
        now,
    ) {
        return db_err_to_response(e);
    }
    let _ = state.db.append_audit_log(
        "admin_api",
        "user_profile",
        &format_short_pubkey(&pk),
        &format!("profile={}", payload.profile.trim()),
        now,
    );
    match state.db.get_admin_user_summary(&state.config, &pk, now) {
        Ok(Some(summary)) => (StatusCode::OK, Json(summary)).into_response(),
        Ok(None) => json_error(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => db_err_to_response(e),
    }
}

#[derive(Deserialize)]
struct SetStatusPayload {
    status: AccountStatus,
}

async fn api_set_user_status(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Path(raw_pk): Path<String>,
    body: Body,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let Some(pk) = normalize_pubkey_hex(&raw_pk) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid pubkey hex");
    };
    let payload: SetStatusPayload = match read_admin_json(body).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let now = unix_now();
    if let Err(e) = state.db.set_user_status(&pk, payload.status.clone(), now) {
        return db_err_to_response(e);
    }
    let _ = state.db.append_audit_log(
        "admin_api",
        "user_status",
        &format_short_pubkey(&pk),
        &format!("status={:?}", payload.status),
        now,
    );
    match state.db.get_admin_user_summary(&state.config, &pk, now) {
        Ok(Some(summary)) => (StatusCode::OK, Json(summary)).into_response(),
        Ok(None) => json_error(StatusCode::NOT_FOUND, "User not found"),
        Err(e) => db_err_to_response(e),
    }
}

#[derive(Deserialize)]
struct SetLabelPayload {
    encrypted_admin_label: Option<String>,
}

async fn api_set_user_label(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Path(raw_pk): Path<String>,
    body: Body,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let Some(pk) = normalize_pubkey_hex(&raw_pk) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid pubkey hex");
    };
    let payload: SetLabelPayload = match read_admin_json(body).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let now = unix_now();
    match state.db.set_user_admin_label(
        &state.config,
        &pk,
        payload.encrypted_admin_label.as_deref(),
        now,
    ) {
        Ok(summary) => {
            let detail = if summary.encrypted_admin_label.is_some() {
                "updated"
            } else {
                "cleared"
            };
            let _ = state.db.append_audit_log(
                "admin_api",
                "user_label",
                &format_short_pubkey(&pk),
                detail,
                now,
            );
            (StatusCode::OK, Json(summary)).into_response()
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn api_delete_user(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Path(raw_pk): Path<String>,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let Some(pk) = normalize_pubkey_hex(&raw_pk) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid pubkey hex");
    };
    match state.db.delete_account_as_admin(&pk) {
        Ok(outcome) => {
            let _ = state.db.append_audit_log(
                "admin_api",
                "user_delete",
                &format_short_pubkey(&pk),
                &format!(
                    "slots={}, media={}, admin_members={}",
                    outcome.deleted_slots, outcome.deleted_media, outcome.deleted_admin_members
                ),
                unix_now(),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "deleted_account": outcome.deleted_account,
                    "deleted_slots": outcome.deleted_slots,
                    "deleted_media": outcome.deleted_media,
                    "deleted_admin_members": outcome.deleted_admin_members,
                })),
            )
                .into_response()
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn api_list_codes(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    match state.db.list_redeem_codes() {
        Ok(codes) => (StatusCode::OK, Json(serde_json::json!({ "codes": codes }))).into_response(),
        Err(e) => db_err_to_response(e),
    }
}

#[derive(Deserialize)]
struct CreateCodesPayload {
    #[serde(default = "default_code_count")]
    count: usize,
    profile: String,
    #[serde(default)]
    duration_days: Option<u32>,
    #[serde(default = "default_max_uses")]
    max_uses: u32,
    #[serde(default)]
    expires_in_days: Option<u32>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
}

fn default_code_count() -> usize {
    1
}
fn default_max_uses() -> u32 {
    1
}

async fn api_create_codes(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let payload: CreateCodesPayload = match read_admin_json(body).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if payload.duration_days == Some(0) {
        return json_error(StatusCode::BAD_REQUEST, "duration_days must be >= 1");
    }
    if payload.expires_in_days == Some(0) {
        return json_error(StatusCode::BAD_REQUEST, "expires_in_days must be >= 1");
    }
    let now = unix_now();
    match state.db.create_redeem_codes(
        &state.config,
        payload.count,
        payload.profile.trim(),
        payload.duration_days,
        payload.max_uses,
        payload.expires_in_days,
        payload.note,
        payload.prefix.as_deref(),
        now,
    ) {
        Ok(codes) => {
            let _ = state.db.append_audit_log(
                "admin_api",
                "codes_create",
                payload.profile.trim(),
                &format!("count={}, max_uses={}", codes.len(), payload.max_uses),
                now,
            );
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "codes": codes })),
            )
                .into_response()
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn api_delete_code(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Path(raw_code): Path<String>,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    match state.db.delete_redeem_code(&raw_code) {
        Ok(true) => {
            let _ = state.db.append_audit_log(
                "admin_api",
                "code_revoke",
                raw_code.trim(),
                "revoked",
                unix_now(),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({ "status": "ok", "deleted": true })),
            )
                .into_response()
        }
        Ok(false) => json_error(StatusCode::NOT_FOUND, "Redeem code not found"),
        Err(e) => db_err_to_response(e),
    }
}

async fn api_list_members(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    match state.db.list_admin_members_summary() {
        Ok(members) => (
            StatusCode::OK,
            Json(serde_json::json!({ "members": members })),
        )
            .into_response(),
        Err(e) => db_err_to_response(e),
    }
}

async fn api_get_lock_info(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let now = unix_now();
    let info = state.db.get_lock_info_json(&state.config, now);
    let counts = state.db.lock_bucket_count_and_inodes();
    match (info, counts) {
        (Ok(mut lock_json), Ok((used_buckets, used_inodes))) => {
            if let Some(obj) = lock_json.as_object_mut() {
                obj.insert(
                    "enabled".to_string(),
                    serde_json::json!(state.config.lock.enabled),
                );
                obj.insert("used_buckets".to_string(), serde_json::json!(used_buckets));
                obj.insert(
                    "max_buckets".to_string(),
                    serde_json::json!(state.config.lock.max_buckets),
                );
                obj.insert("used_inodes".to_string(), serde_json::json!(used_inodes));
            }
            (StatusCode::OK, Json(lock_json)).into_response()
        }
        (Err(e), _) | (_, Err(e)) => db_err_to_response(e),
    }
}

async fn api_run_lock_selftest(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    if !state.config.lock.enabled {
        return json_error(StatusCode::BAD_REQUEST, "Sync lock service is disabled");
    }
    let now = unix_now();
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || st.db.run_lock_selftest(&st.config, now)).await;
    match res {
        Ok(Ok(report)) => {
            let _ = state.db.append_audit_log(
                "admin_api",
                "lock_selftest",
                "lock",
                &format!("all_passed={}", report.all_passed),
                now,
            );
            (StatusCode::OK, Json(report)).into_response()
        }
        Ok(Err(e)) => db_err_to_response(e),
        Err(_) => db_err_to_response(DbError::Backend("Lock selftest task failed".to_string())),
    }
}

async fn api_run_lock_gc(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let now = unix_now();
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || st.db.run_lock_gc(now)).await;
    match res {
        Ok(Ok((purged_buckets, purged_entries))) => {
            let _ = state.db.append_audit_log(
                "admin_api",
                "lock_gc",
                "lock",
                &format!("buckets={}, entries={}", purged_buckets, purged_entries),
                now,
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "purged_buckets": purged_buckets,
                    "purged_entries": purged_entries,
                })),
            )
                .into_response()
        }
        Ok(Err(e)) => db_err_to_response(e),
        Err(_) => db_err_to_response(DbError::Backend("Lock GC task failed".to_string())),
    }
}

async fn api_run_maintenance(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    let now = unix_now();
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || st.run_maintenance_tracked(now)).await;
    match res {
        Ok(Ok(report)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "changed": report.changed(),
                "summary": report.summary(),
                "report": report,
            })),
        )
            .into_response(),
        Ok(Err(e)) => db_err_to_response(e),
        Err(_) => db_err_to_response(DbError::Backend("Maintenance task failed".to_string())),
    }
}

async fn api_test_notifications(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    if !state.config.notifications.enabled {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Notifications are disabled in configuration",
        );
    }
    let now = unix_now();
    match crate::notifier::send_test_notification(&state).await {
        Ok(detail) => {
            let _ = state.db.append_audit_log(
                "admin_api",
                "test_notification",
                "notifications",
                &detail,
                now,
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({ "status": "ok", "detail": detail })),
            )
                .into_response()
        }
        Err(err) => json_error(StatusCode::BAD_GATEWAY, &err),
    }
}

async fn api_list_audit(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = authorize_admin_api(&state, peer, &headers).await {
        return resp;
    }
    match state.db.list_audit_log() {
        Ok(entries) => (
            StatusCode::OK,
            Json(serde_json::json!({ "entries": entries })),
        )
            .into_response(),
        Err(e) => db_err_to_response(e),
    }
}
