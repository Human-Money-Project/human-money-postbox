use std::collections::BTreeMap;
use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;

#[derive(Clone, Copy)]
struct StrictJsonCheck {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictJsonCheck {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictJsonCheck {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("strict JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        self.deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if self.depth >= 128 {
            return Err(de::Error::custom("JSON depth exceeds maximum"));
        }
        while seq
            .next_element_seed(StrictJsonCheck {
                depth: self.depth + 1,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if self.depth >= 128 {
            return Err(de::Error::custom("JSON depth exceeds maximum"));
        }
        let mut seen = std::collections::HashSet::<String>::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            map.next_value_seed(StrictJsonCheck {
                depth: self.depth + 1,
            })?;
        }
        Ok(())
    }
}

/// Parses `bytes` as strict RFC-8259 JSON, rejecting duplicate object keys at any
/// nesting level, recursion deeper than 128, and trailing tokens after the root value.
pub(crate) fn parse_json_strict<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    StrictJsonCheck { depth: 0 }.deserialize(&mut de)?;
    de.end()?;
    serde_json::from_slice(bytes)
}

use crate::config::Config;
use crate::crypto::{
    check_timestamp_window, format_admin_post_lock_selftest_message,
    format_admin_post_test_mail_message, format_admin_put_config_message,
    format_admin_put_lock_delegate_message, format_admin_put_members_message,
    format_admin_put_revoke_message, format_admin_status_message, format_delete_account_message,
    normalize_pubkey_hex, parse_member_message, sha256_hex, unix_now,
    validate_admin_member_channel, validate_channel, validate_nonce_hex, verify_ed25519_hex,
    verify_revocation_notice, RevocationNotice,
};
use crate::db::{
    channel_companion, normalize_etag, AdminConfigOverrides, CompanionPrecondition,
    ConditionalPrecondition,
};
use crate::locks::{LockBatchRequest, LockDelegation, LockTicketRequest, TicketCallerAuth};
use crate::ratelimit::extract_client_ip;
use crate::state::{db_err_to_response, json_error, AppState};

pub fn sync_router(cfg: &Config) -> Router<AppState> {
    let data_route = format!("/{}/:filename", cfg.server.data_dir);
    let lock_read_route = format!("/{}/locks/:quarter/:bucket/:filename", cfg.server.data_dir);
    Router::new()
        .route("/sync.php", any(handle_sync_endpoint))
        .route("/sync", any(handle_sync_endpoint))
        .route(&lock_read_route, any(handle_static_lock))
        .route(&data_route, any(handle_static_data))
}

#[derive(Deserialize)]
struct PutMembersPayload {
    pubkeys: Vec<String>,
}

#[derive(Deserialize)]
struct PutAdminConfigPayload {
    max_total_storage_mb: u64,
    max_members: usize,
    max_user_storage_mb: u64,
}

async fn handle_sync_endpoint(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    req: Request<Body>,
) -> Response {
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let uri = parts.uri;
    let headers = parts.headers;

    let peer_addr = peer.map(|ConnectInfo(s)| s);
    let client_ip = extract_client_ip(peer_addr, &headers, state.config.server.trusted_proxy_hops);

    let query_params = parse_query_map(&uri);
    let activity_cat = classify_sync_activity(&method, &query_params, &headers);

    let resp = match method {
        Method::GET => {
            if query_params.is_empty() && accept_allows_html(&headers) {
                crate::web_routes::render_sync_landing_html_response(&state)
            } else if query_params.contains_key("info") && query_params.len() == 1 {
                handle_get_info(&state).await
            } else if query_params.contains_key("status") && query_params.len() == 1 {
                handle_get_status(&state, &headers).await
            } else if query_params.contains_key("lock_selftest") && query_params.len() == 1 {
                handle_get_lock_selftest(&state).await
            } else if query_params.contains_key("post_salt")
                && query_params.contains_key("slot")
                && query_params.len() == 2
            {
                let slot = query_params.get("slot").map(String::as_str).unwrap_or("");
                handle_get_post_salt(&state, slot).await
            } else if query_params.contains_key("post_inbox") && query_params.len() == 1 {
                handle_get_post_inbox(&state, &headers, body).await
            } else {
                method_not_allowed()
            }
        }
        Method::HEAD => {
            if !query_params.is_empty() {
                return method_not_allowed();
            }
            handle_head(&state, &headers).await
        }
        Method::PUT => {
            if query_params.contains_key("members")
                && query_params
                    .keys()
                    .all(|k| k == "members" || k == "channel")
            {
                let channel = query_params
                    .get("channel")
                    .map(|s| s.as_str())
                    .unwrap_or("");
                handle_put_members(&state, &headers, channel, body).await
            } else if query_params.contains_key("admin_config") && query_params.len() == 1 {
                handle_put_admin_config(&state, &headers, body).await
            } else if query_params.contains_key("revoke") && query_params.len() == 1 {
                handle_put_revoke(&state, &headers, body).await
            } else if query_params.contains_key("lock_delegate") && query_params.len() == 1 {
                handle_put_lock_delegate(&state, &headers, body).await
            } else if query_params.contains_key("post_acl") && query_params.len() == 1 {
                handle_put_post_acl(&state, &headers, body).await
            } else if query_params.is_empty() {
                handle_put_slot(&state, &headers, body).await
            } else {
                method_not_allowed()
            }
        }
        Method::POST => {
            if query_params.contains_key("lock_ticket") && query_params.len() == 1 {
                handle_post_lock_ticket(&state, &headers, body).await
            } else if query_params.contains_key("lock_selftest") && query_params.len() == 1 {
                handle_post_lock_selftest(&state, &headers, body).await
            } else if query_params.contains_key("lock") && query_params.len() == 1 {
                handle_post_lock(&state, body).await
            } else if query_params.contains_key("post_deposit")
                && query_params.contains_key("slot")
                && query_params.len() == 2
            {
                let slot = query_params.get("slot").map(String::as_str).unwrap_or("");
                handle_post_deposit(&state, &headers, slot, client_ip, body).await
            } else if query_params.contains_key("post_ack") && query_params.len() == 1 {
                handle_post_ack(&state, &headers, body).await
            } else if query_params.contains_key("admin_test_mail") && query_params.len() == 1 {
                handle_post_admin_test_mail(&state, &headers, body).await
            } else {
                method_not_allowed()
            }
        }
        Method::DELETE => {
            if query_params.contains_key("account") && query_params.len() == 1 {
                handle_delete_account(&state, &headers, body).await
            } else if query_params.is_empty() {
                handle_delete_slot(&state, &headers, body).await
            } else {
                method_not_allowed()
            }
        }
        _ => method_not_allowed(),
    };
    if let Some(cat) = activity_cat {
        let status = resp.status();
        if status.is_success() || status == StatusCode::NOT_MODIFIED {
            state.metrics.record_activity(cat);
        }
    }
    resp
}

fn classify_sync_activity(
    method: &Method,
    query_params: &BTreeMap<String, String>,
    headers: &HeaderMap,
) -> Option<crate::metrics::ActivityCategory> {
    use crate::metrics::{activity_category_from_channel, ActivityCategory};
    match *method {
        Method::GET => {
            if (query_params.contains_key("post_salt")
                && query_params.contains_key("slot")
                && query_params.len() == 2)
                || (query_params.contains_key("post_inbox") && query_params.len() == 1)
            {
                Some(ActivityCategory::Post)
            } else {
                None
            }
        }
        Method::POST => {
            if (query_params.contains_key("lock") || query_params.contains_key("lock_ticket"))
                && query_params.len() == 1
            {
                Some(ActivityCategory::Lock)
            } else if (query_params.contains_key("post_deposit")
                && query_params.contains_key("slot")
                && query_params.len() == 2)
                || (query_params.contains_key("post_ack") && query_params.len() == 1)
            {
                Some(ActivityCategory::Post)
            } else {
                None
            }
        }
        Method::PUT => {
            if query_params.contains_key("post_acl") && query_params.len() == 1 {
                Some(ActivityCategory::Post)
            } else if query_params.is_empty() {
                headers
                    .get("x-channel")
                    .and_then(|v| v.to_str().ok())
                    .and_then(activity_category_from_channel)
            } else {
                None
            }
        }
        Method::HEAD | Method::DELETE => {
            if query_params.is_empty() {
                headers
                    .get("x-channel")
                    .and_then(|v| v.to_str().ok())
                    .and_then(activity_category_from_channel)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn accept_allows_html(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    for part in raw.split(',') {
        let mut segs = part.split(';');
        let media = segs.next().unwrap_or("").trim().to_ascii_lowercase();
        if media != "text/html" {
            continue;
        }
        let mut q_non_zero = true;
        for param in segs {
            let p = param.trim();
            if let Some(val) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                if let Ok(parsed) = val.trim().parse::<f32>() {
                    q_non_zero = parsed > 0.0;
                }
            }
        }
        if q_non_zero {
            return true;
        }
    }
    false
}

fn method_not_allowed() -> Response {
    let mut resp = json_error(
        StatusCode::METHOD_NOT_ALLOWED,
        "Method or query not allowed",
    );
    resp.headers_mut().insert(
        header::ALLOW,
        HeaderValue::from_static("GET, HEAD, PUT, DELETE, POST"),
    );
    resp
}

async fn handle_get_info(state: &AppState) -> Response {
    let revocation = match state.db.get_revocation() {
        Ok(r) => r,
        Err(e) => return db_err_to_response(e),
    };
    let lock_info = match state.db.get_lock_info_json(&state.config, unix_now()) {
        Ok(v) => v,
        Err(e) => return db_err_to_response(e),
    };
    let mut payload = serde_json::json!({
        "protocol_version": crate::SYNC_PROTOCOL_VERSION,
        "drop_pub": state.db.effective_drop_pub(&state.config),
        "read_url": state.config.read_url(),
        "register_url": state.config.register_url(),
        "channels": state.config.supported_channels(),
        "revocation": revocation,
        "lock": lock_info,
    });
    if state.config.mode.enable_public_registration {
        let gates: Vec<String> = state
            .config
            .mode
            .registration_gates
            .iter()
            .filter(|g| state.config.gate_enabled(g))
            .cloned()
            .collect();
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "registration".to_string(),
                serde_json::json!({
                    "gates": gates,
                    "pow_difficulty_bits": state.config.security.pow_difficulty_bits,
                }),
            );
        }
    }
    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn handle_get_status(state: &AppState, headers: &HeaderMap) -> Response {
    let Ok((pubkey, ts, nonce, sig)) = extract_drop_auth_headers(headers) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid auth headers");
    };
    if state.db.effective_admin_pubkey(&state.config).as_deref() != Some(pubkey.as_str()) {
        return json_error(StatusCode::FORBIDDEN, "Admin pubkey required");
    }
    let now = unix_now();
    if !check_timestamp_window(ts, now) {
        return json_error(StatusCode::UNAUTHORIZED, "Timestamp outside allowed window");
    }
    let msg = format_admin_status_message(ts, &nonce);
    if !verify_ed25519_hex(&pubkey, &sig, msg.as_bytes()) {
        return json_error(StatusCode::UNAUTHORIZED, "Invalid admin signature");
    }
    match state.db.check_and_consume_nonce(&nonce, now) {
        Ok(true) => {}
        Ok(false) => return json_error(StatusCode::CONFLICT, "Nonce already used"),
        Err(e) => return db_err_to_response(e),
    }
    match state.db.admin_status(&state.config, now) {
        Ok(status) => {
            let mut resp = (StatusCode::OK, Json(status)).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_head(state: &AppState, headers: &HeaderMap) -> Response {
    let Some(pubkey) = headers
        .get("x-drop-pubkey")
        .and_then(|v| v.to_str().ok())
        .and_then(normalize_pubkey_hex)
    else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid X-Drop-Pubkey");
    };

    let now = unix_now();
    if let Some(resp) = check_effectively_revoked_response(state, now, true) {
        return resp;
    }

    let channel = match optional_header_str(headers, "x-channel") {
        Ok(Some(raw)) => match validate_channel(raw).or_else(|| {
            (raw.trim() == "lock" && state.config.lock.enabled).then(|| "lock".to_string())
        }) {
            Some(ch) => Some(ch),
            None => return json_error(StatusCode::BAD_REQUEST, "Invalid X-Channel"),
        },
        Ok(None) => None,
        Err(()) => return json_error(StatusCode::BAD_REQUEST, "Invalid X-Channel"),
    };

    let media_id = match optional_header_str(headers, "x-media-id") {
        Ok(Some(raw)) => match normalize_pubkey_hex(raw) {
            Some(m) => Some(m),
            None => return json_error(StatusCode::BAD_REQUEST, "Invalid X-Media-Id"),
        },
        Ok(None) => None,
        Err(()) => return json_error(StatusCode::BAD_REQUEST, "Invalid X-Media-Id"),
    };

    let cap = match state.db.head_capability(
        &state.config,
        &pubkey,
        channel.as_deref(),
        media_id.as_deref(),
        now,
    ) {
        Ok(c) => c,
        Err(e) => return db_err_to_response(e),
    };

    let mut resp = StatusCode::OK.into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    insert_header_str(
        h,
        "X-Drop-Authorized",
        if cap.authorized { "true" } else { "false" },
    );
    if !cap.allowed_channels.is_empty() {
        insert_header_str(h, "X-Drop-Channels", &cap.allowed_channels.join(","));
    }
    if let Some(max_b) = cap.channel_max_bytes {
        insert_header_str(h, "X-Channel-Max-Bytes", &max_b.to_string());
    }
    if let Some(ttl) = cap.channel_ttl_days {
        insert_header_str(h, "X-Channel-Ttl-Days", &ttl.to_string());
    }
    if let Some(occ) = cap.slot_occupied {
        insert_header_str(h, "X-Slot-Occupied", if occ { "true" } else { "false" });
    }
    if let Some(ref etag) = cap.slot_etag {
        insert_header_str(h, "ETag", &format!("\"{}\"", etag));
    }
    if let Some(mc) = cap.media_max_count {
        insert_header_str(h, "X-Media-Max-Count", &mc.to_string());
    }
    if let Some(mb) = cap.media_max_user_bytes {
        insert_header_str(h, "X-Media-Max-Bytes", &mb.to_string());
    }
    insert_header_str(h, "X-Media-Count", &cap.media_used_count.to_string());
    insert_header_str(h, "X-Media-Bytes", &cap.media_used_bytes.to_string());
    resp
}

async fn handle_put_members(
    state: &AppState,
    headers: &HeaderMap,
    raw_channel: &str,
    body: Body,
) -> Response {
    if !state.config.mode.enable_admin_app {
        return json_error(
            StatusCode::FORBIDDEN,
            "Admin app member management disabled",
        );
    }
    let Some(channel) = validate_admin_member_channel(raw_channel) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Missing or invalid channel query parameter",
        );
    };
    let (bytes, now) = match verify_admin_request_with_body(
        state,
        headers,
        body,
        8 * 1024 * 1024,
        |ts, nonce, body_hash| format_admin_put_members_message(&channel, ts, nonce, body_hash),
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let payload: PutMembersPayload = match parse_json_strict(&bytes) {
        Ok(p) => p,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid members JSON"),
    };

    let mut clean_pks = Vec::with_capacity(payload.pubkeys.len());
    for raw_pk in &payload.pubkeys {
        let Some(norm) = normalize_pubkey_hex(raw_pk) else {
            return json_error(StatusCode::BAD_REQUEST, "Invalid member pubkey hex");
        };
        clean_pks.push(norm);
    }

    match state
        .db
        .put_admin_members(&state.config, &channel, &clean_pks, now)
    {
        Ok(count) => {
            let _ = state.db.append_audit_log(
                "admin_app",
                "put_members",
                &channel,
                &format!("members={}", count),
                now,
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "channel": channel,
                    "members": count,
                })),
            )
                .into_response()
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_put_admin_config(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    if !state.config.mode.enable_admin_app {
        return json_error(StatusCode::FORBIDDEN, "Admin app management disabled");
    }
    let (bytes, now) = match verify_admin_request_with_body(
        state,
        headers,
        body,
        16 * 1024,
        format_admin_put_config_message,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let payload: PutAdminConfigPayload = match parse_json_strict(&bytes) {
        Ok(p) => p,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid admin_config JSON"),
    };

    if payload.max_members == 0 || payload.max_members > 100_000 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "max_members must be between 1 and 100000",
        );
    }
    if payload.max_user_storage_mb < 10 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "max_user_storage_mb must be at least 10 MB",
        );
    }
    if payload.max_total_storage_mb < payload.max_user_storage_mb
        || payload.max_total_storage_mb > 10_485_760
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "max_total_storage_mb must be between max_user_storage_mb and 10485760 MB",
        );
    }

    let ov = AdminConfigOverrides {
        max_total_storage_mb: payload.max_total_storage_mb,
        max_members: payload.max_members,
        max_user_storage_mb: payload.max_user_storage_mb,
    };
    if let Err(e) = state.db.set_admin_config_overrides(&ov) {
        return db_err_to_response(e);
    }
    let _ = state.db.append_audit_log(
        "admin_app",
        "put_admin_config",
        "config",
        &format!(
            "total_mb={}, max_members={}, user_mb={}",
            ov.max_total_storage_mb, ov.max_members, ov.max_user_storage_mb
        ),
        now,
    );

    match state.db.admin_status(&state.config, now) {
        Ok(status) => {
            let mut resp = (StatusCode::OK, Json(status)).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_put_revoke(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    let (bytes, _now) = match verify_admin_request_with_body(
        state,
        headers,
        body,
        64 * 1024,
        format_admin_put_revoke_message,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let val: serde_json::Value = match parse_json_strict(&bytes) {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid revocation JSON"),
    };

    let notice_val = val.get("notice").unwrap_or(&val);
    let missing_or_zero_effective_at = notice_val.is_null()
        || notice_val.as_object().is_some_and(|obj| {
            obj.get("effective_at")
                .is_none_or(|v| v.is_null() || v.as_u64() == Some(0))
        });

    let should_clear = val.is_null()
        || val.get("clear").and_then(|v| v.as_bool()) == Some(true)
        || val.get("revoked").and_then(|v| v.as_bool()) == Some(false)
        || missing_or_zero_effective_at;

    if should_clear {
        return match state.db.set_revocation(None) {
            Ok(()) => {
                let _ = state.db.append_audit_log(
                    "admin_app",
                    "revoke_clear",
                    "revocation",
                    "cleared",
                    unix_now(),
                );
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "status": "ok", "revoked": false })),
                )
                    .into_response()
            }
            Err(e) => db_err_to_response(e),
        };
    }

    let mut notice: RevocationNotice = match serde_json::from_value(notice_val.clone()) {
        Ok(n) => n,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid revocation notice fields"),
    };

    notice.drop_pub = notice.drop_pub.to_ascii_lowercase();
    notice.signature = notice.signature.to_ascii_lowercase();
    if notice.reason.as_deref() == Some("") {
        notice.reason = None;
    }
    if let Some(ref mut rep) = notice.replacement {
        rep.drop_pub = rep.drop_pub.to_ascii_lowercase();
    }

    let base = state
        .config
        .server
        .public_base_url
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let expected_write_url = format!("{}/sync.php", base);
    let Some(effective_admin) = state.db.effective_admin_pubkey(&state.config) else {
        return json_error(StatusCode::FORBIDDEN, "Admin pubkey required");
    };
    if let Err(err) = verify_revocation_notice(&notice, &effective_admin, &expected_write_url) {
        return json_error(StatusCode::BAD_REQUEST, &err);
    }

    if let Some(ref rep) = notice.replacement {
        let own_sync_php = format!("{}/sync.php", base);
        let own_sync = format!("{}/sync", base);
        let own_read = state
            .config
            .read_url()
            .trim_end_matches('/')
            .to_ascii_lowercase();
        let w = rep.write_url.trim_end_matches('/').to_ascii_lowercase();
        let r = rep.read_url.trim_end_matches('/').to_ascii_lowercase();
        if (!base.is_empty()
            && (w == own_sync_php || w == own_sync || r == own_sync_php || r == own_sync))
            || w == own_read
            || r == own_read
        {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Revocation replacement URLs must not point back to this server",
            );
        }
    }

    match state.db.get_revocation() {
        Ok(Some(existing)) if notice.issued_at <= existing.issued_at => {
            return json_error(
                StatusCode::CONFLICT,
                "Conflict: revocation issued_at must be strictly greater than existing notice",
            );
        }
        Ok(_) => {}
        Err(e) => return db_err_to_response(e),
    }

    match state.db.set_revocation(Some(&notice)) {
        Ok(()) => {
            let _ = state.db.append_audit_log(
                "admin_app",
                "revoke_set",
                "revocation",
                &format!(
                    "effective_at={}, replacement={}",
                    notice.effective_at,
                    notice.replacement.is_some()
                ),
                unix_now(),
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "revoked": true,
                    "revocation": notice,
                })),
            )
                .into_response()
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_put_slot(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    let now = unix_now();
    if let Some(resp) = check_effectively_revoked_response(state, now, false) {
        return resp;
    }

    let Ok((pubkey, ts, nonce, sig)) = extract_drop_auth_headers(headers) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid auth headers");
    };

    let Some(channel) = headers
        .get("x-channel")
        .and_then(|v| v.to_str().ok())
        .and_then(validate_channel)
    else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid X-Channel");
    };
    if channel == "post" {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Channel 'post' uses ?post_acl and ?post_deposit",
        );
    }

    if !check_timestamp_window(ts, now) {
        return json_error(StatusCode::UNAUTHORIZED, "Timestamp outside allowed window");
    }

    let (target, media_id_opt) = if channel == "media" {
        let Ok(Some(mid)) =
            optional_header_str(headers, "x-media-id").map(|o| o.and_then(normalize_pubkey_hex))
        else {
            return json_error(StatusCode::BAD_REQUEST, "Missing or invalid X-Media-Id");
        };
        (format!("media:{}", mid), Some(mid))
    } else {
        match optional_header_str(headers, "x-media-id") {
            Ok(Some(_)) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "X-Media-Id is only valid on media channel",
                );
            }
            Ok(None) => {}
            Err(()) => return json_error(StatusCode::BAD_REQUEST, "Invalid X-Media-Id"),
        }
        (channel.clone(), None)
    };

    let companion_precondition = {
        let vals: Vec<_> = headers.get_all("x-if-companion-match").iter().collect();
        if vals.is_empty() {
            CompanionPrecondition::None
        } else {
            if channel_companion(&channel).is_none() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "X-If-Companion-Match is only valid on backup and backup_delta channels",
                );
            }
            if vals.len() > 1 {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "Duplicate X-If-Companion-Match headers",
                );
            }
            let Ok(raw) = vals[0].to_str() else {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "Invalid X-If-Companion-Match header",
                );
            };
            match CompanionPrecondition::parse_strict(raw) {
                Ok(p) => p,
                Err(e) => return db_err_to_response(e),
            }
        }
    };

    // Enforce channel membership and resolve exact per-channel byte budget BEFORE buffering body.
    let access = match state.db.resolve_member_access(&state.config, &pubkey, now) {
        Ok(Some(a)) if a.allowed_channels.contains(&channel) => a,
        Ok(_) => return json_error(StatusCode::FORBIDDEN, "Pubkey not authorized for channel"),
        Err(e) => return db_err_to_response(e),
    };
    let channel_max_bytes = if channel == "media" {
        access
            .profile
            .channels
            .get("media")
            .map(|q| q.max_bytes)
            .unwrap_or(state.config.media.max_bytes)
    } else {
        let Some(ch_quota) = access.profile.channels.get(&channel) else {
            return json_error(StatusCode::FORBIDDEN, "Channel disabled in profile");
        };
        ch_quota.max_bytes
    };

    if let Some(content_len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if content_len > channel_max_bytes {
            return json_error(StatusCode::PAYLOAD_TOO_LARGE, "Payload too large");
        }
    }

    let bytes = match axum::body::to_bytes(body, channel_max_bytes).await {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::PAYLOAD_TOO_LARGE, "Payload too large"),
    };
    if bytes.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "Empty payload");
    }

    let body_hash = sha256_hex(&bytes);
    let canonical = parse_member_message("PUT", &target, ts, &nonce, &body_hash);
    if !verify_ed25519_hex(&pubkey, &sig, canonical.as_bytes()) {
        return json_error(StatusCode::UNAUTHORIZED, "Invalid signature");
    }
    let pk_allowed = if channel == "seal" {
        state.rate_limiter.allow_seal_pubkey(&pubkey)
    } else {
        state.rate_limiter.allow_pubkey(&pubkey)
    };
    if !pk_allowed {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "Pubkey rate limit exceeded");
    }

    // Read-only ownership/auth pre-check before consuming nonce so random non-members
    // cannot force NONCES write txns/fsyncs (ex-members owning leftover data stay allowed).
    match state.db.can_attempt_delete(
        &state.config,
        &pubkey,
        &channel,
        media_id_opt.as_deref(),
        now,
    ) {
        Ok(true) => {}
        Ok(false) => return json_error(StatusCode::FORBIDDEN, "Not authorized"),
        Err(e) => return db_err_to_response(e),
    }

    match state.db.check_and_consume_nonce(&nonce, now) {
        Ok(true) => {}
        Ok(false) => return json_error(StatusCode::CONFLICT, "Nonce already used"),
        Err(e) => return db_err_to_response(e),
    }

    let if_match = join_header_values(headers, header::IF_MATCH);
    let if_none_match = join_header_values(headers, header::IF_NONE_MATCH);
    let precondition =
        ConditionalPrecondition::from_headers(if_match.as_deref(), if_none_match.as_deref());

    let outcome = if let Some(ref mid) = media_id_opt {
        state
            .db
            .put_media(&state.config, &pubkey, mid, &bytes, &precondition, now)
    } else {
        state.db.put_slot_with_companion(
            &state.config,
            &pubkey,
            &channel,
            &bytes,
            &precondition,
            &companion_precondition,
            now,
        )
    };

    match outcome {
        Ok(out) => {
            let etag = out.etag.clone();
            let mut body_json = serde_json::json!({
                "status": "ok",
                "channel": out.channel,
                "bytes": out.bytes,
                "etag": out.etag,
                "evicted_media": out.evicted_media,
                "companion_cleared": out.companion_cleared,
            });
            if media_id_opt.is_none() {
                match state.db.sign_slot_ack(&pubkey, &channel, &etag, now) {
                    Ok(ack) => {
                        body_json["slot_ack"] = ack;
                    }
                    Err(e) => return db_err_to_response(e),
                }
            }
            let mut resp = (StatusCode::OK, Json(body_json)).into_response();
            insert_header_str(resp.headers_mut(), "ETag", &format!("\"{}\"", etag));
            resp
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_delete_slot(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    let now = unix_now();
    if let Some(resp) = check_effectively_revoked_response(state, now, false) {
        return resp;
    }

    let Ok((pubkey, ts, nonce, sig)) = extract_drop_auth_headers(headers) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid auth headers");
    };

    let Some(channel) = headers
        .get("x-channel")
        .and_then(|v| v.to_str().ok())
        .and_then(validate_channel)
    else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid X-Channel");
    };
    if channel == "post" {
        return json_error(StatusCode::BAD_REQUEST, "Channel 'post' uses ?post_ack");
    }

    if !check_timestamp_window(ts, now) {
        return json_error(StatusCode::UNAUTHORIZED, "Timestamp outside allowed window");
    }

    let (target, media_id_opt) = if channel == "media" {
        let media_id = match optional_header_str(headers, "x-media-id") {
            Ok(Some(raw)) => match normalize_pubkey_hex(raw) {
                Some(m) => Some(m),
                None => return json_error(StatusCode::BAD_REQUEST, "Invalid X-Media-Id"),
            },
            Ok(None) => None,
            Err(()) => return json_error(StatusCode::BAD_REQUEST, "Invalid X-Media-Id"),
        };
        let target = match &media_id {
            Some(mid) => format!("media:{}", mid),
            None => "media".to_string(),
        };
        (target, media_id)
    } else {
        (channel.clone(), None)
    };

    let bytes = match axum::body::to_bytes(body, 4096).await {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid DELETE body"),
    };
    let body_hash = sha256_hex(&bytes);
    let canonical = parse_member_message("DELETE", &target, ts, &nonce, &body_hash);
    if !verify_ed25519_hex(&pubkey, &sig, canonical.as_bytes()) {
        return json_error(StatusCode::UNAUTHORIZED, "Invalid signature");
    }
    let pk_allowed = if channel == "seal" {
        state.rate_limiter.allow_seal_pubkey(&pubkey)
    } else {
        state.rate_limiter.allow_pubkey(&pubkey)
    };
    if !pk_allowed {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "Pubkey rate limit exceeded");
    }

    // Read-only ownership/auth pre-check before consuming nonce so random non-members
    // cannot force NONCES write txns/fsyncs (ex-members owning leftover data stay allowed).
    match state.db.can_attempt_delete(
        &state.config,
        &pubkey,
        &channel,
        media_id_opt.as_deref(),
        now,
    ) {
        Ok(true) => {}
        Ok(false) => return json_error(StatusCode::FORBIDDEN, "Not authorized"),
        Err(e) => return db_err_to_response(e),
    }

    match state.db.check_and_consume_nonce(&nonce, now) {
        Ok(true) => {}
        Ok(false) => return json_error(StatusCode::CONFLICT, "Nonce already used"),
        Err(e) => return db_err_to_response(e),
    }

    if channel == "media" {
        match state
            .db
            .delete_media(&state.config, &pubkey, media_id_opt.as_deref(), now)
        {
            Ok(deleted) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "channel": "media",
                    "deleted": deleted,
                })),
            )
                .into_response(),
            Err(e) => db_err_to_response(e),
        }
    } else {
        match state.db.delete_slot(&state.config, &pubkey, &channel, now) {
            Ok(()) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "channel": channel,
                })),
            )
                .into_response(),
            Err(e) => db_err_to_response(e),
        }
    }
}

async fn handle_delete_account(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    let Ok((pubkey, ts, nonce, sig)) = extract_drop_auth_headers(headers) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid auth headers");
    };
    let now = unix_now();
    if !check_timestamp_window(ts, now) {
        return json_error(StatusCode::UNAUTHORIZED, "Timestamp outside allowed window");
    }
    let bytes = match axum::body::to_bytes(body, 1024).await {
        Ok(b) => b,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "DELETE ?account body must be empty",
            )
        }
    };
    if !bytes.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "DELETE ?account body must be empty",
        );
    }

    let msg = format_delete_account_message(ts, &nonce);
    if !verify_ed25519_hex(&pubkey, &sig, msg.as_bytes()) {
        return json_error(StatusCode::UNAUTHORIZED, "Invalid signature");
    }
    if !state.rate_limiter.allow_pubkey(&pubkey) {
        return json_error(StatusCode::TOO_MANY_REQUESTS, "Pubkey rate limit exceeded");
    }

    // Skip nonce + write-txn fsyncs for unknown keys with zero footprint (preserves 200 no-op).
    match state.db.has_pubkey_footprint(&pubkey) {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "deleted_account": pubkey,
                    "deleted_slots": 0,
                    "deleted_media": 0,
                })),
            )
                .into_response();
        }
        Err(e) => return db_err_to_response(e),
    }

    match state.db.check_and_consume_nonce(&nonce, now) {
        Ok(true) => {}
        Ok(false) => return json_error(StatusCode::CONFLICT, "Nonce already used"),
        Err(e) => return db_err_to_response(e),
    }

    match state.db.delete_account_as_self(&pubkey, now) {
        Ok(outcome) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "deleted_account": pubkey,
                "deleted_slots": outcome.deleted_slots,
                "deleted_media": outcome.deleted_media,
            })),
        )
            .into_response(),
        Err(e) => db_err_to_response(e),
    }
}

async fn verify_admin_request_with_body<F>(
    state: &AppState,
    headers: &HeaderMap,
    body: Body,
    max_body_bytes: usize,
    format_msg: F,
) -> Result<(Vec<u8>, u64), Response>
where
    F: FnOnce(i64, &str, &str) -> String,
{
    let Ok((pubkey, ts, nonce, sig)) = extract_drop_auth_headers(headers) else {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "Missing or invalid auth headers",
        ));
    };
    if state.db.effective_admin_pubkey(&state.config).as_deref() != Some(pubkey.as_str()) {
        return Err(json_error(StatusCode::FORBIDDEN, "Admin pubkey required"));
    }
    let now = unix_now();
    if !check_timestamp_window(ts, now) {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "Timestamp outside allowed window",
        ));
    }
    let bytes = match axum::body::to_bytes(body, max_body_bytes).await {
        Ok(b) => b.to_vec(),
        Err(_) => {
            return Err(json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request body too large",
            ));
        }
    };
    let body_hash = sha256_hex(&bytes);
    let msg = format_msg(ts, &nonce, &body_hash);
    if !verify_ed25519_hex(&pubkey, &sig, msg.as_bytes()) {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "Invalid admin signature",
        ));
    }
    match state.db.check_and_consume_nonce(&nonce, now) {
        Ok(true) => Ok((bytes, now)),
        Ok(false) => Err(json_error(StatusCode::CONFLICT, "Nonce already used")),
        Err(e) => Err(db_err_to_response(e)),
    }
}

async fn handle_get_lock_selftest(state: &AppState) -> Response {
    match state.db.get_or_run_lock_selftest(&state.config, unix_now()) {
        Ok(report) => {
            let mut resp = (StatusCode::OK, Json(report)).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_post_lock_selftest(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    if !state.config.lock.enabled {
        return json_error(StatusCode::NOT_FOUND, "Lock channel is disabled");
    }
    let (_bytes, now) = match verify_admin_request_with_body(
        state,
        headers,
        body,
        4096,
        format_admin_post_lock_selftest_message,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    match state.db.run_lock_selftest(&state.config, now) {
        Ok(report) => {
            let _ = state.db.append_audit_log(
                "admin_app",
                "lock_selftest",
                "lock",
                &format!("all_passed={}", report.all_passed),
                now,
            );
            let mut resp = (StatusCode::OK, Json(report)).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_post_admin_test_mail(
    state: &AppState,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    if !state.config.mode.enable_admin_app {
        return json_error(StatusCode::FORBIDDEN, "Admin app management disabled");
    }
    let (_bytes, now) = match verify_admin_request_with_body(
        state,
        headers,
        body,
        4096,
        format_admin_post_test_mail_message,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    if !state.config.notifications.enabled {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Notifications are disabled in configuration",
        );
    }
    if state.config.notifications.admin_email.trim().is_empty()
        && state.config.notifications.webhook_url.trim().is_empty()
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "No notification target configured (set notifications.admin_email and/or notifications.webhook_url)",
        );
    }
    match crate::notifier::send_test_notification(state).await {
        Ok(detail) => {
            let _ = state.db.append_audit_log(
                "admin_app",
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
        Err(err) => {
            let _ = state.db.append_audit_log(
                "admin_app",
                "test_notification_failed",
                "notifications",
                "delivery failed",
                now,
            );
            json_error(StatusCode::BAD_GATEWAY, &err)
        }
    }
}

async fn handle_put_lock_delegate(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    if !state.config.lock.enabled {
        return json_error(StatusCode::NOT_FOUND, "Lock channel is disabled");
    }
    let (bytes, now) = match verify_admin_request_with_body(
        state,
        headers,
        body,
        16 * 1024,
        format_admin_put_lock_delegate_message,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let del: LockDelegation = match parse_json_strict(&bytes) {
        Ok(d) => d,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid lock delegation JSON"),
    };

    match state.db.set_lock_delegation(&state.config, del, now) {
        Ok(saved) => {
            let _ = state.db.append_audit_log(
                "admin_app",
                "lock_delegate",
                "lock",
                "delegation updated",
                now,
            );
            (StatusCode::OK, Json(saved)).into_response()
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_post_lock_ticket(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    let now = unix_now();
    // Check active revocation BEFORE `lock.enabled` so retired hosts with `lock.enabled = false`
    // and deleted private lock keys still serve HTTP 410 + signed SyncRevocationNotice.
    match revocation_state_at(state, now) {
        Ok(RevocationState::Revoked(notice)) => return gone_revoked_response(Some(*notice), false),
        Ok(RevocationState::Draining) => {
            if !state.config.lock.enabled {
                return json_error(StatusCode::NOT_FOUND, "Lock channel is disabled");
            }
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({ "error": "server_draining" })),
            )
                .into_response();
        }
        Ok(RevocationState::Active) => {}
        Err(e) => return db_err_to_response(e),
    }
    if !state.config.lock.enabled {
        return json_error(StatusCode::NOT_FOUND, "Lock channel is disabled");
    }

    let has_any_auth_header = headers.contains_key("x-drop-pubkey")
        || headers.contains_key("x-drop-timestamp")
        || headers.contains_key("x-drop-nonce")
        || headers.contains_key("x-drop-signature");

    let parsed_auth = if has_any_auth_header {
        let Ok((pubkey, ts, nonce, sig)) = extract_drop_auth_headers(headers) else {
            return json_error(StatusCode::BAD_REQUEST, "Missing or invalid auth headers");
        };
        Some((pubkey, ts, nonce, sig))
    } else {
        None
    };

    let bytes = match axum::body::to_bytes(body, 16 * 1024).await {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::PAYLOAD_TOO_LARGE, "Ticket request too large"),
    };

    if let Some((ref pubkey, ts, ref nonce, ref sig)) = parsed_auth {
        if !check_timestamp_window(ts, now) {
            return json_error(StatusCode::UNAUTHORIZED, "Timestamp outside allowed window");
        }
        let body_hash = sha256_hex(&bytes);
        let msg = parse_member_message("POST", "lock_ticket", ts, nonce, &body_hash);
        if !verify_ed25519_hex(pubkey, sig, msg.as_bytes()) {
            return json_error(StatusCode::UNAUTHORIZED, "Invalid request signature");
        }
        if !state.rate_limiter.allow_pubkey(pubkey) {
            return json_error(StatusCode::TOO_MANY_REQUESTS, "Pubkey rate limit exceeded");
        }
    }

    let req: LockTicketRequest = match parse_json_strict(&bytes) {
        Ok(r) => r,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid lock_ticket JSON"),
    };

    let caller = match &parsed_auth {
        Some((pubkey, ts, nonce, sig)) => TicketCallerAuth::SignedMember {
            pubkey_hex: pubkey,
            timestamp: *ts,
            nonce,
            sig,
            raw_body: &bytes,
        },
        None => TicketCallerAuth::UnauthenticatedPow,
    };

    match state
        .db
        .issue_genesis_ticket(&state.config, caller, req, unix_now())
    {
        Ok(ticket) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ticket": ticket })),
        )
            .into_response(),
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_post_lock(state: &AppState, body: Body) -> Response {
    let now = unix_now();
    // Check active revocation BEFORE `lock.enabled` so retired hosts with `lock.enabled = false`
    // and deleted private lock keys still serve HTTP 410 + signed SyncRevocationNotice.
    if let Some(resp) = check_effectively_revoked_response(state, now, false) {
        return resp;
    }
    if !state.config.lock.enabled {
        return json_error(StatusCode::NOT_FOUND, "Lock channel is disabled");
    }

    let bytes = match axum::body::to_bytes(body, 256 * 1024).await {
        Ok(b) => b,
        Err(_) => return json_error(StatusCode::PAYLOAD_TOO_LARGE, "Lock payload too large"),
    };

    let val: serde_json::Value = match parse_json_strict(&bytes) {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid lock JSON"),
    };

    if val.get("probe").and_then(|v| v.as_bool()) == Some(true) {
        let Some(client_nonce) = val.get("client_nonce").and_then(|v| v.as_str()) else {
            return json_error(StatusCode::BAD_REQUEST, "Missing probe client_nonce");
        };
        return match state
            .db
            .sign_lock_probe(&state.config, client_nonce, unix_now())
        {
            Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
            Err(e) => db_err_to_response(e),
        };
    }

    let req: LockBatchRequest = match serde_json::from_value(val) {
        Ok(r) => r,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid lock batch request JSON"),
    };

    match state
        .db
        .process_lock_batch_with_flags(&state.config, req, unix_now())
    {
        Ok((code, body, newly_frozen)) => {
            if body.get("status").and_then(|v| v.as_str()) == Some("conflict") {
                state.metrics.inc_lock_conflict();
            }
            if newly_frozen {
                state.alert_notify.notify_one();
            }
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(body)).into_response()
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_static_lock(
    State(state): State<AppState>,
    method: Method,
    Path((quarter, bucket, filename)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return static_method_not_allowed();
    }
    if !quarter.is_ascii() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(file_hex) = filename.strip_suffix(".lock") else {
        return StatusCode::NOT_FOUND.into_response();
    };

    match state.db.get_static_lock_entry(&quarter, &bucket, file_hex) {
        Ok(Some(bytes)) => {
            state
                .metrics
                .record_activity(crate::metrics::ActivityCategory::Lock);
            let etag = sha256_hex(&bytes);
            let cache_control = "public, max-age=31536000, immutable";
            if if_none_match_matches(&headers, &etag) {
                return not_modified_with_etag(&etag, cache_control);
            }
            binary_or_json_response(
                method,
                &headers,
                "application/octet-stream",
                &etag,
                cache_control,
                bytes,
            )
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_static_data(
    State(state): State<AppState>,
    method: Method,
    Path(filename): Path<String>,
    headers: HeaderMap,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return static_method_not_allowed();
    }

    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
    {
        return StatusCode::NOT_FOUND.into_response();
    }

    if filename == "index.json" {
        return match state.db.build_admin_index(&state.config) {
            Ok((entries, etag)) => {
                if if_none_match_matches(&headers, &etag) {
                    return not_modified_with_etag(&etag, "no-cache");
                }
                let mut resp = (StatusCode::OK, Json(entries)).into_response();
                insert_header_str(resp.headers_mut(), "ETag", &format!("\"{}\"", etag));
                insert_header_str(resp.headers_mut(), "Cache-Control", "no-cache");
                if method == Method::HEAD {
                    *resp.body_mut() = Body::empty();
                }
                resp
            }
            Err(e) => db_err_to_response(e),
        };
    }

    if filename == "revocation.json" {
        return match state.db.get_revocation() {
            Ok(Some(notice)) => {
                let bytes = match serde_json::to_vec(&notice) {
                    Ok(b) => b,
                    Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                };
                let etag = sha256_hex(&bytes);
                if if_none_match_matches(&headers, &etag) {
                    return not_modified_with_etag(&etag, "no-cache");
                }
                binary_or_json_response(
                    method,
                    &headers,
                    "application/json",
                    &etag,
                    "no-cache",
                    bytes,
                )
            }
            Ok(None) => StatusCode::NOT_FOUND.into_response(),
            Err(e) => db_err_to_response(e),
        };
    }

    let Some(stem) = filename.strip_suffix(".bin") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some((slot_or_media, channel)) = stem.rsplit_once('.') else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let now = unix_now();
    if channel == "media" {
        let Some(media_id) = normalize_pubkey_hex(slot_or_media) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if slot_or_media != media_id {
            return StatusCode::NOT_FOUND.into_response();
        }
        return match state.db.get_media_blob(&state.config, &media_id, now) {
            Ok(Some((meta, data))) => {
                state
                    .metrics
                    .record_activity(crate::metrics::ActivityCategory::Media);
                if if_none_match_matches(&headers, &meta.etag) {
                    return not_modified_with_etag(&meta.etag, "public, max-age=60");
                }
                if method == Method::GET && now.saturating_sub(meta.last_access_at) >= 60 {
                    let _ = state.db.touch_media_access(&media_id, now);
                }
                binary_or_json_response(
                    method,
                    &headers,
                    "application/octet-stream",
                    &meta.etag,
                    "public, max-age=60",
                    data,
                )
            }
            Ok(None) => StatusCode::NOT_FOUND.into_response(),
            Err(e) => db_err_to_response(e),
        };
    }

    if !matches!(
        channel,
        "card" | "card_delta" | "wot" | "backup" | "backup_delta" | "seal"
    ) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if !is_valid_slot_id_exact(slot_or_media) {
        return StatusCode::NOT_FOUND.into_response();
    }

    match state
        .db
        .get_slot_blob(&state.config, channel, slot_or_media, now)
    {
        Ok(Some((meta, data))) => {
            if let Some(cat) = crate::metrics::activity_category_from_channel(channel) {
                state.metrics.record_activity(cat);
            }
            if if_none_match_matches(&headers, &meta.etag) {
                return not_modified_with_etag(&meta.etag, "no-cache");
            }
            binary_or_json_response(
                method,
                &headers,
                "application/octet-stream",
                &meta.etag,
                "no-cache",
                data,
            )
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => db_err_to_response(e),
    }
}

fn static_method_not_allowed() -> Response {
    let mut resp = json_error(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
    resp
}

fn if_none_match_matches(headers: &HeaderMap, current_etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .any(|candidate| candidate == "*" || normalize_etag(candidate) == current_etag)
}

fn is_valid_slot_id_exact(s: &str) -> bool {
    normalize_pubkey_hex(s).as_deref() == Some(s)
}

enum RangeParseOutcome {
    Satisfiable(usize, usize),
    Unsatisfiable,
    IgnoreRange,
}

fn parse_single_byte_range(raw: &str, total_len: usize) -> RangeParseOutcome {
    let trimmed = raw.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return RangeParseOutcome::IgnoreRange;
    }
    let spec = &trimmed[6..];
    if spec.contains(',') {
        // KISS per RFC 9110 §14.2: ignore multi-range requests and return full 200 OK.
        return RangeParseOutcome::IgnoreRange;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangeParseOutcome::IgnoreRange;
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() && end_s.is_empty() {
        return RangeParseOutcome::IgnoreRange;
    }
    if start_s.is_empty() {
        let Ok(suffix) = end_s.parse::<usize>() else {
            return RangeParseOutcome::IgnoreRange;
        };
        if suffix == 0 || total_len == 0 {
            return RangeParseOutcome::Unsatisfiable;
        }
        return RangeParseOutcome::Satisfiable(total_len.saturating_sub(suffix), total_len - 1);
    }
    let Ok(start) = start_s.parse::<usize>() else {
        return RangeParseOutcome::IgnoreRange;
    };
    if end_s.is_empty() {
        if total_len == 0 || start >= total_len {
            return RangeParseOutcome::Unsatisfiable;
        }
        return RangeParseOutcome::Satisfiable(start, total_len - 1);
    }
    let Ok(end) = end_s.parse::<usize>() else {
        return RangeParseOutcome::IgnoreRange;
    };
    if total_len == 0 || start >= total_len || end < start {
        return RangeParseOutcome::Unsatisfiable;
    }
    RangeParseOutcome::Satisfiable(start, end.min(total_len - 1))
}

fn binary_or_json_response(
    method: Method,
    req_headers: &HeaderMap,
    content_type: &'static str,
    etag: &str,
    cache_control: &'static str,
    bytes: Vec<u8>,
) -> Response {
    let total_len = bytes.len();
    let strong_etag = format!("\"{}\"", etag);
    if method == Method::HEAD {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::OK;
        insert_header_str(resp.headers_mut(), "Content-Type", content_type);
        insert_header_str(resp.headers_mut(), "ETag", &strong_etag);
        insert_header_str(resp.headers_mut(), "Cache-Control", cache_control);
        insert_header_str(resp.headers_mut(), "Accept-Ranges", "bytes");
        insert_header_str(resp.headers_mut(), "Content-Length", &total_len.to_string());
        return resp;
    }

    let mut range_headers = req_headers.get_all(header::RANGE).iter();
    let single_range_raw = match (range_headers.next(), range_headers.next()) {
        (Some(first), None) => first.to_str().ok(),
        // Multiple Range headers are treated as multi-range and ignored (RFC 9110 §14.2).
        _ => None,
    };
    if let Some(range_raw) = single_range_raw {
        let if_range_allows = match req_headers.get(header::IF_RANGE) {
            None => true,
            Some(v) => v.to_str().ok().map(str::trim).is_some_and(|val| {
                !val.starts_with("W/") && !val.starts_with("w/") && val == strong_etag
            }),
        };
        if if_range_allows {
            match parse_single_byte_range(range_raw, total_len) {
                RangeParseOutcome::Satisfiable(start, end) => {
                    let slice = bytes[start..=end].to_vec();
                    let slice_len = slice.len();
                    let mut resp = Response::new(Body::from(slice));
                    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                    insert_header_str(resp.headers_mut(), "Content-Type", content_type);
                    insert_header_str(resp.headers_mut(), "ETag", &strong_etag);
                    insert_header_str(resp.headers_mut(), "Cache-Control", cache_control);
                    insert_header_str(resp.headers_mut(), "Accept-Ranges", "bytes");
                    insert_header_str(
                        resp.headers_mut(),
                        "Content-Range",
                        &format!("bytes {}-{}/{}", start, end, total_len),
                    );
                    insert_header_str(resp.headers_mut(), "Content-Length", &slice_len.to_string());
                    return resp;
                }
                RangeParseOutcome::Unsatisfiable => {
                    let mut resp = Response::new(Body::empty());
                    *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                    insert_header_str(resp.headers_mut(), "ETag", &strong_etag);
                    insert_header_str(resp.headers_mut(), "Cache-Control", cache_control);
                    insert_header_str(resp.headers_mut(), "Accept-Ranges", "bytes");
                    insert_header_str(
                        resp.headers_mut(),
                        "Content-Range",
                        &format!("bytes */{}", total_len),
                    );
                    return resp;
                }
                RangeParseOutcome::IgnoreRange => {}
            }
        }
    }

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    insert_header_str(resp.headers_mut(), "Content-Type", content_type);
    insert_header_str(resp.headers_mut(), "ETag", &strong_etag);
    insert_header_str(resp.headers_mut(), "Cache-Control", cache_control);
    insert_header_str(resp.headers_mut(), "Accept-Ranges", "bytes");
    insert_header_str(resp.headers_mut(), "Content-Length", &total_len.to_string());
    resp
}

fn not_modified_with_etag(etag: &str, cache_control: &'static str) -> Response {
    let mut resp = StatusCode::NOT_MODIFIED.into_response();
    insert_header_str(resp.headers_mut(), "ETag", &format!("\"{}\"", etag));
    insert_header_str(resp.headers_mut(), "Cache-Control", cache_control);
    resp
}

enum RevocationState {
    Active,
    Draining,
    Revoked(Box<crate::crypto::RevocationNotice>),
}

fn revocation_state_at(
    state: &AppState,
    now_secs: u64,
) -> Result<RevocationState, crate::db::DbError> {
    match state.db.get_revocation() {
        Ok(None) => Ok(RevocationState::Active),
        Ok(Some(rev)) if rev.effective_at > now_secs => Ok(RevocationState::Draining),
        Ok(Some(rev)) => Ok(RevocationState::Revoked(Box::new(rev))),
        Err(e) => Err(e),
    }
}

fn check_effectively_revoked_response(
    state: &AppState,
    now_secs: u64,
    is_head: bool,
) -> Option<Response> {
    match revocation_state_at(state, now_secs) {
        Ok(RevocationState::Revoked(notice)) => Some(gone_revoked_response(Some(*notice), is_head)),
        Ok(RevocationState::Active | RevocationState::Draining) => None,
        Err(e) => Some(db_err_to_response(e)),
    }
}

fn gone_revoked_response(
    notice: Option<crate::crypto::RevocationNotice>,
    is_head: bool,
) -> Response {
    if is_head {
        return StatusCode::GONE.into_response();
    }
    (
        StatusCode::GONE,
        Json(serde_json::json!({
            "error": "This sync service has been revoked",
            "revocation": notice,
        })),
    )
        .into_response()
}

fn join_header_values(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    let parts: Vec<&str> = headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

fn optional_header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let Some(val) = headers.get(name) else {
        return Ok(None);
    };
    let s = val.to_str().map_err(|_| ())?.trim();
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s))
    }
}

fn extract_drop_auth_headers(headers: &HeaderMap) -> Result<(String, i64, String, String), ()> {
    let pubkey = headers
        .get("x-drop-pubkey")
        .and_then(|v| v.to_str().ok())
        .and_then(normalize_pubkey_hex)
        .ok_or(())?;
    let ts: i64 = headers
        .get("x-drop-timestamp")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .ok_or(())?;
    let nonce = headers
        .get("x-drop-nonce")
        .and_then(|v| v.to_str().ok())
        .and_then(validate_nonce_hex)
        .ok_or(())?;
    let sig = headers
        .get("x-drop-signature")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            s.len() == 128
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(())?;
    Ok((pubkey, ts, nonce, sig))
}

fn parse_query_map(uri: &Uri) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(q) = uri.query() {
        for (k, v) in form_urlencoded::parse(q.as_bytes()) {
            map.insert(k.into_owned(), v.into_owned());
        }
    }
    map
}

fn insert_header_str(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let (Ok(hn), Ok(hv)) = (
        header::HeaderName::from_bytes(name.as_bytes()),
        HeaderValue::from_str(value),
    ) {
        headers.insert(hn, hv);
    }
}

async fn verify_member_drop_request(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    target: &str,
    body: Body,
    max_body_bytes: usize,
    allow_during_revocation: bool,
) -> Result<(String, Vec<u8>, u64), Response> {
    let now = unix_now();
    if !allow_during_revocation {
        if let Some(resp) = check_effectively_revoked_response(state, now, false) {
            return Err(resp);
        }
    }
    let Ok((pubkey, ts, nonce, sig)) = extract_drop_auth_headers(headers) else {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "Missing or invalid auth headers",
        ));
    };
    if !check_timestamp_window(ts, now) {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "Timestamp outside allowed window",
        ));
    }
    let bytes = match axum::body::to_bytes(body, max_body_bytes).await {
        Ok(b) => b.to_vec(),
        Err(_) => {
            return Err(json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request body too large",
            ));
        }
    };
    let body_hash = sha256_hex(&bytes);
    let canonical = parse_member_message(method, target, ts, &nonce, &body_hash);
    if !verify_ed25519_hex(&pubkey, &sig, canonical.as_bytes()) {
        return Err(json_error(StatusCode::UNAUTHORIZED, "Invalid signature"));
    }
    if !state.rate_limiter.allow_pubkey(&pubkey) {
        return Err(json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Pubkey rate limit exceeded",
        ));
    }
    match state
        .db
        .can_access_post_channel(&state.config, &pubkey, allow_during_revocation, now)
    {
        Ok(true) => {}
        Ok(false) => {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                "Pubkey not authorized for post channel",
            ));
        }
        Err(e) => return Err(db_err_to_response(e)),
    }
    match state.db.check_and_consume_nonce(&nonce, now) {
        Ok(true) => Ok((pubkey, bytes, now)),
        Ok(false) => Err(json_error(StatusCode::CONFLICT, "Nonce already used")),
        Err(e) => Err(db_err_to_response(e)),
    }
}

async fn handle_put_post_acl(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    let (pubkey, bytes, now) = match verify_member_drop_request(
        state,
        headers,
        "PUT",
        "post_acl",
        body,
        crate::db::post_inbox::POST_ACL_MAX_BODY_BYTES,
        false,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match state.db.put_post_acl(&state.config, &pubkey, &bytes, now) {
        Ok((ticket_hashes, open_token_hashes)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "ticket_hashes": ticket_hashes,
                "open_token_hashes": open_token_hashes,
            })),
        )
            .into_response(),
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_get_post_salt(state: &AppState, raw_slot: &str) -> Response {
    let now = unix_now();
    if let Some(resp) = check_effectively_revoked_response(state, now, false) {
        return resp;
    }
    let Some(slot_pk) = normalize_pubkey_hex(raw_slot) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid slot parameter");
    };
    if raw_slot != slot_pk {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Slot parameter must be lowercase hex",
        );
    }
    match state.db.get_post_salt(&state.config, &slot_pk, now) {
        Ok(Some(salt_resp)) => {
            let mut resp = (StatusCode::OK, Json(salt_resp)).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Ok(None) => json_error(StatusCode::NOT_FOUND, "Post inbox ACL not found"),
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_post_deposit(
    state: &AppState,
    headers: &HeaderMap,
    raw_slot: &str,
    client_ip: std::net::IpAddr,
    body: Body,
) -> Response {
    let now = unix_now();
    if let Some(resp) = check_effectively_revoked_response(state, now, false) {
        return resp;
    }
    let Some(slot_pk) = normalize_pubkey_hex(raw_slot) else {
        return json_error(StatusCode::BAD_REQUEST, "Missing or invalid slot parameter");
    };
    if raw_slot != slot_pk {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Slot parameter must be lowercase hex",
        );
    }
    let bytes =
        match axum::body::to_bytes(body, crate::db::post_inbox::POST_INBOX_MAX_ENTRY_BYTES).await {
            Ok(b) => b,
            Err(_) => return json_error(StatusCode::PAYLOAD_TOO_LARGE, "Payload too large"),
        };
    let raw_ticket = headers.get("x-post-ticket").and_then(|v| v.to_str().ok());
    match state
        .db
        .deposit_post_entry(&state.config, &slot_pk, raw_ticket, client_ip, &bytes, now)
    {
        Ok(out) => {
            let mut body = serde_json::json!({
                "status": "ok",
                "tag": out.tag_hex,
                "idempotent": out.idempotent,
            });
            if out.space_low {
                body["space_low"] = serde_json::Value::Bool(true);
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_get_post_inbox(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    let (pubkey, _bytes, now) = match verify_member_drop_request(
        state,
        headers,
        "GET",
        "post_inbox",
        body,
        0,
        true,
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match state.db.get_post_inbox(&state.config, &pubkey, now) {
        Ok((hmpost02, etag)) => {
            if if_none_match_matches(headers, &etag) {
                return not_modified_with_etag(&etag, "no-store");
            }
            binary_or_json_response(
                Method::GET,
                headers,
                "application/octet-stream",
                &etag,
                "no-store",
                hmpost02,
            )
        }
        Err(e) => db_err_to_response(e),
    }
}

async fn handle_post_ack(state: &AppState, headers: &HeaderMap, body: Body) -> Response {
    let (pubkey, bytes, now) =
        match verify_member_drop_request(state, headers, "POST", "post_ack", body, 16 * 1024, true)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    match state
        .db
        .ack_post_entries(&state.config, &pubkey, &bytes, now)
    {
        Ok(acked) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "acked": acked,
            })),
        )
            .into_response(),
        Err(e) => db_err_to_response(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_single_byte_range_handles_empty_total_and_case_insensitive_unit() {
        assert!(matches!(
            parse_single_byte_range("bytes=0-0", 0),
            RangeParseOutcome::Unsatisfiable
        ));
        assert!(matches!(
            parse_single_byte_range("bytes=-1", 0),
            RangeParseOutcome::Unsatisfiable
        ));
        assert!(matches!(
            parse_single_byte_range("BYTES=2-5", 10),
            RangeParseOutcome::Satisfiable(2, 5)
        ));
        assert!(matches!(
            parse_single_byte_range("bytes=8-999", 10),
            RangeParseOutcome::Satisfiable(8, 9)
        ));
        assert!(matches!(
            parse_single_byte_range("bytes=-4", 10),
            RangeParseOutcome::Satisfiable(6, 9)
        ));
        assert!(matches!(
            parse_single_byte_range("items=0-3", 10),
            RangeParseOutcome::IgnoreRange
        ));
    }
}
