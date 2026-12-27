use std::fmt::Write as _;
use std::net::SocketAddr;

use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::crypto::{
    canonicalize_email, create_pow_challenge, hmac_email, normalize_pubkey_hex, random_hex,
    sha256_hex, sign_stateless_token, unix_now, verify_pow_registration_signature,
    verify_pow_solution, verify_stateless_token, SignedActionToken,
};
use crate::db::{AccountStatus, DbError};
use crate::metrics::{ActivityCategory, SecurityEventKind};
use crate::ratelimit::extract_client_ip;
use crate::state::{db_err_to_response, json_error, json_error_with_code, AppState};

fn record_registration_subnet_limit(state: &AppState, gate: &'static str) -> u64 {
    let now = unix_now();
    state.metrics.inc_registration_limit_hit();
    state
        .metrics
        .record_security_event_at(now, SecurityEventKind::RegSubnetLimit, Some(gate));
    tracing::warn!(gate, "Daily subnet registration limit reached");
    crate::ratelimit::seconds_until_next_utc_day(now)
}

fn daily_subnet_limit_json_response(state: &AppState, gate: &'static str) -> Response {
    let retry_after = record_registration_subnet_limit(state, gate);
    let mut resp = json_error_with_code(
        StatusCode::TOO_MANY_REQUESTS,
        "Daily subnet registration limit reached",
        "daily_registration_limit",
    );
    if let Ok(hv) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, hv);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub fn web_router(cfg: &Config) -> Router<AppState> {
    let mut router = Router::new().route("/", get(landing_page));
    let reg = cfg.mode.register_path.clone();

    if cfg.mode.enable_public_registration {
        router = router
            .route(
                &format!("{}/pow/challenge", reg),
                post(register_pow_challenge_json),
            )
            .route(
                &format!("{}/pow/submit", reg),
                post(register_pow_submit_json),
            );
    }

    if !cfg.mode.enable_builtin_ui {
        return router;
    }

    router = router
        .route(&reg, get(register_page))
        .route(&format!("{}/email", reg), post(register_email_submit))
        .route(
            &format!("{}/confirm", reg),
            get(register_confirm).post(register_confirm_post),
        )
        .route(&format!("{}/redeem", reg), post(register_redeem_submit))
        .route(&format!("{}/pow", reg), post(register_pow_submit))
        .route(&format!("{}/open", reg), post(register_open_submit))
        .route(
            &format!("{}/delete-request", reg),
            post(register_delete_request),
        )
        .route(
            &format!("{}/delete-confirm", reg),
            get(register_delete_confirm).post(register_delete_confirm_post),
        );

    router
}

pub(crate) fn rate_limited_html_response(cfg: &Config) -> Response {
    html_response(
        StatusCode::TOO_MANY_REQUESTS,
        layout_html(
            "Rate Limit Exceeded",
            &cfg.mode.service_name,
            &cfg.mode.operator_contact,
            r#"<div class="alert err">Too many requests. Please try again shortly.</div>"#,
        ),
    )
}

pub(crate) fn html_response(status: StatusCode, body: String) -> Response {
    html_response_with_csp(
        status,
        body,
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
    )
}

pub(crate) fn html_response_with_csp(status: StatusCode, body: String, csp: &str) -> Response {
    let mut resp = (status, Html(body)).into_response();
    let h = resp.headers_mut();
    if let Ok(csp_val) = HeaderValue::from_str(csp) {
        h.insert(
            header::HeaderName::from_static("content-security-policy"),
            csp_val,
        );
    }
    h.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    h.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub(crate) fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

pub(crate) fn format_utc_timestamp(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let rem = ts % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;

    // Howard Hinnant civil_from_days algorithm (days since 1970-01-01)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", year, m, d, hour, min)
}

pub(crate) fn sanitize_db_err_for_ui(err: &DbError) -> String {
    match err {
        DbError::Http { message, .. } => message.clone(),
        other => {
            tracing::error!(error = %other, "Web UI database internal error");
            "Internal storage error".to_string()
        }
    }
}

pub(crate) fn layout_html(
    title: &str,
    service_name: &str,
    operator_contact: &str,
    body: &str,
) -> String {
    layout_html_with_width(title, service_name, operator_contact, body, 860)
}

pub(crate) fn layout_html_with_width(
    title: &str,
    service_name: &str,
    operator_contact: &str,
    body: &str,
    max_width_px: u32,
) -> String {
    layout_html_with_lang(
        title,
        service_name,
        operator_contact,
        body,
        max_width_px,
        false,
    )
}

pub(crate) fn layout_html_with_lang(
    title: &str,
    service_name: &str,
    operator_contact: &str,
    body: &str,
    max_width_px: u32,
    is_de: bool,
) -> String {
    let contact_html = if operator_contact.trim().is_empty() {
        String::new()
    } else if is_de {
        format!(
            " | Kontakt: <code>{}</code>",
            escape_html(operator_contact.trim())
        )
    } else {
        format!(
            " | Contact: <code>{}</code>",
            escape_html(operator_contact.trim())
        )
    };
    let html_lang = if is_de { "de" } else { "en" };
    let footer_tagline = if is_de {
        "Human Money Postbox &mdash; Verschlüsseltes Zero-Knowledge-Postfach"
    } else {
        "Human Money Postbox &mdash; Encrypted Zero-Knowledge Relay"
    };
    format!(
        r#"<!doctype html>
<html lang="{html_lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — {svc}</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --muted:#94a3b8; --text:#f8fafc; --acc:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; --border:#334155; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  .wrap {{ max-width:{max_width_px}px; margin:1.75rem auto; padding:0 1rem; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:1.25rem; margin-bottom:1rem; }}
  h1,h2,h3 {{ margin-top:0; }}
  h1 {{ font-size:1.45rem; margin-bottom:.4rem; }}
  h2 {{ font-size:1.1rem; color:var(--acc); }}
  label {{ display:block; font-size:.875rem; color:var(--muted); margin-top:.75rem; margin-bottom:.25rem; }}
  input, select, textarea {{ width:100%; padding:.6rem .75rem; background:#0b1220; border:1px solid var(--border); border-radius:8px; color:var(--text); font-size:.95rem; }}
  input:focus-visible, select:focus-visible, button:focus-visible, a:focus-visible {{ outline:2px solid var(--acc); outline-offset:2px; }}
  input[readonly] {{ opacity:.85; }}
  input[type="checkbox"] {{ width:auto; padding:0; flex:0 0 auto; }}
  .row {{ display:grid; grid-template-columns:1fr 1fr; gap:1rem; }}
  @media(max-width:760px){{ .row{{ grid-template-columns:1fr; }} }}
  button,.btn {{ display:inline-flex; align-items:center; justify-content:center; gap:.35rem; margin-top:.75rem; min-height:40px; padding:.55rem .95rem; background:var(--acc); color:#062033; font-weight:600; border:0; border-radius:8px; cursor:pointer; text-decoration:none; font-size:.9rem; }}
  button.danger {{ background:var(--err); color:#fff; }}
  button.secondary,.btn.secondary {{ background:#334155; color:var(--text); }}
  button.sm,.btn.sm {{ margin-top:0; min-height:38px; padding:.35rem .65rem; font-size:.8rem; }}
  button:disabled,.btn:disabled {{ opacity:.45; cursor:not-allowed; }}
  .badge {{ display:inline-block; padding:.2rem .55rem; border-radius:999px; font-size:.78rem; font-weight:600; }}
  .badge.ok {{ background:#14532d; color:#86efac; }}
  .badge.warn {{ background:#451a03; color:#fcd34d; }}
  .badge.err {{ background:#450a0a; color:#fca5a5; }}
  .badge.info {{ background:#0c4a6e; color:#7dd3fc; }}
  .alert {{ padding:.75rem 1rem; border-radius:8px; margin-bottom:1rem; border:1px solid var(--border); }}
  .alert.ok {{ background:#052e16; border-color:#166534; }}
  .alert.err {{ background:#450a0a; border-color:#991b1b; }}
  .alert.warn {{ background:#451a03; border-color:#b45309; }}
  .table-wrap {{ width:100%; overflow-x:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:.85rem; min-width:640px; }}
  th,td {{ padding:.55rem .5rem; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; }}
  code {{ background:#0b1220; padding:.1rem .35rem; border-radius:4px; font-size:.85em; word-break:break-all; }}
  .muted {{ color:var(--muted); font-size:.875rem; }}
  .footer {{ margin-top:2rem; color:var(--muted); font-size:.8rem; text-align:center; }}
  .tabs {{ display:flex; flex-wrap:wrap; gap:.5rem; margin-bottom:1rem; }}
  .tab {{ padding:.5rem .9rem; border-radius:8px; background:#1e293b; border:1px solid var(--border); color:var(--muted); text-decoration:none; font-weight:600; font-size:.9rem; min-height:40px; display:inline-flex; align-items:center; }}
  .tab.active {{ background:var(--acc); color:#062033; border-color:var(--acc); }}
  .progress {{ width:100%; height:10px; background:#0b1220; border-radius:999px; overflow:hidden; margin:.35rem 0 .6rem; border:1px solid var(--border); }}
  .progress > span {{ display:block; height:100%; background:var(--acc); }}
  .progress.warn > span {{ background:var(--warn); }}
  .actions-cell {{ display:flex; flex-wrap:wrap; gap:.4rem; align-items:center; }}
  .label-row {{ display:flex; align-items:center; gap:.35rem; margin-top:.75rem; margin-bottom:.25rem; }}
  .label-row label {{ margin:0; }}
  .heading-row {{ display:flex; align-items:center; flex-wrap:wrap; gap:.4rem; margin-bottom:.65rem; }}
  .heading-row h2, .heading-row h3 {{ margin:0; }}
  .help-btn {{ display:inline-flex; align-items:center; justify-content:center; width:19px; height:19px; min-height:19px; padding:0; margin:0 0 0 .2rem; border-radius:999px; border:1px solid var(--border); background:#0b1220; color:var(--muted); font-size:.75rem; font-weight:700; line-height:1; cursor:help; vertical-align:middle; flex-shrink:0; }}
  .help-btn:hover, .help-btn:focus-visible, .help-btn[aria-expanded="true"] {{ border-color:var(--acc); color:var(--acc); }}
  .badge[data-tip], .muted[data-tip], .tip-wrap[data-tip] {{ cursor:help; }}
  .muted[data-tip] {{ text-decoration:underline dotted; }}
  .tip-wrap {{ display:inline-block; }}
  .tip-wrap > button:disabled {{ pointer-events:none; }}
  #admTip {{ position:fixed; z-index:9999; max-width:min(340px, calc(100vw - 24px)); background:#0b1220; color:var(--text); border:1px solid var(--acc); border-radius:10px; padding:.6rem .75rem; font-size:.82rem; line-height:1.45; box-shadow:0 10px 28px rgba(0,0,0,.55); pointer-events:none; white-space:pre-line; }}
  .lang-switch {{ display:inline-flex; align-items:center; gap:.3rem; font-size:.85rem; }}
  .lang-switch a {{ color:var(--muted); text-decoration:none; padding:.2rem .45rem; border-radius:6px; border:1px solid transparent; }}
  .lang-switch a.active {{ color:var(--text); font-weight:700; background:#1e293b; border-color:var(--border); }}
  .edit-banner {{ display:none; align-items:center; justify-content:space-between; gap:.5rem; flex-wrap:wrap; padding:.5rem .75rem; margin-bottom:.6rem; border-radius:8px; background:#0c4a6e; border:1px solid var(--acc); color:#e0f2fe; font-size:.85rem; }}
  .card-flash {{ animation:cardFlash .9s ease-out; }}
  @keyframes cardFlash {{ 0% {{ border-color:var(--acc); box-shadow:0 0 0 2px rgba(56,189,248,.35); }} 100% {{ border-color:var(--border); box-shadow:none; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header><h1>{svc}</h1></header>
  <main>{body}</main>
  <footer class="footer">{footer_tagline}{contact_html}</footer>
</div>
</body>
</html>"#,
        html_lang = html_lang,
        title = escape_html(title),
        svc = escape_html(service_name),
        body = body,
        footer_tagline = footer_tagline,
        contact_html = contact_html,
        max_width_px = max_width_px
    )
}

fn build_humoco_sync_deeplink(base_url: &str) -> Option<String> {
    let short_url = base_url.trim().trim_end_matches('/');
    let mut deep = url::Url::parse("humoco://sync").ok()?;
    deep.query_pairs_mut().append_pair("url", short_url);
    Some(deep.to_string())
}

pub(crate) fn render_sync_landing_html_response(state: &AppState) -> Response {
    let short_url = state
        .config
        .server
        .public_base_url
        .trim()
        .trim_end_matches('/');
    let mut body = format!(
        r#"<div class="card"><h2>Human Money Postbox</h2><p class="muted">Use this zero-knowledge postbox server in the Human Money App to exchange encrypted vouchers, contacts, backups, and messages.</p><p class="muted">Server address: <code>{}</code></p>"#,
        escape_html(short_url)
    );
    if let Some(deep_link) = build_humoco_sync_deeplink(short_url) {
        let _ = write!(
            body,
            r#"<p><a class="btn" href="{}">Open in Human Money App</a></p>"#,
            escape_html(&deep_link)
        );
    }
    if let Some(reg_url) = state.config.register_url() {
        if state.config.mode.enable_builtin_ui {
            let _ = write!(
                body,
                r#"<p><a class="btn secondary" href="{}">Open Public Registration / Account Portal</a></p>"#,
                escape_html(&register_path_with_prefix(&state.config))
            );
        } else {
            let _ = write!(
                body,
                r#"<p class="muted">Registration portal: <code>{}</code></p>"#,
                escape_html(&reg_url)
            );
        }
    }
    let _ = write!(
        body,
        r#"<p class="muted">Sync endpoint: <code>/sync.php</code> &amp; <code>/sync</code></p></div>"#
    );
    let mut resp = (
        StatusCode::OK,
        Html(layout_html(
            "Sync Service",
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            &body,
        )),
    )
        .into_response();
    let h = resp.headers_mut();
    h.insert(
        header::HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'",
        ),
    );
    h.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    h.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::VARY, HeaderValue::from_static("Accept"));
    resp
}

async fn landing_page(State(state): State<AppState>) -> Response {
    render_sync_landing_html_response(&state)
}

#[derive(Deserialize)]
struct RegisterQuery {
    #[serde(default)]
    key: String,
    #[serde(default)]
    msg: Option<String>,
    #[serde(default)]
    err: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    count: Option<String>,
    #[serde(default)]
    max: Option<String>,
    #[serde(default)]
    slots: Option<String>,
    #[serde(default)]
    media: Option<String>,
    #[serde(default)]
    profile: Option<String>,
}

fn explicit_lang_code(query_lang: Option<&str>) -> Option<&'static str> {
    match query_lang.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("de") => Some("de"),
        Some("en") => Some("en"),
        _ => None,
    }
}

fn lang_query_suffix(query_lang: Option<&str>) -> &'static str {
    match explicit_lang_code(query_lang) {
        Some("de") => "&lang=de",
        Some("en") => "&lang=en",
        _ => "",
    }
}

fn lang_hidden_input(query_lang: Option<&str>) -> String {
    match explicit_lang_code(query_lang) {
        Some(code) => format!(r#"<input type="hidden" name="lang" value="{code}">"#),
        None => String::new(),
    }
}

fn render_register_msg(
    code: &str,
    q: &RegisterQuery,
    cfg: &Config,
    is_de: bool,
) -> Option<String> {
    match code.trim() {
        "email_sent" => Some(if is_de {
            "Bestätigungslink versendet. Schau in dein Postfach und klicke auf den Link, um deinen Schlüssel freizuschalten."
                .to_string()
        } else {
            "Confirmation link dispatched. Check your inbox and click the link to activate."
                .to_string()
        }),
        "key_activated" => {
            let count = q.count.as_deref().and_then(|v| v.parse::<u32>().ok());
            let max = q.max.as_deref().and_then(|v| v.parse::<u32>().ok());
            let slots_part = match (count, max) {
                (Some(c), Some(m)) if m > 0 && c <= m && is_de => {
                    format!(" ({c}/{m} Konten für diese E-Mail.)")
                }
                (Some(c), Some(m)) if m > 0 && c <= m => {
                    format!(" ({c}/{m} accounts for this email.)")
                }
                _ => String::new(),
            };
            Some(if is_de {
                format!(
                    "Schlüssel aktiviert!{slots_part} Zurück in der Human-Money-App erkennt sie das meist automatisch — falls nicht, tippe unter Einstellungen → Abgleich & Sichtbarkeit auf „Freischaltung prüfen“."
                )
            } else {
                format!(
                    "Key activated!{slots_part} Return to the Human Money App — it usually detects this automatically; otherwise go to Settings → Sync & Visibility and click \"Check activation\"."
                )
            })
        }
        "code_redeemed" => {
            let profile_label = q
                .profile
                .as_deref()
                .and_then(|p| cfg.profiles.get(p).map(|prof| prof.display_name.as_str()));
            Some(match (profile_label, is_de) {
                (Some(name), true) => format!("Code eingelöst! Aktives Profil: {name}"),
                (Some(name), false) => format!("Code redeemed! Profile active: {name}"),
                (None, true) => "Code eingelöst!".to_string(),
                (None, false) => "Code redeemed!".to_string(),
            })
        }
        "pow_activated" => Some(if is_de {
            "Über Proof-of-Work freigeschaltet!".to_string()
        } else {
            "Activated via Proof-of-Work!".to_string()
        }),
        "open_activated" => Some(if is_de {
            "Konto freigeschaltet!".to_string()
        } else {
            "Account activated!".to_string()
        }),
        "delete_requested" => Some(if is_de {
            "Falls Schlüssel und E-Mail zu einem per E-Mail bestätigten Konto passen, wurde ein Bestätigungslink zum Löschen versendet."
                .to_string()
        } else {
            "If the key and email match an email-verified account, a deletion confirmation link has been sent."
                .to_string()
        }),
        "account_deleted" => {
            let slots = q.slots.as_deref().and_then(|v| v.parse::<u32>().ok());
            let media = q.media.as_deref().and_then(|v| v.parse::<u32>().ok());
            Some(match (slots, media, is_de) {
                (Some(s), Some(m), true) => format!(
                    "Kontodaten dauerhaft gelöscht ({s} Eintrag/Einträge, {m} Mediendatei(en))."
                ),
                (Some(s), Some(m), false) => {
                    format!("Account data permanently deleted ({s} slot(s), {m} media blob(s)).")
                }
                (_, _, true) => "Kontodaten dauerhaft gelöscht.".to_string(),
                (_, _, false) => "Account data permanently deleted.".to_string(),
            })
        }
        _ => None,
    }
}

pub(crate) fn prefer_german(query_lang: Option<&str>, headers: &HeaderMap) -> bool {
    if let Some(code) = explicit_lang_code(query_lang) {
        return code == "de";
    }
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .is_some_and(|first| {
            let tag = first
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            tag == "de" || tag.starts_with("de-") || tag.starts_with("de_")
        })
}

async fn register_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RegisterQuery>,
) -> Response {
    let is_de = prefer_german(q.lang.as_deref(), &headers);
    if !state.config.mode.enable_public_registration {
        let title = if is_de {
            "Registrierung deaktiviert"
        } else {
            "Registration Disabled"
        };
        let body = if is_de {
            r#"<div class="card"><span class="badge warn">Privater Dienst</span><p class="muted" style="margin-top:.75rem;">Die öffentliche Selbstregistrierung ist auf diesem Server deaktiviert.</p></div>"#
        } else {
            r#"<div class="card"><span class="badge warn">Private Host</span><p class="muted" style="margin-top:.75rem;">Public self-registration is disabled on this server.</p></div>"#
        };
        let html = layout_html_with_lang(
            title,
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            body,
            860,
            is_de,
        );
        return html_response(StatusCode::FORBIDDEN, html);
    }

    let reg_base = register_path_with_prefix(&state.config);
    let now = unix_now();
    let clean_key = normalize_pubkey_hex(&q.key);
    let key_input_val = clean_key.as_deref().unwrap_or(q.key.trim());
    let key_qs = clean_key
        .as_deref()
        .map(|k| format!("key={}&", url_encode(k)))
        .unwrap_or_default();

    let mut body = String::new();
    let _ = write!(
        body,
        r#"<div style="text-align:right;margin-bottom:.75rem;font-size:.9rem;"><a href="{reg_base}?{key_qs}lang=de" style="color:{de_col};font-weight:{de_w};text-decoration:none;">DE</a> &nbsp;|&nbsp; <a href="{reg_base}?{key_qs}lang=en" style="color:{en_col};font-weight:{en_w};text-decoration:none;">EN</a></div>"#,
        reg_base = escape_html(&reg_base),
        key_qs = key_qs,
        de_col = if is_de { "var(--text)" } else { "var(--muted)" },
        de_w = if is_de { "700" } else { "400" },
        en_col = if is_de { "var(--muted)" } else { "var(--text)" },
        en_w = if is_de { "400" } else { "700" },
    );

    if let Some(m) = q
        .msg
        .as_deref()
        .and_then(|code| render_register_msg(code, &q, &state.config, is_de))
    {
        let _ = write!(body, r#"<div class="alert ok">{}</div>"#, escape_html(&m));
    }
    if let Some(ref e) = q.err {
        let _ = write!(body, r#"<div class="alert err">{}</div>"#, escape_html(e));
    }
    if !q.key.trim().is_empty() && clean_key.is_none() {
        body.push_str(if is_de {
            r#"<div class="alert err">Ungültiges Schlüssel-Format: erwartet werden 64 Kleinbuchstaben/Ziffern (hexadezimal).</div>"#
        } else {
            r#"<div class="alert err">Invalid Sync Key format: expected 64 lowercase hexadecimal characters.</div>"#
        });
    }

    // Plain-language zero-knowledge & spam-protection intro
    body.push_str(if is_de {
        r#"<div class="card"><p class="muted" style="margin:0;"><strong>Reiner Spam-Schutz gegen Bots:</strong> Deine Gutscheine, Kontakte und Sicherungen werden immer verschlüsselt gespeichert &mdash; deine persönlichen Daten werden dafür eigentlich gar nicht benötigt. Wähle unten zwischen schneller E-Mail-Bestätigung (Adresse wird standardmäßig nicht im Klartext gespeichert) oder anonymer Rechenaufgabe ohne E-Mail.</p></div>"#
    } else {
        r#"<div class="card"><p class="muted" style="margin:0;"><strong>Spam protection only:</strong> your vouchers, contacts, and backups stay end-to-end encrypted &mdash; we do not need your personal data. Choose fast email verification below (stored only as a one-way spam hash by default) or anonymous Proof-of-Work without email.</p></div>"#
    });

    // Key Status Card
    let lang_hidden = lang_hidden_input(q.lang.as_deref());
    let _ = write!(
        body,
        r#"<div class="card"><h2>{heading}</h2>
        <form method="GET" action="{reg_base}">
          {lang_hidden}
          <label for="key">{label}</label>
          <input id="key" name="key" value="{key_val}" placeholder="{placeholder}" required>
          <button type="submit" class="secondary">{btn}</button>
        </form>"#,
        heading = if is_de {
            "1. Dein öffentlicher Postfach-Schlüssel"
        } else {
            "1. Your Public Sync Key"
        },
        reg_base = escape_html(&reg_base),
        lang_hidden = lang_hidden,
        label = if is_de {
            "Öffentlicher Registrierungs-Schlüssel (64 Hex-Zeichen)"
        } else {
            "Public Registration Key (64 hex chars)"
        },
        key_val = escape_html(key_input_val),
        placeholder = if is_de {
            "64-stelliger Schlüssel aus der Human-Money-App"
        } else {
            "64-hex key from Human Money App"
        },
        btn = if is_de {
            "Status prüfen"
        } else {
            "Check Status"
        },
    );

    if let Some(ref pk) = clean_key {
        let access = state
            .db
            .resolve_member_access(&state.config, pk, now)
            .ok()
            .flatten();
        let reg_rec = state.db.get_registered_user(pk).ok().flatten();
        if let Some(ref eff) = access {
            let badge = if eff.in_grace_period {
                if is_de {
                    r#"<span class="badge warn">Übergangsfrist (läuft bald ab)</span>"#
                } else {
                    r#"<span class="badge warn">Grace Period (Expiring Soon)</span>"#
                }
            } else if is_de {
                r#"<span class="badge ok">Aktiv</span>"#
            } else {
                r#"<span class="badge ok">Active</span>"#
            };
            let _ = write!(
                body,
                r#"<div style="margin-top:1rem;">{badge}
                <p>{prof_lbl}: <strong>{}</strong> ({quota_lbl}: {})</p>"#,
                escape_html(&eff.profile.display_name),
                format_bytes(eff.profile.max_total_bytes),
                prof_lbl = if is_de { "Profil" } else { "Profile" },
                quota_lbl = if is_de {
                    "Gesamt-Speicher"
                } else {
                    "Total quota"
                },
            );
            if let Some(v) = eff.valid_until {
                let _ = write!(
                    body,
                    r#"<p class="muted">{valid_lbl}: <code>{}</code></p>"#,
                    escape_html(&format_utc_timestamp(v)),
                    valid_lbl = if is_de { "Gültig bis" } else { "Valid until" },
                );
            }
            if eff.in_grace_period {
                if is_de {
                    let _ = write!(
                        body,
                        r#"<div class="alert warn">Zeitraum abgelaufen &mdash; du befindest dich in der {}-tägigen Übergangsfrist vor dem automatischen Wechsel in das kostenlose Profil.</div>"#,
                        state.config.storage.downgrade_grace_days
                    );
                } else {
                    let _ = write!(
                        body,
                        r#"<div class="alert warn">Subscription expired &mdash; you are in the {} day grace window before automatic downgrade to the free profile.</div>"#,
                        state.config.storage.downgrade_grace_days
                    );
                }
            }
            body.push_str(if is_de {
                r#"<p class="muted">Du kannst jetzt zur Human-Money-App zurückkehren. Sie erkennt die Freischaltung meist automatisch &mdash; falls das Postfach noch als &bdquo;Freischaltung ausstehend&ldquo; angezeigt wird, tippe unter <strong>Einstellungen &rarr; Abgleich &amp; Sichtbarkeit</strong> auf <strong>Freischaltung prüfen</strong>.</p></div>"#
            } else {
                r#"<p class="muted">You can now return to your Human Money App. It usually detects activation automatically &mdash; if the mailbox still shows as &ldquo;Key verification pending&rdquo;, go to <strong>Settings &rarr; Sync &amp; Visibility</strong> and click <strong>Check activation</strong>.</p></div>"#
            });
        } else if reg_rec
            .as_ref()
            .is_some_and(|r| r.status == AccountStatus::Suspended)
        {
            body.push_str(if is_de {
                r#"<div style="margin-top:1rem;"><span class="badge err">Gesperrt</span><p class="muted">Dieses Konto wurde vom Betreiber gesperrt.</p></div>"#
            } else {
                r#"<div style="margin-top:1rem;"><span class="badge err">Suspended</span><p class="muted">This account has been suspended by the operator.</p></div>"#
            });
        } else {
            body.push_str(if is_de {
                r#"<div style="margin-top:1rem;"><span class="badge warn">Noch nicht aktiviert</span><p class="muted">Wähle eine der folgenden Aktivierungsarten.</p></div>"#
            } else {
                r#"<div style="margin-top:1rem;"><span class="badge warn">Not Activated Yet</span><p class="muted">Complete one of the activation methods below.</p></div>"#
            });
        }
    }
    body.push_str("</div>");

    let key_for_forms = clean_key.as_deref().unwrap_or("");
    let esc_key = escape_html(key_for_forms);
    let revocation_opt = state.db.get_revocation().ok().flatten();
    if let Some(ref rev) = revocation_opt {
        if is_de {
            let status_label = if now >= rev.effective_at {
                "Dienst eingestellt"
            } else {
                "Dienst läuft aus"
            };
            let _ = write!(
                body,
                r#"<div class="alert warn"><strong>{status_label}:</strong> Neue Registrierungen sind geschlossen. Wirksam ab <code>{}</code>. Bestehende Konten können weiter den Status prüfen oder unten eine Löschung anfordern.</div>"#,
                escape_html(&format_utc_timestamp(rev.effective_at)),
            );
        } else {
            let status_label = if now >= rev.effective_at {
                "Service Retired"
            } else {
                "Service Draining"
            };
            let _ = write!(
                body,
                r#"<div class="alert warn"><strong>{status_label}:</strong> New registrations are closed. Effective <code>{}</code>. Existing accounts may still check status or request GDPR deletion below.</div>"#,
                escape_html(&format_utc_timestamp(rev.effective_at)),
            );
        }
    }

    if revocation_opt.is_none() {
        // Email Double-Opt-In Card
        if state.config.gate_enabled("email") {
            let store_contact = state
                .config
                .profiles
                .get(&state.config.mode.default_public_profile)
                .is_some_and(|p| p.store_contact_email);
            let pii_note = if store_contact {
                if is_de {
                    "Die E-Mail-Adresse wird verschlüsselt zur Kontoverwaltung gespeichert."
                } else {
                    "Email is stored encrypted for account management."
                }
            } else if is_de {
                "Datensparsamkeit (DSGVO): Deine E-Mail-Adresse wird NICHT im Klartext gespeichert. Es wird nur ein verschlüsselter HMAC-SHA256-Abdruck gespeichert, um das Limit pro E-Mail durchzusetzen und eine Selbstlöschung zu bestätigen."
            } else {
                "Zero-PII GDPR Privacy: your email address is NOT saved on disk. Only a keyed HMAC-SHA256 hash is kept to enforce the per-email account limit and verify self-deletion."
            };
            let max_per_email = state.config.email.max_accounts_per_email;
            let auto_delete_days = public_auto_delete_days(&state.config);
            let mut limit_note = if is_de {
                if max_per_email == 1 {
                    "Limit: 1 Konto pro E-Mail. Das Löschen eines Kontos in der App gibt den Platz wieder frei."
                        .to_string()
                } else {
                    format!(
                        "Limit: bis zu {} Konten pro E-Mail. Das Löschen eines Kontos in der App gibt den Platz wieder frei.",
                        max_per_email
                    )
                }
            } else if max_per_email == 1 {
                "Limit: 1 account per email. Deleting an account in the app frees its slot."
                    .to_string()
            } else {
                format!(
                    "Limit: up to {} accounts per email. Deleting an account in the app frees its slot.",
                    max_per_email
                )
            };
            if auto_delete_days > 0 {
                if is_de {
                    let _ = write!(
                        limit_note,
                        " Ungenutzte kostenlose Konten werden nach {} Tagen automatisch gelöscht.",
                        auto_delete_days
                    );
                } else {
                    let _ = write!(
                        limit_note,
                        " Unused free accounts are auto-deleted after {} days.",
                        auto_delete_days
                    );
                }
            }
            let _ = write!(
                body,
                r#"<div class="card">
            <h2>{heading}</h2>
            <p class="muted">{pii_note}</p>
            <p class="muted"><strong>{limit_note}</strong></p>
            <form method="POST" action="{reg_base}/email">
              {lang_hidden}
              <label>{key_lbl}</label>
              <input name="pubkey" value="{esc_key}" placeholder="{key_ph}" required>
              <label>{mail_lbl}</label>
              <input type="email" name="email" placeholder="{mail_ph}" required>
              <button type="submit">{btn}</button>
            </form></div>"#,
                heading = if is_de {
                    "Schnell per E-Mail-Bestätigung aktivieren"
                } else {
                    "Activate Free Tier via Email Verification"
                },
                pii_note = pii_note,
                limit_note = escape_html(&limit_note),
                reg_base = escape_html(&reg_base),
                key_lbl = if is_de {
                    "Öffentlicher Postfach-Schlüssel (64 Hex)"
                } else {
                    "Public Sync Key (64 hex)"
                },
                esc_key = esc_key,
                key_ph = if is_de {
                    "64-stelliger Schlüssel aus der App"
                } else {
                    "64-hex pubkey"
                },
                mail_lbl = if is_de {
                    "E-Mail-Adresse"
                } else {
                    "Email Address"
                },
                mail_ph = if is_de {
                    "du@beispiel.de"
                } else {
                    "you@example.org"
                },
                btn = if is_de {
                    "Bestätigungslink senden"
                } else {
                    "Send Confirmation Link"
                },
            );
        }

        // Redeem Code Card (Invite or Paid Upgrade)
        if state.config.gate_enabled("code") {
            let _ = write!(
                body,
                r#"<div class="card">
            <h2>{heading}</h2>
            <p class="muted">{intro}</p>
            <form method="POST" action="{reg_base}/redeem">
              <label>{key_lbl}</label>
              <input name="pubkey" value="{esc_key}" placeholder="{key_ph}" required>
              <label>{code_lbl}</label>
              <input name="code" placeholder="PRO-XXXXXX-XXXXXX" required>
              <button type="submit">{btn}</button>
            </form></div>"#,
                heading = if is_de {
                    "Mit Einladungscode aktivieren oder upgraden"
                } else {
                    "Activate or Upgrade with Redeem Code"
                },
                intro = if is_de {
                    "Gib einen Einladungs- oder Upgrade-Code ein."
                } else {
                    "Enter an Invite Code or Supporter Pro Upgrade Code."
                },
                reg_base = escape_html(&reg_base),
                key_lbl = if is_de {
                    "Öffentlicher Postfach-Schlüssel (64 Hex)"
                } else {
                    "Public Sync Key (64 hex)"
                },
                esc_key = esc_key,
                key_ph = if is_de {
                    "64-stelliger Schlüssel aus der App"
                } else {
                    "64-hex pubkey"
                },
                code_lbl = if is_de { "Code" } else { "Redeem Code" },
                btn = if is_de {
                    "Code einlösen"
                } else {
                    "Redeem Code"
                },
            );
        }

        // PoW Gate Card (always visible when enabled; zero fetch()/CSP changes)
        if state.config.gate_enabled("pow") {
            let difficulty = state.config.security.pow_difficulty_bits;
            let wait_note = if difficulty >= 23 {
                if is_de {
                    r#"<p class="muted"><strong>Hinweis zur Rechenzeit:</strong> Im Browser kann diese Aufgabe je nach Gerät etwa 30&ndash;120 Sekunden dauern. Per E-Mail oder direkt in der Human-Money-App geht es deutlich schneller.</p>"#
                } else {
                    r#"<p class="muted"><strong>Wait-time note:</strong> Depending on your device, solving in the browser may take about 30&ndash;120 seconds. Email verification or connecting directly in the Human Money App is faster.</p>"#
                }
            } else {
                ""
            };
            if key_for_forms.is_empty() {
                let _ = write!(
                    body,
                    r#"<div class="card">
            <h2>{heading} ({difficulty} bits)</h2>
            <p class="muted">{intro}</p>
            {wait_note}
            <form method="GET" action="{reg_base}">
              {lang_hidden}
              <label for="pow-key">{key_label}</label>
              <input id="pow-key" name="key" placeholder="{key_ph}" required>
              <button type="submit" class="secondary">{load_btn}</button>
            </form></div>"#,
                    heading = if is_de {
                        "Ohne E-Mail aktivieren (Rechenaufgabe / Proof-of-Work)"
                    } else {
                        "Activate via Browser Proof-of-Work"
                    },
                    difficulty = difficulty,
                    intro = if is_de {
                        "Anonymer Spam-Schutz ohne E-Mail-Adresse. Gib zuerst deinen öffentlichen 64-Hex-Schlüssel ein, um die Rechenaufgabe zu laden."
                    } else {
                        "Spam protection without sharing an email address. Enter your 64-hex public sync key to load your challenge."
                    },
                    wait_note = wait_note,
                    reg_base = escape_html(&reg_base),
                    lang_hidden = lang_hidden,
                    key_label = if is_de {
                        "Öffentlicher Postfach-Schlüssel (64 Hex)"
                    } else {
                        "Public Sync Key (64 hex)"
                    },
                    key_ph = if is_de {
                        "64-stelliger Schlüssel aus der App"
                    } else {
                        "64-hex pubkey"
                    },
                    load_btn = if is_de {
                        "Aufgabe laden"
                    } else {
                        "Load Challenge"
                    },
                );
            } else {
                let challenge =
                    create_pow_challenge(state.db.pepper(), key_for_forms, difficulty, now);
                let _ = write!(
                    body,
                    r#"<div class="card">
            <h2>{heading} ({difficulty} bits)</h2>
            <p class="muted">{intro}</p>
            {wait_note}
            <form id="powForm" method="POST" action="{reg_base}/pow">
              <input type="hidden" name="pubkey" value="{esc_key}">
              <input type="hidden" name="challenge" id="powChallenge" value="{challenge}">
              <label>{nonce_label}</label>
              <input name="nonce" id="powNonce" placeholder="{nonce_ph}" required>
              <button type="button" id="powSolveBtn" class="secondary">{solve_btn}</button>
              <button type="button" id="powCancelBtn" class="secondary" style="display:none;">{cancel_btn}</button>
              <button type="submit">{submit_btn}</button>
              <span id="powStatus" class="muted" style="display:block;margin-top:.5rem;"></span>
            </form>
            <script>
            (function(){{
              var btn=document.getElementById('powSolveBtn');
              var cancelBtn=document.getElementById('powCancelBtn');
              var status=document.getElementById('powStatus');
              if(!btn||!status)return;
              var diff={difficulty};
              var chal=document.getElementById('powChallenge').value;
              var isDe={is_de_js};
              var cancelled=false;
              var running=false;
              var K=new Uint32Array([
                0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
                0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
                0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
                0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
                0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
                0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
                0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
                0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
              ]);
              var w=new Uint32Array(64);
              function compress(st,blk,off){{
                var i,t,s0,s1,ch,maj,t1,t2;
                for(i=0;i<16;i++){{
                  var p=off+(i<<2);
                  w[i]=((blk[p]<<24)|(blk[p+1]<<16)|(blk[p+2]<<8)|blk[p+3])>>>0;
                }}
                for(i=16;i<64;i++){{
                  var x=w[i-15],y=w[i-2];
                  s0=((x>>>7)|(x<<25))^((x>>>18)|(x<<14))^(x>>>3);
                  s1=((y>>>17)|(y<<15))^((y>>>19)|(y<<13))^(y>>>10);
                  w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;
                }}
                var a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],h=st[7];
                for(i=0;i<64;i++){{
                  s1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7));
                  ch=(e&f)^((~e)&g);
                  t1=(h+s1+ch+K[i]+w[i])>>>0;
                  s0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10));
                  maj=(a&b)^(a&c)^(b&c);
                  t2=(s0+maj)>>>0;
                  h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
                }}
                st[0]=(st[0]+a)>>>0;st[1]=(st[1]+b)>>>0;st[2]=(st[2]+c)>>>0;st[3]=(st[3]+d)>>>0;
                st[4]=(st[4]+e)>>>0;st[5]=(st[5]+f)>>>0;st[6]=(st[6]+g)>>>0;st[7]=(st[7]+h)>>>0;
              }}
              function okH0(h0,bits){{
                if(bits<=0)return true;
                if(bits>=32)return h0===0;
                return (h0>>>(32-bits))===0;
              }}
              cancelBtn.addEventListener('click',function(){{
                cancelled=true;
                cancelBtn.disabled=true;
              }});
              btn.addEventListener('click',function(){{
                if(running)return;
                running=true;cancelled=false;
                btn.disabled=true;
                cancelBtn.style.display='inline-block';
                cancelBtn.disabled=false;
                var prefixStr=chal+':';
                var prefix=new Uint8Array(prefixStr.length);
                for(var pi=0;pi<prefixStr.length;pi++)prefix[pi]=prefixStr.charCodeAt(pi)&0xff;
                var fullBlocks=prefix.length>>6;
                var baseH=new Uint32Array([
                  0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
                ]);
                for(var fb=0;fb<fullBlocks;fb++)compress(baseH,prefix,fb<<6);
                var tailOff=fullBlocks<<6;
                var tailLen=prefix.length-tailOff;
                var buf=new Uint8Array(128);
                for(var ti=0;ti<tailLen;ti++)buf[ti]=prefix[tailOff+ti];
                var st=new Uint32Array(8);
                var digits=new Uint8Array(20);
                var n=0,chunk=25000,t0=Date.now(),expected=Math.pow(2,diff);
                function step(){{
                  if(cancelled){{
                    running=false;btn.disabled=false;cancelBtn.style.display='none';
                    status.textContent=isDe?'Abgebrochen.':'Cancelled.';
                    return;
                  }}
                  var end=n+chunk;
                  for(;n<end;n++){{
                    var tmp=n,dl=0;
                    if(tmp===0){{digits[0]=48;dl=1;}}
                    else{{while(tmp>0){{digits[dl++]=48+(tmp%10);tmp=Math.floor(tmp/10);}}}}
                    var pos=tailLen;
                    for(var di=dl-1;di>=0;di--)buf[pos++]=digits[di];
                    var totalLen=prefix.length+dl;
                    var padEnd=(pos+9<=64)?64:128;
                    buf[pos++]=0x80;
                    while(pos<padEnd-8)buf[pos++]=0;
                    var bitLenLo=(totalLen*8)>>>0;
                    var bitLenHi=Math.floor((totalLen*8)/4294967296)>>>0;
                    buf[padEnd-8]=(bitLenHi>>>24)&0xff;buf[padEnd-7]=(bitLenHi>>>16)&0xff;
                    buf[padEnd-6]=(bitLenHi>>>8)&0xff;buf[padEnd-5]=bitLenHi&0xff;
                    buf[padEnd-4]=(bitLenLo>>>24)&0xff;buf[padEnd-3]=(bitLenLo>>>16)&0xff;
                    buf[padEnd-2]=(bitLenLo>>>8)&0xff;buf[padEnd-1]=bitLenLo&0xff;
                    st.set(baseH);
                    compress(st,buf,0);
                    if(padEnd===128)compress(st,buf,64);
                    if(okH0(st[0],diff)){{
                      document.getElementById('powNonce').value=String(n);
                      status.textContent=isDe
                        ?('Gelöst (Nonce='+n+'). Jetzt „Prüfen & aktivieren“ klicken.')
                        :('Solved (nonce='+n+'). Click Verify & Activate.');
                      running=false;btn.disabled=false;cancelBtn.style.display='none';
                      return;
                    }}
                  }}
                  var elapsed=Math.max(0.1,(Date.now()-t0)/1000);
                  var rate=Math.round(n/elapsed);
                  var eta=rate>0?Math.max(0,Math.round((expected-n)/rate)):0;
                  var etaStr=eta>0?(isDe?(' · geschätzt ca. '+eta+' s verbleibend'):(' · est. ~'+eta+'s left')):'';
                  status.textContent=(isDe?'Rechne… ':'Solving… ')+n.toLocaleString()+' ('+rate.toLocaleString()+' H/s)'+etaStr;
                  setTimeout(step,0);
                }}
                setTimeout(step,0);
              }});
            }})();
            </script></div>"#,
                    heading = if is_de {
                        "Ohne E-Mail aktivieren (Rechenaufgabe / Proof-of-Work)"
                    } else {
                        "Activate via Browser Proof-of-Work"
                    },
                    difficulty = difficulty,
                    intro = if is_de {
                        "Anonymer Spam-Schutz ohne E-Mail-Adresse."
                    } else {
                        "Spam protection without sharing an email address."
                    },
                    wait_note = wait_note,
                    reg_base = escape_html(&reg_base),
                    esc_key = esc_key,
                    challenge = escape_html(&challenge),
                    nonce_label = if is_de { "PoW-Nonce" } else { "PoW Nonce" },
                    nonce_ph = if is_de {
                        "Auf „Im Browser lösen“ klicken oder Nonce eingeben"
                    } else {
                        "Click Solve automatically or enter nonce"
                    },
                    solve_btn = if is_de {
                        "Im Browser lösen"
                    } else {
                        "Solve in Browser"
                    },
                    cancel_btn = if is_de { "Abbrechen" } else { "Cancel" },
                    submit_btn = if is_de {
                        "Prüfen & aktivieren"
                    } else {
                        "Verify & Activate"
                    },
                    is_de_js = if is_de { "true" } else { "false" },
                );
            }
        }

        // Open Registration Card
        if state.config.gate_enabled("open") {
            let _ = write!(
                body,
                r#"<div class="card">
            <h2>{heading}</h2>
            <p class="muted">{intro}</p>
            <form method="POST" action="{reg_base}/open">
              <label>{key_lbl}</label>
              <input name="pubkey" value="{esc_key}" placeholder="{key_ph}" required>
              <button type="submit">{btn}</button>
            </form></div>"#,
                heading = if is_de {
                    "Sofort aktivieren (offene Registrierung)"
                } else {
                    "Instant Activation (Open Registration)"
                },
                intro = if is_de {
                    "Es gelten tägliche Netz-Limits gegen Missbrauch."
                } else {
                    "Subject to daily subnet rate limits."
                },
                reg_base = escape_html(&reg_base),
                key_lbl = if is_de {
                    "Öffentlicher Postfach-Schlüssel (64 Hex)"
                } else {
                    "Public Sync Key (64 hex)"
                },
                esc_key = esc_key,
                key_ph = if is_de {
                    "64-stelliger Schlüssel aus der App"
                } else {
                    "64-hex pubkey"
                },
                btn = if is_de {
                    "Schlüssel jetzt aktivieren"
                } else {
                    "Activate Key Now"
                },
            );
        }
    } // end if revocation_opt.is_none()

    // Verified Self-Deletion Card (GDPR Art. 17)
    let _ = write!(
        body,
        r#"<div class="card">
        <h2>{heading}</h2>
        <p class="muted">{intro}</p>
        <form method="POST" action="{reg_base}/delete-request">
          <label>{key_lbl}</label>
          <input name="pubkey" value="{esc_key}" placeholder="{key_ph}" required>
          <label>{mail_lbl}</label>
          <input type="email" name="email" placeholder="{mail_ph}" required>
          <button type="submit" class="danger">{btn}</button>
        </form></div>"#,
        heading = if is_de {
            "Konto &amp; verschlüsselte Daten löschen (DSGVO-Selbstlöschung)"
        } else {
            "Delete Account &amp; Encrypted Blobs (GDPR Self-Deletion)"
        },
        intro = if is_de {
            r#"Eine unbestätigte Löschung nur per öffentlichem Schlüssel ist nicht erlaubt. Falls du dich per E-Mail registriert hast, gib deine Adresse unten ein, um einen Einmal-Löschlink zu erhalten. Andernfalls lösche direkt in der Human-Money-App per Signatur (<code>DELETE ?account</code>)."#
        } else {
            r#"Unauthenticated deletion by public key alone is forbidden. If you registered via email, confirm your email below to receive a single-use deletion link. Otherwise, delete directly inside the Human Money App via cryptographic signature (<code>DELETE ?account</code>)."#
        },
        reg_base = escape_html(&reg_base),
        key_lbl = if is_de {
            "Öffentlicher Postfach-Schlüssel (64 Hex)"
        } else {
            "Public Sync Key (64 hex)"
        },
        esc_key = esc_key,
        key_ph = if is_de {
            "64-stelliger Schlüssel aus der App"
        } else {
            "64-hex pubkey"
        },
        mail_lbl = if is_de {
            "Bei der Registrierung genutzte E-Mail"
        } else {
            "Email Used During Registration"
        },
        mail_ph = if is_de {
            "du@beispiel.de"
        } else {
            "you@example.org"
        },
        btn = if is_de {
            "Löschlink anfordern"
        } else {
            "Request Deletion Link"
        },
    );

    html_response(
        StatusCode::OK,
        layout_html_with_lang(
            if is_de {
                "Registrierung"
            } else {
                "Registration"
            },
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            &body,
            860,
            is_de,
        ),
    )
}

fn public_auto_delete_days(cfg: &Config) -> u32 {
    let default_is_free_pool = cfg
        .profiles
        .get(&cfg.mode.default_public_profile)
        .is_some_and(|p| p.is_free_pool);
    if default_is_free_pool {
        cfg.storage.inactive_free_account_days
    } else {
        0
    }
}

#[derive(Deserialize)]
struct EmailRegisterForm {
    pubkey: String,
    email: String,
    #[serde(default)]
    lang: Option<String>,
}

async fn register_email_submit(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Form(form): Form<EmailRegisterForm>,
) -> Response {
    if let Some(resp) = reject_if_revoked_registration(&state, false) {
        return resp;
    }
    let is_de = prefer_german(form.lang.as_deref(), &headers);
    let lang_suffix = lang_query_suffix(form.lang.as_deref());
    let reg_base = register_path_with_prefix(&state.config);
    if !state.config.gate_enabled("email") {
        return Redirect::to(&format!(
            "{}?err=Email+registration+disabled{}",
            reg_base, lang_suffix
        ))
        .into_response();
    }
    let ip = extract_client_ip(
        peer.map(|ConnectInfo(s)| s),
        &headers,
        state.config.server.trusted_proxy_hops,
    );
    let Some(pubkey) = normalize_pubkey_hex(&form.pubkey) else {
        return Redirect::to(&format!(
            "{}?err=Invalid+public+sync+key{}",
            reg_base, lang_suffix
        ))
        .into_response();
    };
    let Some(canon_email) = canonicalize_email(&form.email) else {
        return Redirect::to(&format!(
            "{}?key={}&err=Invalid+email+address{}",
            reg_base, pubkey, lang_suffix
        ))
        .into_response();
    };
    if let Some(resp) = ensure_pubkey_unregistered_for_public_gate(&state, &pubkey, lang_suffix) {
        return resp;
    }
    let slot_status =
        match state
            .db
            .check_email_registration_allowed(&state.config, &canon_email, &pubkey)
        {
            Ok(status) => status,
            Err(err) => {
                return Redirect::to(&format!(
                    "{}?key={}&err={}{}",
                    reg_base,
                    pubkey,
                    url_encode(&sanitize_db_err_for_ui(&err)),
                    lang_suffix
                ))
                .into_response();
            }
        };
    let Some(subnet_guard) = state.rate_limiter.try_reserve_registration_subnet(ip) else {
        let _ = record_registration_subnet_limit(&state, "email");
        return Redirect::to(&format!(
            "{}?key={}&err=Daily+subnet+registration+limit+reached{}",
            reg_base, pubkey, lang_suffix
        ))
        .into_response();
    };

    let now = unix_now();
    let email_hmac = hmac_email(state.db.pepper(), &canon_email);
    let profile_name = state.config.mode.default_public_profile.clone();
    let store_contact = state
        .config
        .profiles
        .get(&profile_name)
        .is_some_and(|p| p.store_contact_email);

    let claims = SignedActionToken {
        action: "confirm_register".to_string(),
        pubkey: pubkey.clone(),
        email_hmac,
        contact_email: if store_contact {
            Some(canon_email.clone())
        } else {
            None
        },
        profile: profile_name,
        exp: now.saturating_add((state.config.email.token_ttl_minutes as u64).max(5) * 60),
        jti: random_hex(16),
    };
    let token = sign_stateless_token(state.db.pepper(), &claims);
    let confirm_link = format!(
        "{}{}/confirm?token={}&lang={}",
        state.config.server.public_base_url,
        state.config.mode.register_path,
        token,
        if is_de { "de" } else { "en" }
    );
    let after_count = slot_status.active_count.saturating_add(1);
    let remaining = slot_status.max_accounts.saturating_sub(after_count);
    let auto_delete_days = public_auto_delete_days(&state.config);
    let (mail_subject, mail_body) = if is_de {
        let auto_delete_line = if auto_delete_days > 0 {
            format!(
                "\nUngenutzte kostenlose Konten werden nach {} Tagen automatisch gelöscht (der Platz wird wieder frei).",
                auto_delete_days
            )
        } else {
            String::new()
        };
        (
            format!(
                "{} — Freischaltung des Postfach-Schlüssels bestätigen",
                state.config.mode.service_name
            ),
            format!(
                "Hallo,\n\nbitte bestätige deinen Human-Money-Postfach-Schlüssel:\n{}\n\nHier freischalten (gültig für {} Min.):\n{}\n\n--- Info ---\nKonten mit dieser E-Mail: {} / {} (nach Freischaltung: {} / {}, {} frei)\nBewahre diese E-Mail auf, falls du diesen Schlüssel später löschen möchtest.{}\n",
                pubkey,
                state.config.email.token_ttl_minutes,
                confirm_link,
                slot_status.active_count,
                slot_status.max_accounts,
                after_count,
                slot_status.max_accounts,
                remaining,
                auto_delete_line,
            ),
        )
    } else {
        let auto_delete_line = if auto_delete_days > 0 {
            format!(
                "\nUnused free accounts are auto-deleted after {} days (slot becomes free again).",
                auto_delete_days
            )
        } else {
            String::new()
        };
        (
            format!(
                "{} — Confirm Sync Key Activation",
                state.config.mode.service_name
            ),
            format!(
                "Hello,\n\nPlease confirm your Human Money Postbox key:\n{}\n\nActivate here (valid for {} min):\n{}\n\n--- Info ---\nAccounts with this email: {} / {} (after activation: {} / {}, {} free)\nKeep this email if you later want to delete this key.{}\n",
                pubkey,
                state.config.email.token_ttl_minutes,
                confirm_link,
                slot_status.active_count,
                slot_status.max_accounts,
                after_count,
                slot_status.max_accounts,
                remaining,
                auto_delete_line,
            ),
        )
    };
    if let Err(err) = state
        .send_mail_tracked(form.email.trim(), &mail_subject, &mail_body)
        .await
    {
        tracing::error!(error = %err, "Failed to send confirmation email");
        return Redirect::to(&format!(
            "{}?key={}&err={}{}",
            reg_base,
            pubkey,
            url_encode(if is_de {
                "Bestätigungs-E-Mail konnte nicht gesendet werden. Bitte kontaktiere den Betreiber."
            } else {
                "Failed to send confirmation email. Please contact the operator."
            }),
            lang_suffix,
        ))
        .into_response();
    }
    subnet_guard.commit();

    Redirect::to(&format!(
        "{}?key={}&msg=email_sent{}",
        reg_base, pubkey, lang_suffix
    ))
    .into_response()
}

#[derive(Deserialize)]
struct TokenQuery {
    #[serde(default)]
    token: String,
    #[serde(default)]
    lang: Option<String>,
}

#[derive(Deserialize)]
struct TokenForm {
    token: String,
    #[serde(default)]
    lang: Option<String>,
}

async fn register_confirm(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
) -> Response {
    let is_de = prefer_german(q.lang.as_deref(), &headers);
    let lang_suffix = lang_query_suffix(q.lang.as_deref());
    let reg_base = register_path_with_prefix(&state.config);
    let root_path = if state.config.base_path_prefix().is_empty() {
        "/".to_string()
    } else {
        state.config.base_path_prefix()
    };
    if !state.config.mode.enable_public_registration {
        return Redirect::to(&root_path).into_response();
    }
    if let Some(resp) = reject_if_revoked_registration(&state, false) {
        return resp;
    }
    if !state.config.gate_enabled("email") {
        return Redirect::to(&format!(
            "{}?err=Email+registration+disabled{}",
            reg_base, lang_suffix
        ))
        .into_response();
    }
    let now = unix_now();
    let claims = match verify_stateless_token(state.db.pepper(), &q.token, "confirm_register", now)
    {
        Ok(c) => c,
        Err(e) => {
            return Redirect::to(&format!("{}?err={}{}", reg_base, url_encode(&e), lang_suffix))
                .into_response();
        }
    };
    let Some(pubkey) = normalize_pubkey_hex(&claims.pubkey) else {
        return Redirect::to(&format!(
            "{}?err=Invalid+public+sync+key{}",
            reg_base, lang_suffix
        ))
        .into_response();
    };
    if state
        .db
        .is_action_jti_used(&claims.jti, now)
        .unwrap_or(false)
    {
        return Redirect::to(&format!(
            "{}?key={}&err=Confirmation+link+already+used{}",
            reg_base, pubkey, lang_suffix
        ))
        .into_response();
    }
    let lang_hidden = lang_hidden_input(q.lang.as_deref());
    let body = if is_de {
        format!(
            r#"<div class="card">
        <h2>Freischaltung des Postfach-Schlüssels bestätigen</h2>
        <p class="muted">Bestätige die Freischaltung für den öffentlichen Postfach-Schlüssel <code>{}</code> im Profil <strong>{}</strong>.</p>
        <form method="POST" action="{}/confirm">
          <input type="hidden" name="token" value="{}">
          {}
          <button type="submit">Schlüssel jetzt freischalten</button>
        </form>
        </div>"#,
            escape_html(&pubkey),
            escape_html(&claims.profile),
            escape_html(&reg_base),
            escape_html(&q.token),
            lang_hidden,
        )
    } else {
        format!(
            r#"<div class="card">
        <h2>Confirm Sync Key Activation</h2>
        <p class="muted">Confirm activation for public sync key <code>{}</code> on profile <strong>{}</strong>.</p>
        <form method="POST" action="{}/confirm">
          <input type="hidden" name="token" value="{}">
          {}
          <button type="submit">Confirm &amp; Activate Key</button>
        </form>
        </div>"#,
            escape_html(&pubkey),
            escape_html(&claims.profile),
            escape_html(&reg_base),
            escape_html(&q.token),
            lang_hidden,
        )
    };
    html_response(
        StatusCode::OK,
        layout_html_with_lang(
            if is_de {
                "Registrierung bestätigen"
            } else {
                "Confirm Registration"
            },
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            &body,
            860,
            is_de,
        ),
    )
}

async fn register_confirm_post(
    State(state): State<AppState>,
    Form(form): Form<TokenForm>,
) -> Response {
    let lang_suffix = lang_query_suffix(form.lang.as_deref());
    let reg_base = register_path_with_prefix(&state.config);
    let root_path = if state.config.base_path_prefix().is_empty() {
        "/".to_string()
    } else {
        state.config.base_path_prefix()
    };
    if !state.config.mode.enable_public_registration {
        return Redirect::to(&root_path).into_response();
    }
    if let Some(resp) = reject_if_revoked_registration(&state, false) {
        return resp;
    }
    if !state.config.gate_enabled("email") {
        return Redirect::to(&format!(
            "{}?err=Email+registration+disabled{}",
            reg_base, lang_suffix
        ))
        .into_response();
    }
    let now = unix_now();
    let claims =
        match verify_stateless_token(state.db.pepper(), &form.token, "confirm_register", now) {
            Ok(c) => c,
            Err(e) => {
                return Redirect::to(&format!(
                    "{}?err={}{}",
                    reg_base,
                    url_encode(&e),
                    lang_suffix
                ))
                .into_response();
            }
        };
    let Some(pubkey) = normalize_pubkey_hex(&claims.pubkey) else {
        return Redirect::to(&format!(
            "{}?err=Invalid+public+sync+key{}",
            reg_base, lang_suffix
        ))
        .into_response();
    };

    // Atomically consume JTI and register user in one write transaction.
    let res = state.db.confirm_email_registration_with_jti(
        &state.config,
        &claims.jti,
        claims.exp,
        &pubkey,
        &claims.profile,
        &claims.email_hmac,
        claims.contact_email.as_deref(),
        now,
    );
    match res {
        Ok((_, slot_status)) => {
            state.metrics.record_activity(ActivityCategory::Register);
            Redirect::to(&format!(
                "{}?key={}&msg=key_activated&count={}&max={}{}",
                reg_base, pubkey, slot_status.active_count, slot_status.max_accounts, lang_suffix
            ))
            .into_response()
        }
        Err(e) => Redirect::to(&format!(
            "{}?key={}&err={}{}",
            reg_base,
            pubkey,
            url_encode(&sanitize_db_err_for_ui(&e)),
            lang_suffix
        ))
        .into_response(),
    }
}

#[derive(Deserialize)]
struct RedeemForm {
    pubkey: String,
    code: String,
}

async fn register_redeem_submit(
    State(state): State<AppState>,
    Form(form): Form<RedeemForm>,
) -> Response {
    if let Some(resp) = reject_if_revoked_registration(&state, false) {
        return resp;
    }
    let reg_base = register_path_with_prefix(&state.config);
    if !state.config.gate_enabled("code") {
        return Redirect::to(&format!("{}?err=Code+redemption+disabled", reg_base)).into_response();
    }
    let Some(pubkey) = normalize_pubkey_hex(&form.pubkey) else {
        return Redirect::to(&format!("{}?err=Invalid+public+sync+key", reg_base)).into_response();
    };
    let now = unix_now();
    match state
        .db
        .redeem_code_for_pubkey(&state.config, &pubkey, &form.code, now)
    {
        Ok(rec) => {
            state.metrics.record_activity(ActivityCategory::Register);
            Redirect::to(&format!(
                "{}?key={}&msg=code_redeemed&profile={}",
                reg_base,
                pubkey,
                url_encode(&rec.profile)
            ))
            .into_response()
        }
        Err(e) => Redirect::to(&format!(
            "{}?key={}&err={}",
            reg_base,
            pubkey,
            url_encode(&sanitize_db_err_for_ui(&e))
        ))
        .into_response(),
    }
}

#[derive(Deserialize)]
struct PowChallengeJsonRequest {
    pubkey: String,
}

#[derive(Serialize)]
struct PowChallengeJsonResponse {
    challenge: String,
    difficulty_bits: u8,
    expires_at: u64,
}

#[derive(Deserialize)]
struct PowSubmitJsonRequest {
    pubkey: String,
    challenge: String,
    nonce: String,
    signature: String,
}

async fn register_pow_challenge_json(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    payload_res: Result<Json<PowChallengeJsonRequest>, JsonRejection>,
) -> Response {
    if let Some(resp) = reject_if_revoked_registration(&state, true) {
        return resp;
    }
    if !state.config.gate_enabled("pow") {
        return json_error(StatusCode::FORBIDDEN, "PoW registration disabled");
    }
    let ip = extract_client_ip(
        peer.map(|ConnectInfo(s)| s),
        &headers,
        state.config.server.trusted_proxy_hops,
    );
    let Json(payload) = match payload_res {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid JSON body"),
    };
    let Some(pubkey) = normalize_pubkey_hex(&payload.pubkey) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid public sync key");
    };
    if !state.rate_limiter.is_registration_subnet_allowed(ip) {
        return daily_subnet_limit_json_response(&state, "pow");
    }
    if let Err(err) = state
        .db
        .check_pow_challenge_eligible(&state.config, &pubkey)
    {
        return db_err_to_response(err);
    }
    let now = unix_now();
    let difficulty = state.config.security.pow_difficulty_bits;
    let challenge = create_pow_challenge(state.db.pepper(), &pubkey, difficulty, now);
    let mut resp = (
        StatusCode::OK,
        Json(PowChallengeJsonResponse {
            challenge,
            difficulty_bits: difficulty,
            expires_at: now.saturating_add(300),
        }),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn register_pow_submit_json(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    payload_res: Result<Json<PowSubmitJsonRequest>, JsonRejection>,
) -> Response {
    if let Some(resp) = reject_if_revoked_registration(&state, true) {
        return resp;
    }
    if !state.config.gate_enabled("pow") {
        return json_error(StatusCode::FORBIDDEN, "PoW registration disabled");
    }
    let ip = extract_client_ip(
        peer.map(|ConnectInfo(s)| s),
        &headers,
        state.config.server.trusted_proxy_hops,
    );
    let Json(payload) = match payload_res {
        Ok(v) => v,
        Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid JSON body"),
    };
    let Some(pubkey) = normalize_pubkey_hex(&payload.pubkey) else {
        return json_error(StatusCode::BAD_REQUEST, "Invalid public sync key");
    };
    if payload.challenge.is_empty() || payload.challenge != payload.challenge.trim() {
        return json_error(StatusCode::BAD_REQUEST, "Malformed PoW challenge");
    }
    if payload.nonce.is_empty() || payload.nonce != payload.nonce.trim() {
        return json_error(StatusCode::BAD_REQUEST, "Malformed PoW nonce");
    }
    let drop_pub = state.db.effective_drop_pub(&state.config);
    if verify_pow_registration_signature(
        &drop_pub,
        &pubkey,
        &payload.challenge,
        &payload.nonce,
        &payload.signature,
    )
    .is_err()
    {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "Invalid PoW registration signature",
        );
    }
    let now = unix_now();
    if let Err(err) = verify_pow_solution(
        state.db.pepper(),
        &payload.challenge,
        &pubkey,
        &payload.nonce,
        now,
    ) {
        return json_error(StatusCode::UNPROCESSABLE_ENTITY, &err);
    }
    let Some(subnet_guard) = state.rate_limiter.try_reserve_registration_subnet(ip) else {
        return daily_subnet_limit_json_response(&state, "pow");
    };
    let pow_exp = payload
        .challenge
        .split('.')
        .nth(2)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| now.saturating_add(300));
    let pow_jti = format!("pow:{}", sha256_hex(payload.challenge.as_bytes()));
    match state
        .db
        .register_pow_user_atomic(&state.config, &pubkey, &pow_jti, pow_exp, now)
    {
        Ok(rec) => {
            subnet_guard.commit();
            state.metrics.record_activity(ActivityCategory::Register);
            let mut channels: std::collections::BTreeSet<String> = state
                .config
                .profiles
                .get(&rec.profile)
                .map(|p| p.channels.keys().cloned().collect())
                .unwrap_or_default();
            if state.config.lock.enabled {
                channels.insert("lock".to_string());
            }
            let channels: Vec<String> = channels.into_iter().collect();
            let mut resp = (
                StatusCode::OK,
                Json(serde_json::json!({
                    "registered": true,
                    "profile": rec.profile,
                    "channels": channels,
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(err) => db_err_to_response(err),
    }
}

#[derive(Deserialize)]
struct PowForm {
    pubkey: String,
    challenge: String,
    nonce: String,
}

async fn register_pow_submit(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Form(form): Form<PowForm>,
) -> Response {
    if let Some(resp) = reject_if_revoked_registration(&state, false) {
        return resp;
    }
    let reg_base = register_path_with_prefix(&state.config);
    if !state.config.gate_enabled("pow") {
        return Redirect::to(&format!("{}?err=PoW+registration+disabled", reg_base))
            .into_response();
    }
    let ip = extract_client_ip(
        peer.map(|ConnectInfo(s)| s),
        &headers,
        state.config.server.trusted_proxy_hops,
    );
    let Some(pubkey) = normalize_pubkey_hex(&form.pubkey) else {
        return Redirect::to(&format!("{}?err=Invalid+public+sync+key", reg_base)).into_response();
    };
    if let Some(resp) = ensure_pubkey_unregistered_for_public_gate(&state, &pubkey, "") {
        return resp;
    }
    let challenge = form.challenge.trim();
    let now = unix_now();
    if let Err(err) = verify_pow_solution(state.db.pepper(), challenge, &pubkey, &form.nonce, now) {
        return Redirect::to(&format!(
            "{}?key={}&err={}",
            reg_base,
            pubkey,
            url_encode(&err)
        ))
        .into_response();
    }
    let Some(subnet_guard) = state.rate_limiter.try_reserve_registration_subnet(ip) else {
        let _ = record_registration_subnet_limit(&state, "pow");
        return Redirect::to(&format!(
            "{}?key={}&err=Daily+subnet+registration+limit+reached",
            reg_base, pubkey
        ))
        .into_response();
    };
    let pow_exp = challenge
        .split('.')
        .nth(2)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| now.saturating_add(300));
    let pow_jti = format!("pow:{}", sha256_hex(challenge.as_bytes()));
    match state
        .db
        .register_pow_user_atomic(&state.config, &pubkey, &pow_jti, pow_exp, now)
    {
        Ok(_) => {
            subnet_guard.commit();
            state.metrics.record_activity(ActivityCategory::Register);
            Redirect::to(&format!(
                "{}?key={}&msg=pow_activated",
                reg_base, pubkey
            ))
            .into_response()
        }
        Err(e) => Redirect::to(&format!(
            "{}?key={}&err={}",
            reg_base,
            pubkey,
            url_encode(&sanitize_db_err_for_ui(&e))
        ))
        .into_response(),
    }
}

#[derive(Deserialize)]
struct OpenForm {
    pubkey: String,
}

async fn register_open_submit(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Form(form): Form<OpenForm>,
) -> Response {
    if let Some(resp) = reject_if_revoked_registration(&state, false) {
        return resp;
    }
    let reg_base = register_path_with_prefix(&state.config);
    if !state.config.gate_enabled("open") {
        return Redirect::to(&format!("{}?err=Open+registration+disabled", reg_base))
            .into_response();
    }
    let ip = extract_client_ip(
        peer.map(|ConnectInfo(s)| s),
        &headers,
        state.config.server.trusted_proxy_hops,
    );
    let Some(pubkey) = normalize_pubkey_hex(&form.pubkey) else {
        return Redirect::to(&format!("{}?err=Invalid+public+sync+key", reg_base)).into_response();
    };
    if let Some(resp) = ensure_pubkey_unregistered_for_public_gate(&state, &pubkey, "") {
        return resp;
    }
    let Some(subnet_guard) = state.rate_limiter.try_reserve_registration_subnet(ip) else {
        let _ = record_registration_subnet_limit(&state, "open");
        return Redirect::to(&format!(
            "{}?key={}&err=Daily+subnet+registration+limit+reached",
            reg_base, pubkey
        ))
        .into_response();
    };
    let now = unix_now();
    let prof = state.config.mode.default_public_profile.clone();
    match state
        .db
        .register_or_upgrade_user(&state.config, &pubkey, &prof, None, None, "open", now)
    {
        Ok(_) => {
            subnet_guard.commit();
            state.metrics.record_activity(ActivityCategory::Register);
            Redirect::to(&format!(
                "{}?key={}&msg=open_activated",
                reg_base, pubkey
            ))
            .into_response()
        }
        Err(e) => Redirect::to(&format!(
            "{}?key={}&err={}",
            reg_base,
            pubkey,
            url_encode(&sanitize_db_err_for_ui(&e))
        ))
        .into_response(),
    }
}

#[derive(Deserialize)]
struct DeleteRequestForm {
    pubkey: String,
    email: String,
}

async fn register_delete_request(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Form(form): Form<DeleteRequestForm>,
) -> Response {
    let reg_base = register_path_with_prefix(&state.config);
    let Some(pubkey) = normalize_pubkey_hex(&form.pubkey) else {
        return Redirect::to(&format!("{}?err=Invalid+public+sync+key", reg_base)).into_response();
    };
    let Some(canon_email) = canonicalize_email(&form.email) else {
        return Redirect::to(&format!(
            "{}?key={}&err=Invalid+email+address",
            reg_base, pubkey
        ))
        .into_response();
    };

    let client_ip = extract_client_ip(
        peer.map(|ConnectInfo(s)| s),
        &headers,
        state.config.server.trusted_proxy_hops,
    );
    if !state.rate_limiter.allow_delete_request(client_ip, &pubkey) {
        return Redirect::to(&format!(
            "{}?key={}&err={}",
            reg_base,
            pubkey,
            url_encode("Too many deletion requests. Please wait a few minutes and try again.")
        ))
        .into_response();
    }

    let candidate_hmac = hmac_email(state.db.pepper(), &canon_email);
    if let Ok(Some(rec)) = state.db.get_registered_user(&pubkey) {
        if rec.email_hmac.as_deref() == Some(candidate_hmac.as_str()) {
            let now = unix_now();
            let claims = SignedActionToken {
                action: "delete_account".to_string(),
                pubkey: pubkey.clone(),
                email_hmac: candidate_hmac,
                contact_email: None,
                profile: rec.profile,
                exp: now.saturating_add(30 * 60),
                jti: random_hex(16),
            };
            let token = sign_stateless_token(state.db.pepper(), &claims);
            let del_link = format!(
                "{}{}/delete-confirm?token={}",
                state.config.server.public_base_url, state.config.mode.register_path, token
            );
            let mail_body = format!(
                "Hello,\n\nSomeone requested permanent deletion of your Human Money Postbox account and encrypted blobs for key:\n{}\n\nClick to permanently delete:\n{}\n\nIf you did not request this, ignore this email.\n",
                pubkey, del_link
            );
            let subject = format!(
                "{} — Confirm Account Deletion",
                state.config.mode.service_name
            );
            let recipient = form.email.trim().to_string();
            let state_bg = state.clone();
            // Dispatch asynchronously so response timing never reveals email<->pubkey matches.
            tokio::spawn(async move {
                let _ = state_bg
                    .send_mail_tracked(&recipient, &subject, &mail_body)
                    .await;
            });
        }
    }

    // Generic message prevents probing whether arbitrary key is bound to an email
    Redirect::to(&format!(
        "{}?key={}&msg=delete_requested",
        reg_base, pubkey
    ))
    .into_response()
}

async fn register_delete_confirm(
    State(state): State<AppState>,
    Query(q): Query<TokenQuery>,
) -> Response {
    let reg_base = register_path_with_prefix(&state.config);
    let now = unix_now();
    let claims = match verify_stateless_token(state.db.pepper(), &q.token, "delete_account", now) {
        Ok(c) => c,
        Err(e) => {
            return Redirect::to(&format!("{}?err={}", reg_base, url_encode(&e))).into_response();
        }
    };
    let Some(pubkey) = normalize_pubkey_hex(&claims.pubkey) else {
        return Redirect::to(&format!("{}?err=Invalid+public+sync+key", reg_base)).into_response();
    };
    match state.db.get_registered_user(&pubkey) {
        Ok(Some(rec)) if rec.email_hmac.as_deref() == Some(claims.email_hmac.as_str()) => {}
        Ok(Some(_)) => {
            return Redirect::to(&format!(
                "{}?key={}&err=Deletion+link+is+no+longer+valid+for+this+account",
                reg_base, pubkey
            ))
            .into_response();
        }
        Ok(None) => {
            return Redirect::to(&format!(
                "{}?key={}&err=Account+not+found",
                reg_base, pubkey
            ))
            .into_response();
        }
        Err(e) => {
            return Redirect::to(&format!(
                "{}?err={}",
                reg_base,
                url_encode(&sanitize_db_err_for_ui(&e))
            ))
            .into_response();
        }
    }
    if state
        .db
        .is_action_jti_used(&claims.jti, now)
        .unwrap_or(false)
    {
        return Redirect::to(&format!("{}?err=Deletion+link+already+used", reg_base))
            .into_response();
    }

    let body = format!(
        r#"<div class="card">
        <h2>Confirm Permanent Account Deletion</h2>
        <p class="muted">This will permanently delete your encrypted sync blobs and media for key <code>{}</code>. This action cannot be undone.</p>
        <form method="POST" action="{}/delete-confirm">
          <input type="hidden" name="token" value="{}">
          <button type="submit" class="danger">Permanently Delete My Data</button>
        </form>
        </div>"#,
        escape_html(&pubkey),
        escape_html(&reg_base),
        escape_html(&q.token)
    );
    html_response(
        StatusCode::OK,
        layout_html(
            "Confirm Account Deletion",
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            &body,
        ),
    )
}

async fn register_delete_confirm_post(
    State(state): State<AppState>,
    Form(form): Form<TokenForm>,
) -> Response {
    let reg_base = register_path_with_prefix(&state.config);
    let now = unix_now();
    let claims = match verify_stateless_token(state.db.pepper(), &form.token, "delete_account", now)
    {
        Ok(c) => c,
        Err(e) => {
            return Redirect::to(&format!("{}?err={}", reg_base, url_encode(&e))).into_response();
        }
    };
    let Some(pubkey) = normalize_pubkey_hex(&claims.pubkey) else {
        return Redirect::to(&format!("{}?err=Invalid+public+sync+key", reg_base)).into_response();
    };

    match state.db.get_registered_user(&pubkey) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return Redirect::to(&format!(
                "{}?key={}&err=Account+not+found",
                reg_base, pubkey
            ))
            .into_response();
        }
        Err(e) => {
            return Redirect::to(&format!(
                "{}?err={}",
                reg_base,
                url_encode(&sanitize_db_err_for_ui(&e))
            ))
            .into_response();
        }
    }

    match state.db.confirm_email_deletion_with_jti(
        &claims.jti,
        claims.exp,
        &pubkey,
        &claims.email_hmac,
        now,
    ) {
        Ok(outcome) => Redirect::to(&format!(
            "{}?key={}&msg=account_deleted&slots={}&media={}",
            reg_base, pubkey, outcome.deleted_slots, outcome.deleted_media
        ))
        .into_response(),
        Err(e) => Redirect::to(&format!(
            "{}?key={}&err={}",
            reg_base,
            pubkey,
            url_encode(&sanitize_db_err_for_ui(&e))
        ))
        .into_response(),
    }
}

pub(crate) fn register_path_with_prefix(cfg: &Config) -> String {
    format!("{}{}", cfg.base_path_prefix(), cfg.mode.register_path)
}

pub(crate) fn format_short_pubkey(pk: &str) -> String {
    let chars: Vec<char> = pk.chars().collect();
    if chars.len() >= 18 {
        let head: String = chars[..10].iter().collect();
        let tail: String = chars[chars.len() - 6..].iter().collect();
        format!("{}...{}", head, tail)
    } else {
        pk.to_string()
    }
}

pub(crate) fn parse_optional_positive_days(raw: &str) -> Result<Option<u32>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.parse::<u32>() {
        Ok(d) if d > 0 => Ok(Some(d)),
        _ => Err("Duration days must be a positive integer (or leave empty for permanent)"),
    }
}

fn reject_if_revoked_registration(state: &AppState, json_mode: bool) -> Option<Response> {
    match state.db.get_revocation() {
        Ok(None) => None,
        Ok(Some(rev)) => {
            if json_mode {
                Some(
                    (
                        StatusCode::GONE,
                        Json(serde_json::json!({
                            "error": "This sync service is no longer accepting new registrations",
                            "revocation": rev,
                        })),
                    )
                        .into_response(),
                )
            } else {
                Some(
                    (
                        StatusCode::GONE,
                        "This sync service is no longer accepting new registrations",
                    )
                        .into_response(),
                )
            }
        }
        Err(e) => Some(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                sanitize_db_err_for_ui(&e),
            )
                .into_response(),
        ),
    }
}

fn ensure_pubkey_unregistered_for_public_gate(
    state: &AppState,
    pubkey: &str,
    lang_suffix: &str,
) -> Option<Response> {
    let reg_base = register_path_with_prefix(&state.config);
    match state.db.get_registered_user(pubkey) {
        Ok(Some(rec)) => {
            let msg = if rec.status == AccountStatus::Suspended {
                "Account+is+suspended"
            } else {
                "Public+key+is+already+registered"
            };
            Some(
                Redirect::to(&format!("{}?key={}&err={}{}", reg_base, pubkey, msg, lang_suffix))
                    .into_response(),
            )
        }
        Ok(None) => None,
        Err(e) => Some(
            Redirect::to(&format!(
                "{}?key={}&err={}{}",
                reg_base,
                pubkey,
                url_encode(&sanitize_db_err_for_ui(&e)),
                lang_suffix
            ))
            .into_response(),
        ),
    }
}

pub(crate) fn url_encode(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_helpers_work_across_edge_cases() {
        assert_eq!(format_short_pubkey("short"), "short");
        assert_eq!(format_short_pubkey("äöüß"), "äöüß");
        assert_eq!(format_short_pubkey(&"a".repeat(64)), "aaaaaaaaaa...aaaaaa");
        assert_eq!(format_utc_timestamp(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc_timestamp(1_700_000_000), "2023-11-14 22:13 UTC");
    }
}
