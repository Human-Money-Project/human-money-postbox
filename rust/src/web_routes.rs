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
use crate::ratelimit::extract_client_ip;
use crate::state::{db_err_to_response, json_error, AppState};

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
    let contact_html = if operator_contact.trim().is_empty() {
        String::new()
    } else {
        format!(
            " | Contact: <code>{}</code>",
            escape_html(operator_contact.trim())
        )
    };
    format!(
        r#"<!doctype html>
<html lang="en">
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
  .row {{ display:grid; grid-template-columns:1fr 1fr; gap:1rem; }}
  @media(max-width:760px){{ .row{{ grid-template-columns:1fr; }} }}
  button,.btn {{ display:inline-flex; align-items:center; justify-content:center; gap:.35rem; margin-top:.75rem; min-height:40px; padding:.55rem .95rem; background:var(--acc); color:#062033; font-weight:600; border:0; border-radius:8px; cursor:pointer; text-decoration:none; font-size:.9rem; }}
  button.danger {{ background:var(--err); color:#fff; }}
  button.secondary,.btn.secondary {{ background:#334155; color:var(--text); }}
  button.sm,.btn.sm {{ margin-top:0; min-height:38px; padding:.35rem .65rem; font-size:.8rem; }}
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
</style>
</head>
<body>
<div class="wrap">
  <header><h1>{svc}</h1></header>
  <main>{body}</main>
  <footer class="footer">Human Money Postbox &mdash; Encrypted Zero-Knowledge Relay{contact_html}</footer>
</div>
</body>
</html>"#,
        title = escape_html(title),
        svc = escape_html(service_name),
        body = body,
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
}

async fn register_page(State(state): State<AppState>, Query(q): Query<RegisterQuery>) -> Response {
    if !state.config.mode.enable_public_registration {
        let html = layout_html(
            "Registration Disabled",
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            r#"<div class="card"><span class="badge warn">Private Host</span><p class="muted" style="margin-top:.75rem;">Public self-registration is disabled on this server.</p></div>"#,
        );
        return html_response(StatusCode::FORBIDDEN, html);
    }

    let reg_base = register_path_with_prefix(&state.config);
    let now = unix_now();
    let clean_key = normalize_pubkey_hex(&q.key);
    let key_input_val = clean_key.as_deref().unwrap_or(q.key.trim());

    let mut body = String::new();
    if let Some(ref m) = q.msg {
        let _ = write!(body, r#"<div class="alert ok">{}</div>"#, escape_html(m));
    }
    if let Some(ref e) = q.err {
        let _ = write!(body, r#"<div class="alert err">{}</div>"#, escape_html(e));
    }
    if !q.key.trim().is_empty() && clean_key.is_none() {
        body.push_str(
            r#"<div class="alert err">Invalid Sync Key format: expected 64 lowercase hexadecimal characters.</div>"#,
        );
    }

    // Key Status Card
    let _ = write!(
        body,
        r#"<div class="card"><h2>1. Your Public Sync Key</h2>
        <form method="GET" action="{reg_base}">
          <label for="key">Public Registration Key (64 hex chars)</label>
          <input id="key" name="key" value="{key_val}" placeholder="64-hex key from Human Money App" required>
          <button type="submit" class="secondary">Check Status</button>
        </form>"#,
        reg_base = escape_html(&reg_base),
        key_val = escape_html(key_input_val)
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
                r#"<span class="badge warn">Grace Period (Expiring Soon)</span>"#
            } else {
                r#"<span class="badge ok">Active</span>"#
            };
            let _ = write!(
                body,
                r#"<div style="margin-top:1rem;">{badge}
                <p>Profile: <strong>{}</strong> (Total quota: {})</p>"#,
                escape_html(&eff.profile.display_name),
                format_bytes(eff.profile.max_total_bytes)
            );
            if let Some(v) = eff.valid_until {
                let _ = write!(
                    body,
                    r#"<p class="muted">Valid until: <code>{}</code></p>"#,
                    escape_html(&format_utc_timestamp(v))
                );
            }
            if eff.in_grace_period {
                let _ = write!(
                    body,
                    r#"<div class="alert warn">Subscription expired &mdash; you are in the {} day grace window before automatic downgrade to the free profile.</div>"#,
                    state.config.storage.downgrade_grace_days
                );
            }
            body.push_str(
                r#"<p class="muted">You can now return to your Human Money App and click <strong>Re-check Activation</strong>.</p></div>"#,
            );
        } else if reg_rec
            .as_ref()
            .is_some_and(|r| r.status == AccountStatus::Suspended)
        {
            body.push_str(r#"<div style="margin-top:1rem;"><span class="badge err">Suspended</span><p class="muted">This account has been suspended by the operator.</p></div>"#);
        } else {
            body.push_str(r#"<div style="margin-top:1rem;"><span class="badge warn">Not Activated Yet</span><p class="muted">Complete one of the activation methods below.</p></div>"#);
        }
    }
    body.push_str("</div>");

    let key_for_forms = clean_key.as_deref().unwrap_or("");
    let esc_key = escape_html(key_for_forms);
    let revocation_opt = state.db.get_revocation().ok().flatten();
    if let Some(ref rev) = revocation_opt {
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

    if revocation_opt.is_none() {
        // Email Double-Opt-In Card
        if state.config.gate_enabled("email") {
            let store_contact = state
                .config
                .profiles
                .get(&state.config.mode.default_public_profile)
                .is_some_and(|p| p.store_contact_email);
            let pii_note = if store_contact {
                "Email is stored encrypted for account management."
            } else {
                "Zero-PII GDPR Privacy: your email address is NOT saved on disk. Only a keyed HMAC-SHA256 hash is kept to enforce the per-email account limit and verify self-deletion."
            };
            let max_per_email = state.config.email.max_accounts_per_email;
            let auto_delete_days = public_auto_delete_days(&state.config);
            let mut limit_note = if max_per_email == 1 {
                "Limit: 1 account per email. Deleting an account in the app frees its slot."
                    .to_string()
            } else {
                format!(
                    "Limit: up to {} accounts per email. Deleting an account in the app frees its slot.",
                    max_per_email
                )
            };
            if auto_delete_days > 0 {
                let _ = write!(
                    limit_note,
                    " Unused free accounts are auto-deleted after {} days.",
                    auto_delete_days
                );
            }
            let _ = write!(
                body,
                r#"<div class="card">
            <h2>Activate Free Tier via Email Verification</h2>
            <p class="muted">{pii_note}</p>
            <p class="muted"><strong>{limit_note}</strong></p>
            <form method="POST" action="{reg_base}/email">
              <label>Public Sync Key (64 hex)</label>
              <input name="pubkey" value="{esc_key}" placeholder="64-hex pubkey" required>
              <label>Email Address</label>
              <input type="email" name="email" placeholder="you@example.org" required>
              <button type="submit">Send Confirmation Link</button>
            </form></div>"#,
                pii_note = pii_note,
                limit_note = escape_html(&limit_note),
                reg_base = escape_html(&reg_base),
                esc_key = esc_key
            );
        }

        // Redeem Code Card (Invite or Paid Upgrade)
        if state.config.gate_enabled("code") {
            let _ = write!(
                body,
                r#"<div class="card">
            <h2>Activate or Upgrade with Redeem Code</h2>
            <p class="muted">Enter an Invite Code or Supporter Pro Upgrade Code.</p>
            <form method="POST" action="{reg_base}/redeem">
              <label>Public Sync Key (64 hex)</label>
              <input name="pubkey" value="{esc_key}" placeholder="64-hex pubkey" required>
              <label>Redeem Code</label>
              <input name="code" placeholder="PRO-XXXXXX-XXXXXX" required>
              <button type="submit">Redeem Code</button>
            </form></div>"#,
                reg_base = escape_html(&reg_base),
                esc_key = esc_key
            );
        }

        // PoW Gate Card
        if state.config.gate_enabled("pow") && !key_for_forms.is_empty() {
            let difficulty = state.config.security.pow_difficulty_bits;
            let challenge = create_pow_challenge(state.db.pepper(), key_for_forms, difficulty, now);
            let _ = write!(
                body,
                r#"<div class="card">
            <h2>Activate via Browser Proof-of-Work ({difficulty} bits)</h2>
            <p class="muted">Spam protection without sharing an email address.</p>
            <form id="powForm" method="POST" action="{reg_base}/pow">
              <input type="hidden" name="pubkey" value="{esc_key}">
              <input type="hidden" name="challenge" id="powChallenge" value="{challenge}">
              <label>PoW Nonce</label>
              <input name="nonce" id="powNonce" placeholder="Click Solve automatically or enter nonce" required>
              <button type="button" id="powSolveBtn" class="secondary">Solve in Browser</button>
              <button type="submit">Verify &amp; Activate</button>
              <span id="powStatus" class="muted" style="margin-left:.75rem;"></span>
            </form>
            <script>
            (function(){{
              var btn=document.getElementById('powSolveBtn');
              if(!btn||!window.crypto||!window.crypto.subtle)return;
              var diff={difficulty};
              var chal=document.getElementById('powChallenge').value;
              var status=document.getElementById('powStatus');
              function okZero(buf,bits){{
                var bytes=new Uint8Array(buf),need=bits;
                for(var i=0;i<bytes.length&&need>0;i++){{
                  if(need>=8){{if(bytes[i]!==0)return false;need-=8;}}
                  else{{var mask=0xff<<(8-need);if((bytes[i]&mask)!==0)return false;need=0;}}
                }}
                return true;
              }}
              btn.addEventListener('click',async function(){{
                btn.disabled=true;status.textContent='Solving...';
                var enc=new TextEncoder();
                for(var n=0;;n++){{
                  var data=enc.encode(chal+':'+n);
                  var hash=await crypto.subtle.digest('SHA-256',data);
                  if(okZero(hash,diff)){{
                    document.getElementById('powNonce').value=String(n);
                    status.textContent='Solved (nonce='+n+'). Click Verify & Activate.';
                    btn.disabled=false;
                    return;
                  }}
                  if(n%500===0)status.textContent='Solving... '+n;
                }}
              }});
            }})();
            </script></div>"#,
                difficulty = difficulty,
                reg_base = escape_html(&reg_base),
                esc_key = esc_key,
                challenge = escape_html(&challenge)
            );
        }

        // Open Registration Card
        if state.config.gate_enabled("open") {
            let _ = write!(
                body,
                r#"<div class="card">
            <h2>Instant Activation (Open Registration)</h2>
            <p class="muted">Subject to daily subnet rate limits.</p>
            <form method="POST" action="{reg_base}/open">
              <label>Public Sync Key (64 hex)</label>
              <input name="pubkey" value="{esc_key}" placeholder="64-hex pubkey" required>
              <button type="submit">Activate Key Now</button>
            </form></div>"#,
                reg_base = escape_html(&reg_base),
                esc_key = esc_key
            );
        }
    } // end if revocation_opt.is_none()

    // Verified Self-Deletion Card (GDPR Art. 17)
    let _ = write!(
        body,
        r#"<div class="card">
        <h2>Delete Account &amp; Encrypted Blobs (GDPR Self-Deletion)</h2>
        <p class="muted">Unauthenticated deletion by public key alone is forbidden. If you registered via email, confirm your email below to receive a single-use deletion link. Otherwise, delete directly inside the Human Money App via cryptographic signature (<code>DELETE ?account</code>).</p>
        <form method="POST" action="{reg_base}/delete-request">
          <label>Public Sync Key (64 hex)</label>
          <input name="pubkey" value="{esc_key}" placeholder="64-hex pubkey" required>
          <label>Email Used During Registration</label>
          <input type="email" name="email" placeholder="you@example.org" required>
          <button type="submit" class="danger">Request Deletion Link</button>
        </form></div>"#,
        reg_base = escape_html(&reg_base),
        esc_key = esc_key
    );

    html_response(
        StatusCode::OK,
        layout_html(
            "Registration",
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            &body,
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
    let reg_base = register_path_with_prefix(&state.config);
    if !state.config.gate_enabled("email") {
        return Redirect::to(&format!("{}?err=Email+registration+disabled", reg_base))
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
    let Some(canon_email) = canonicalize_email(&form.email) else {
        return Redirect::to(&format!(
            "{}?key={}&err=Invalid+email+address",
            reg_base, pubkey
        ))
        .into_response();
    };
    if let Some(resp) = ensure_pubkey_unregistered_for_public_gate(&state, &pubkey) {
        return resp;
    }
    let slot_status = match state
        .db
        .check_email_registration_allowed(&state.config, &canon_email, &pubkey)
    {
        Ok(status) => status,
        Err(err) => {
            return Redirect::to(&format!(
                "{}?key={}&err={}",
                reg_base,
                pubkey,
                url_encode(&sanitize_db_err_for_ui(&err))
            ))
            .into_response();
        }
    };
    let Some(subnet_guard) = state.rate_limiter.try_reserve_registration_subnet(ip) else {
        return Redirect::to(&format!(
            "{}?key={}&err=Daily+subnet+registration+limit+reached",
            reg_base, pubkey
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
        "{}{}/confirm?token={}",
        state.config.server.public_base_url, state.config.mode.register_path, token
    );
    let after_count = slot_status.active_count.saturating_add(1);
    let remaining = slot_status.max_accounts.saturating_sub(after_count);
    let auto_delete_days = public_auto_delete_days(&state.config);
    let auto_delete_line = if auto_delete_days > 0 {
        format!(
            "\nUnused free accounts are auto-deleted after {} days (slot becomes free again).",
            auto_delete_days
        )
    } else {
        String::new()
    };
    let mail_body = format!(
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
    );
    if let Err(err) = state
        .send_mail_tracked(
            form.email.trim(),
            &format!(
                "{} — Confirm Sync Key Activation",
                state.config.mode.service_name
            ),
            &mail_body,
        )
        .await
    {
        tracing::error!(error = %err, "Failed to send confirmation email");
        return Redirect::to(&format!(
            "{}?key={}&err={}",
            reg_base,
            pubkey,
            url_encode("Failed to send confirmation email. Please contact the operator.")
        ))
        .into_response();
    }
    subnet_guard.commit();

    Redirect::to(&format!(
        "{}?key={}&msg={}",
        reg_base,
        pubkey,
        url_encode(
            "Confirmation link dispatched. Check your inbox and click the link to activate."
        )
    ))
    .into_response()
}

#[derive(Deserialize)]
struct TokenQuery {
    #[serde(default)]
    token: String,
}

#[derive(Deserialize)]
struct TokenForm {
    token: String,
}

async fn register_confirm(State(state): State<AppState>, Query(q): Query<TokenQuery>) -> Response {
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
        return Redirect::to(&format!("{}?err=Email+registration+disabled", reg_base))
            .into_response();
    }
    let now = unix_now();
    let claims = match verify_stateless_token(state.db.pepper(), &q.token, "confirm_register", now)
    {
        Ok(c) => c,
        Err(e) => {
            return Redirect::to(&format!("{}?err={}", reg_base, url_encode(&e))).into_response();
        }
    };
    let Some(pubkey) = normalize_pubkey_hex(&claims.pubkey) else {
        return Redirect::to(&format!("{}?err=Invalid+public+sync+key", reg_base)).into_response();
    };
    if state
        .db
        .is_action_jti_used(&claims.jti, now)
        .unwrap_or(false)
    {
        return Redirect::to(&format!(
            "{}?key={}&err=Confirmation+link+already+used",
            reg_base, pubkey
        ))
        .into_response();
    }
    let body = format!(
        r#"<div class="card">
        <h2>Confirm Sync Key Activation</h2>
        <p class="muted">Confirm activation for public sync key <code>{}</code> on profile <strong>{}</strong>.</p>
        <form method="POST" action="{}/confirm">
          <input type="hidden" name="token" value="{}">
          <button type="submit">Confirm &amp; Activate Key</button>
        </form>
        </div>"#,
        escape_html(&pubkey),
        escape_html(&claims.profile),
        escape_html(&reg_base),
        escape_html(&q.token)
    );
    html_response(
        StatusCode::OK,
        layout_html(
            "Confirm Registration",
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            &body,
        ),
    )
}

async fn register_confirm_post(
    State(state): State<AppState>,
    Form(form): Form<TokenForm>,
) -> Response {
    if let Some(resp) = reject_if_revoked_registration(&state, false) {
        return resp;
    }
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
        return Redirect::to(&format!("{}?err=Email+registration+disabled", reg_base))
            .into_response();
    }
    let now = unix_now();
    let claims =
        match verify_stateless_token(state.db.pepper(), &form.token, "confirm_register", now) {
            Ok(c) => c,
            Err(e) => {
                return Redirect::to(&format!("{}?err={}", reg_base, url_encode(&e)))
                    .into_response();
            }
        };
    let Some(pubkey) = normalize_pubkey_hex(&claims.pubkey) else {
        return Redirect::to(&format!("{}?err=Invalid+public+sync+key", reg_base)).into_response();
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
        Ok((_, slot_status)) => Redirect::to(&format!(
            "{}?key={}&msg={}",
            reg_base,
            pubkey,
            url_encode(&format!(
                "Key activated! ({}/{} accounts for this email.) Return to the Human Money App and click Re-check Activation.",
                slot_status.active_count, slot_status.max_accounts
            ))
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
        Ok(rec) => Redirect::to(&format!(
            "{}?key={}&msg={}",
            reg_base,
            pubkey,
            url_encode(&format!("Code redeemed! Profile active: {}", rec.profile))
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
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Daily subnet registration limit reached",
        );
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
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Daily subnet registration limit reached",
        );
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
    if let Some(resp) = ensure_pubkey_unregistered_for_public_gate(&state, &pubkey) {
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
            Redirect::to(&format!(
                "{}?key={}&msg=Activated+via+Proof-of-Work!",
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
    if let Some(resp) = ensure_pubkey_unregistered_for_public_gate(&state, &pubkey) {
        return resp;
    }
    let Some(subnet_guard) = state.rate_limiter.try_reserve_registration_subnet(ip) else {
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
            Redirect::to(&format!(
                "{}?key={}&msg=Account+activated!",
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
        "{}?key={}&msg={}",
        reg_base,
        pubkey,
        url_encode("If the key and email match an email-verified account, a deletion confirmation link has been sent.")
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
            "{}?key={}&msg={}",
            reg_base,
            pubkey,
            url_encode(&format!(
                "Account data permanently deleted ({} slot(s), {} media blob(s)).",
                outcome.deleted_slots, outcome.deleted_media
            ))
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

fn ensure_pubkey_unregistered_for_public_gate(state: &AppState, pubkey: &str) -> Option<Response> {
    let reg_base = register_path_with_prefix(&state.config);
    match state.db.get_registered_user(pubkey) {
        Ok(Some(rec)) => {
            let msg = if rec.status == AccountStatus::Suspended {
                "Account+is+suspended"
            } else {
                "Public+key+is+already+registered"
            };
            Some(Redirect::to(&format!("{}?key={}&err={}", reg_base, pubkey, msg)).into_response())
        }
        Ok(None) => None,
        Err(e) => Some(
            Redirect::to(&format!(
                "{}?key={}&err={}",
                reg_base,
                pubkey,
                url_encode(&sanitize_db_err_for_ui(&e))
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
