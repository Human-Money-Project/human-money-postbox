use std::fmt::Write as _;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;

use crate::admin_ui_help::{
    explicit_lang_param, extract_cookie_value, help_icon, render_lang_switch, resolve_admin_lang,
    t, tip_attr, tooltip_js, ADMIN_LANG_COOKIE,
};
use crate::config::Config;
use crate::crypto::{
    constant_time_eq_str, create_admin_login_ticket, generate_session_csrf_pair,
    normalize_pubkey_hex, random_hex, unix_now, verify_admin_login_ticket_at,
    AdminLoginTicketError,
};
use crate::db::{AccountStatus, DbError, ExpiryUpdate, LabelUpdate};
use crate::ratelimit::extract_client_ip;
use crate::state::AppState;
use crate::web_routes::{
    escape_html, format_bytes, format_short_pubkey, format_utc_timestamp, html_response_with_csp,
    layout_html_with_lang, parse_optional_positive_days, sanitize_db_err_for_ui, url_encode,
};

const ADMIN_SESSION_COOKIE: &str = "humoco_admin_sess";
const PAGE_SIZE: usize = 50;

pub fn admin_ui_router(cfg: &Config) -> Router<AppState> {
    if !cfg.mode.enable_admin_ui {
        return Router::new();
    }
    Router::new()
        .route("/admin", get(admin_dashboard))
        .route("/admin/login", post(admin_login_submit))
        .route("/admin/logout", post(admin_logout_submit))
        .route("/admin/users/profile", post(admin_user_profile_submit))
        .route("/admin/users/status", post(admin_user_status_submit))
        .route("/admin/users/delete", post(admin_user_delete_submit))
        .route("/admin/users/label", post(admin_user_label_submit))
        .route("/admin/users/reencrypt", post(admin_users_reencrypt_submit))
        .route("/admin/codes", post(admin_create_code_submit))
        .route("/admin/codes/delete", post(admin_delete_code_submit))
        .route("/admin/lock/bootstrap", post(admin_lock_bootstrap_submit))
        .route("/admin/lock/selftest", post(admin_lock_selftest_submit))
        .route("/admin/lock/gc", post(admin_lock_gc_submit))
        .route("/admin/maintenance/run", post(admin_maintenance_run_submit))
        .route(
            "/admin/ratelimit/reset-registrations",
            post(admin_ratelimit_reset_registrations_submit),
        )
        .route("/admin/updates/check", post(admin_updates_check_submit))
        .route(
            "/admin/notifications/test",
            post(admin_notifications_test_submit),
        )
}

#[derive(Deserialize, Default)]
struct AdminPageQuery {
    #[serde(default)]
    tab: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    sort: String,
    #[serde(default)]
    dir: String,
    #[serde(default)]
    code_filter: String,
    #[serde(default)]
    page: usize,
    #[serde(default)]
    friends_page: usize,
    #[serde(default)]
    e: String,
    #[serde(default)]
    lang: String,
}

pub(crate) fn admin_base_path(cfg: &Config) -> String {
    format!("{}/admin", cfg.base_path_prefix())
}

pub(crate) fn admin_redirect(location: &str) -> Response {
    let mut resp = Redirect::to(location).into_response_with_no_store();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

trait IntoNoStore {
    fn into_response_with_no_store(self) -> Response;
}

impl IntoNoStore for Redirect {
    fn into_response_with_no_store(self) -> Response {
        use axum::response::IntoResponse;
        let mut r = self.into_response();
        r.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    }
}

fn admin_tab_redirect(cfg: &Config, tab: &str) -> Response {
    let base = admin_base_path(cfg);
    if tab.is_empty() || tab == "overview" {
        admin_redirect(&base)
    } else {
        admin_redirect(&format!("{}?tab={}", base, url_encode(tab)))
    }
}

fn admin_html_response(status: StatusCode, body: String, nonce: &str) -> Response {
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{}'; form-action 'self'; frame-ancestors 'none'",
        nonce
    );
    html_response_with_csp(status, body, &csp)
}

fn cookie_should_be_secure(cfg: &Config, headers: &HeaderMap) -> bool {
    let url_https = cfg
        .server
        .public_base_url
        .trim()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    if url_https {
        return true;
    }
    if cfg.server.trusted_proxy_hops > 0 {
        if let Some(proto) = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
        {
            return proto
                .split(',')
                .next()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"));
        }
    }
    false
}

fn extract_admin_session_cookie(headers: &HeaderMap) -> Option<String> {
    extract_cookie_value(headers, ADMIN_SESSION_COOKIE)
}

fn attach_lang_cookie_if_explicit(
    resp: &mut Response,
    explicit_lang: Option<&'static str>,
    cfg: &Config,
    headers: &HeaderMap,
    admin_base: &str,
) {
    let Some(lang_code) = explicit_lang else {
        return;
    };
    let secure = if cookie_should_be_secure(cfg, headers) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={}; Max-Age=31536000; HttpOnly; SameSite=Strict; Path={}{}",
        ADMIN_LANG_COOKIE, lang_code, admin_base, secure
    );
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
}

fn verify_admin_cookie_and_csrf(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
) -> Option<String> {
    let sid = extract_admin_session_cookie(headers)?;
    if !state.rate_limiter.is_admin_session_valid(&sid) {
        return None;
    }
    let expected = generate_session_csrf_pair(state.db.pepper(), &sid);
    if constant_time_eq_str(csrf.trim(), &expected) {
        let _ = state.rate_limiter.touch_admin_session(&sid);
        Some(sid)
    } else {
        None
    }
}

fn map_login_error_code(code: &str, is_de: bool) -> Option<&'static str> {
    match code {
        "invalid" => Some(t(
            is_de,
            "Ungültiges Betreiber-Admin-Token.",
            "Invalid operator admin token.",
        )),
        "rate" => Some(t(
            is_de,
            "Zu viele fehlgeschlagene Anmeldeversuche. Bitte warte einige Minuten.",
            "Too many failed login attempts. Please wait a few minutes.",
        )),
        "expired" => Some(t(
            is_de,
            "Deine Admin-Sitzung ist abgelaufen. Bitte melde dich erneut an.",
            "Your admin session has expired. Please sign in again.",
        )),
        "ticket" => Some(t(
            is_de,
            "Anmeldeformular abgelaufen oder ungültig. Bitte versuche es erneut.",
            "Login form expired or invalid. Please try again.",
        )),
        "too_fast" => Some(t(
            is_de,
            "Bitte warte einen kurzen Moment und sende das Formular erneut ab.",
            "Please wait a moment and submit again.",
        )),
        _ => None,
    }
}

async fn admin_dashboard(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AdminPageQuery>,
) -> Response {
    let nonce = random_hex(16);
    let explicit_lang = explicit_lang_param(&q.lang);
    let is_de = resolve_admin_lang(explicit_lang, &headers);
    let admin_base = admin_base_path(&state.config);

    if state.config.security.admin_token_hash.trim().is_empty() {
        let lang_switch = render_lang_switch(&admin_base, &[], is_de);
        let locked_body = format!(
            r#"<div style="display:flex;justify-content:flex-end;margin-bottom:.75rem;">{lang_switch}</div>
            <div class="card"><h2>{title}</h2><p class="muted">{msg}</p></div>"#,
            title = t(is_de, "Admin-Bereich gesperrt", "Admin Dashboard Locked"),
            msg = t(
                is_de,
                "Richte zuerst <code>security.admin_token_hash</code> in <code>config.toml</code> ein (erzeugen mit <code>human-money-postbox hash-token</code>).",
                "Configure <code>security.admin_token_hash</code> in <code>config.toml</code> (generate via <code>human-money-postbox hash-token</code>).",
            )
        );
        let html = layout_html_with_lang(
            t(
                is_de,
                "Admin-Einrichtung erforderlich",
                "Admin Setup Required",
            ),
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            &locked_body,
            860,
            is_de,
        );
        let mut resp = admin_html_response(StatusCode::SERVICE_UNAVAILABLE, html, &nonce);
        attach_lang_cookie_if_explicit(
            &mut resp,
            explicit_lang,
            &state.config,
            &headers,
            &admin_base,
        );
        return resp;
    }

    let Some(sid) = extract_admin_session_cookie(&headers)
        .filter(|id| state.rate_limiter.validate_admin_session(id))
    else {
        let label_salt = state.db.admin_label_salt().unwrap_or_default();
        let login_ticket = create_admin_login_ticket(state.db.pepper(), unix_now());
        let lang_switch = render_lang_switch(&admin_base, &[], is_de);
        let mut body = format!(
            r#"<div style="display:flex;justify-content:flex-end;margin-bottom:.75rem;">{lang_switch}</div>"#
        );
        if let Some(err_msg) = map_login_error_code(q.e.trim(), is_de) {
            let _ = write!(
                body,
                r#"<div class="alert err" role="alert" aria-live="polite">{}</div>"#,
                escape_html(err_msg)
            );
        }
        let _ = write!(
            body,
            r#"<div class="card"><h2>{heading}</h2>
            <p class="muted">{intro}</p>
            <form id="adminLoginForm" method="POST" action="{admin_base}/login" data-label-salt="{salt}">
              <input type="hidden" name="ticket" value="{ticket}">
              <label for="admin-token-input">{tok_lbl}</label>
              <input id="admin-token-input" type="password" name="token" required autofocus autocomplete="current-password">
              <p class="muted" style="margin:.4rem 0 0;font-size:.82rem;">{hint}</p>
              <button id="adminLoginSubmit" type="submit">{btn_login}</button>
            </form></div>
            <script nonce="{nonce}">
            (function(){{
              var form=document.getElementById('adminLoginForm');
              if(!form)return;
              var isDe=document.documentElement.lang==='de';
              form.addEventListener('submit',async function(ev){{
                if(form.dataset.keyReady==='1')return;
                var inp=document.getElementById('admin-token-input');
                var btn=document.getElementById('adminLoginSubmit');
                var salt=form.getAttribute('data-label-salt')||'';
                if(!inp||!inp.value||!window.crypto||!window.crypto.subtle||!salt)return;
                ev.preventDefault();
                if(btn){{btn.disabled=true;btn.textContent=isDe?'Lokalen Notiz-Schlüssel ableiten...':'Deriving local label key...';}}
                try{{
                  var enc=new TextEncoder();
                  var baseKey=await crypto.subtle.importKey('raw',enc.encode(inp.value.trim()),'PBKDF2',false,['deriveBits']);
                  var bits=await crypto.subtle.deriveBits({{name:'PBKDF2',salt:enc.encode('humoco-admin-label-v1:'+salt),iterations:200000,hash:'SHA-256'}},baseKey,256);
                  var bytes=new Uint8Array(bits);
                  var bin='';for(var i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);
                  sessionStorage.setItem('humoco_admin_label_key',btoa(bin));
                }}catch(e){{}}
                form.dataset.keyReady='1';
                form.submit();
              }});
            }})();
            </script>"#,
            heading = t(is_de, "Betreiber-Anmeldung (Admin)", "Operator Admin Login"),
            intro = t(
                is_de,
                "Melde dich mit deinem eingerichteten Admin-Token an. Private Nutzer-Notizen werden direkt in deinem Browser verschlüsselt (WebCrypto) und verlassen diesen niemals im Klartext.",
                "Sign in with your configured operator token. Browser-encrypted user labels are derived locally in your browser via WebCrypto and never sent in plaintext.",
            ),
            tok_lbl = t(is_de, "Betreiber-Admin-Token (Operator Admin Token)", "Operator Admin Token"),
            hint = t(
                is_de,
                "Dieses Token hast du bei der Server-Einrichtung festgelegt (in config.toml steht nur sein sicherer Hash unter security.admin_token_hash).",
                "This is the secret token chosen during server setup (only its hash is stored in config.toml under security.admin_token_hash).",
            ),
            btn_login = t(is_de, "Anmelden", "Sign In"),
            admin_base = escape_html(&admin_base),
            salt = escape_html(&label_salt),
            ticket = escape_html(&login_ticket),
            nonce = escape_html(&nonce)
        );
        let mut resp = admin_html_response(
            StatusCode::OK,
            layout_html_with_lang(
                t(is_de, "Admin-Anmeldung", "Admin Login"),
                &state.config.mode.service_name,
                &state.config.mode.operator_contact,
                &body,
                860,
                is_de,
            ),
            &nonce,
        );
        attach_lang_cookie_if_explicit(
            &mut resp,
            explicit_lang,
            &state.config,
            &headers,
            &admin_base,
        );
        return resp;
    };

    let csrf = generate_session_csrf_pair(state.db.pepper(), &sid);
    let now = unix_now();
    let flash = state.rate_limiter.take_admin_flash(&sid);
    let tab = match q.tab.as_str() {
        "users" | "codes" | "audit" => q.tab.as_str(),
        _ => "overview",
    };

    let mut body = String::new();
    if let Some(ref f) = flash {
        let cls = if f.is_error { "err" } else { "ok" };
        let _ = write!(
            body,
            r#"<div class="alert {cls}" role="status" aria-live="polite">{}</div>"#,
            escape_html(&f.message)
        );
        if !f.created_codes.is_empty() {
            let joined = f.created_codes.join("\n");
            let _ = write!(
                body,
                r#"<div class="card">
                <h3>{title} ({count})</h3>
                <p class="muted">{desc}</p>
                <textarea id="newCodesBox" rows="{rows}" readonly style="font-family:monospace;">{codes}</textarea>
                <div class="actions-cell" style="margin-top:.6rem;">
                  <button type="button" class="secondary sm"{copy_tip} id="copyAllCodesBtn">{btn_copy}</button>
                  <button type="button" class="secondary sm"{dl_tip} id="downloadCodesBtn">{btn_dl}</button>
                </div></div>"#,
                title = t(is_de, "Erstellte Einlösecodes", "Generated Redeem Codes"),
                desc = t(
                    is_de,
                    "Kopiere oder lade diese Liste jetzt herunter (Codes werden niemals in URLs abgelegt).",
                    "Copy or download this batch now (codes are never placed in URLs).",
                ),
                copy_tip = tip_attr(
                    is_de,
                    "Kopiert alle neu erzeugten Codes zeilenweise in die Zwischenablage.",
                    "Copies all newly generated codes line by line to your clipboard.",
                ),
                dl_tip = tip_attr(
                    is_de,
                    "Lädt die erzeugten Codes als einfache Textdatei (.txt) herunter.",
                    "Downloads the generated codes as a plain text (.txt) file.",
                ),
                btn_copy = t(is_de, "Alle Codes kopieren", "Copy All Codes"),
                btn_dl = t(is_de, "Als .txt herunterladen", "Download .txt"),
                count = f.created_codes.len(),
                rows = f.created_codes.len().clamp(2, 10),
                codes = escape_html(&joined)
            );
        }
    }

    // Preserve active tab & filters when toggling DE | EN
    let page_str = if q.page > 0 {
        q.page.to_string()
    } else {
        String::new()
    };
    let friends_page_str = if q.friends_page > 0 {
        q.friends_page.to_string()
    } else {
        String::new()
    };
    let preserved_params = [
        ("tab", if tab == "overview" { "" } else { tab }),
        ("q", q.q.as_str()),
        ("status", q.status.as_str()),
        ("sort", q.sort.as_str()),
        ("dir", q.dir.as_str()),
        ("code_filter", q.code_filter.as_str()),
        ("page", page_str.as_str()),
        ("friends_page", friends_page_str.as_str()),
    ];
    let lang_switch = render_lang_switch(&admin_base, &preserved_params, is_de);

    // Header bar + tabs
    let _ = write!(
        body,
        r#"<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.75rem;margin-bottom:1rem;">
          <div style="display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;">
            <span class="badge ok">{auth_lbl}</span>
            <span class="badge info">v{ver}</span>
          </div>
          <div style="display:flex;flex-wrap:wrap;gap:.75rem;align-items:center;">
            {lang_switch}
            <form id="adminLogoutForm" method="POST" action="{admin_base}/logout" style="margin:0;">
              <input type="hidden" name="csrf" value="{csrf}">
              <button type="submit" class="secondary sm"{logout_tip}>{logout_lbl}</button>
            </form>
          </div>
        </div>
        <nav class="tabs" aria-label="{nav_aria}">
          <a class="tab {ov_act}" href="{admin_base}">{tab_ov}</a>
          <a class="tab {us_act}" href="{admin_base}?tab=users">{tab_us}</a>
          <a class="tab {cd_act}" href="{admin_base}?tab=codes">{tab_cd}</a>
          <a class="tab {au_act}" href="{admin_base}?tab=audit">{tab_au}</a>
        </nav>"#,
        auth_lbl = t(is_de, "Angemeldeter Betreiber", "Authenticated Operator"),
        logout_lbl = t(is_de, "Abmelden", "Sign Out"),
        logout_tip = tip_attr(
            is_de,
            "Beendet deine Sitzung sofort und löscht den lokalen Notiz-Schlüssel aus diesem Browser-Tab.",
            "Ends your session immediately and clears the local label encryption key from this browser tab.",
        ),
        nav_aria = t(is_de, "Admin-Bereiche", "Admin Sections"),
        tab_ov = t(is_de, "Übersicht &amp; Sperren", "Overview &amp; Locks"),
        tab_us = t(is_de, "Nutzer", "Users"),
        tab_cd = t(is_de, "Einlösecodes", "Redeem Codes"),
        tab_au = t(is_de, "Prüfprotokoll", "Audit Log"),
        ver = escape_html(env!("CARGO_PKG_VERSION")),
        admin_base = escape_html(&admin_base),
        csrf = escape_html(&csrf),
        ov_act = if tab == "overview" { "active" } else { "" },
        us_act = if tab == "users" { "active" } else { "" },
        cd_act = if tab == "codes" { "active" } else { "" },
        au_act = if tab == "audit" { "active" } else { "" },
    );

    match tab {
        "overview" => {
            crate::admin_ui_overview::render_overview_tab(
                &state,
                &admin_base,
                &csrf,
                now,
                is_de,
                &mut body,
            )
            .await
        }
        "users" => render_users_tab(&state, &admin_base, &csrf, &q, now, is_de, &mut body),
        "codes" => render_codes_tab(&state, &admin_base, &csrf, &q, now, is_de, &mut body),
        "audit" => render_audit_tab(&state, is_de, &mut body),
        _ => {
            crate::admin_ui_overview::render_overview_tab(
                &state,
                &admin_base,
                &csrf,
                now,
                is_de,
                &mut body,
            )
            .await
        }
    }

    let label_salt = state.db.admin_label_salt().unwrap_or_default();
    let tip_js = tooltip_js();
    let _ = write!(
        body,
        r#"<div id="adminScriptConfig" data-salt="{salt}" data-admin-base="{admin_base}" style="display:none;"></div>
        <script nonce="{nonce}">
        (function(){{
          var isDe=document.documentElement.lang==='de';
          var cfgEl=document.getElementById('adminScriptConfig');
          var salt=cfgEl?(cfgEl.getAttribute('data-salt')||''):'';
          var logoutForm=document.getElementById('adminLogoutForm');
          if(logoutForm){{
            logoutForm.addEventListener('submit',function(){{try{{sessionStorage.removeItem('humoco_admin_label_key');}}catch(e){{}}}});
          }}

          // Copy buttons
          document.querySelectorAll('[data-copy]').forEach(function(btn){{
            btn.addEventListener('click',async function(){{
              var val=btn.getAttribute('data-copy')||'';
              try{{await navigator.clipboard.writeText(val);var prev=btn.textContent;btn.textContent=isDe?'Kopiert':'Copied';setTimeout(function(){{btn.textContent=prev;}},1400);}}catch(e){{}}
            }});
          }});

          // Confirm dialogs
          document.querySelectorAll('form[data-confirm]').forEach(function(f){{
            f.addEventListener('submit',function(ev){{
              var msg=f.getAttribute('data-confirm')||(isDe?'Wirklich ausführen?':'Confirm?');
              if(!window.confirm(msg))ev.preventDefault();
            }});
          }});

          // Batch code copy / download
          var copyAll=document.getElementById('copyAllCodesBtn');
          var dlAll=document.getElementById('downloadCodesBtn');
          var codesBox=document.getElementById('newCodesBox');
          if(copyAll&&codesBox){{
            var copyAllDefault=copyAll.textContent;
            copyAll.addEventListener('click',async function(){{
              try{{await navigator.clipboard.writeText(codesBox.value);copyAll.textContent=isDe?'Alle kopiert':'Copied All';setTimeout(function(){{copyAll.textContent=copyAllDefault;}},1400);}}catch(e){{}}
            }});
          }}
          if(dlAll&&codesBox){{
            dlAll.addEventListener('click',function(){{
              var blob=new Blob([codesBox.value+'\n'],{{type:'text/plain'}});
              var url=URL.createObjectURL(blob);
              var a=document.createElement('a');a.href=url;a.download='humoco-redeem-codes.txt';
              document.body.appendChild(a);a.click();a.remove();URL.revokeObjectURL(url);
            }});
          }}

          // Client-side WebCrypto Zero-Knowledge Labels
          function b64uToBytes(s){{
            var p=s.replace(/-/g,'+').replace(/_/g,'/');
            while(p.length%4)p+='=';
            var bin=atob(p);var out=new Uint8Array(bin.length);
            for(var i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);
            return out;
          }}
          function bytesToB64u(bytes){{
            var bin='';for(var i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);
            return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
          }}
          async function importSessionKey(){{
            if(!window.crypto||!window.crypto.subtle)return null;
            var raw=null;try{{raw=sessionStorage.getItem('humoco_admin_label_key');}}catch(e){{return null;}}
            if(!raw)return null;
            var bin=atob(raw);var bytes=new Uint8Array(bin.length);
            for(var i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
            return crypto.subtle.importKey('raw',bytes,{{name:'AES-GCM'}},false,['encrypt','decrypt']);
          }}
          async function deriveFromToken(tok){{
            var enc=new TextEncoder();
            var baseKey=await crypto.subtle.importKey('raw',enc.encode(tok.trim()),'PBKDF2',false,['deriveBits']);
            var bits=await crypto.subtle.deriveBits({{name:'PBKDF2',salt:enc.encode('humoco-admin-label-v1:'+salt),iterations:200000,hash:'SHA-256'}},baseKey,256);
            var bytes=new Uint8Array(bits);
            var bin='';for(var i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);
            return {{b64:btoa(bin),key:await crypto.subtle.importKey('raw',bytes,{{name:'AES-GCM'}},false,['encrypt','decrypt'])}};
          }}
          async function decryptWithKey(key,pk,encStr){{
            if(!encStr||encStr.indexOf('v1:')!==0)return null;
            var raw=b64uToBytes(encStr.slice(3));
            if(raw.length<28)return null;
            var iv=raw.slice(0,12),ct=raw.slice(12);
            var aad=new TextEncoder().encode(pk);
            var pt=await crypto.subtle.decrypt({{name:'AES-GCM',iv:iv,additionalData:aad}},key,ct);
            return new TextDecoder().decode(pt);
          }}
          async function encryptWithKey(key,pk,plain){{
            var iv=crypto.getRandomValues(new Uint8Array(12));
            var aad=new TextEncoder().encode(pk);
            var pt=new TextEncoder().encode(plain);
            var ct=new Uint8Array(await crypto.subtle.encrypt({{name:'AES-GCM',iv:iv,additionalData:aad}},key,pt));
            var combined=new Uint8Array(12+ct.length);
            combined.set(iv,0);combined.set(ct,12);
            return 'v1:'+bytesToB64u(combined);
          }}

          var unlockBox=document.getElementById('labelUnlockBar');
          var noCryptoNote=document.getElementById('noWebCryptoNote');
          var plainInput=document.getElementById('userLabelPlain');
          var labelActionInput=document.getElementById('userLabelAction');
          var encLabelInput=document.getElementById('userLabelEncrypted');
          var clearLabelBtn=document.getElementById('clearLabelBtn');
          var profileForm=document.getElementById('adminProfileForm');
          var currentKey=null;
          var labelModified=false;

          if(!window.crypto||!window.crypto.subtle){{
            if(noCryptoNote)noCryptoNote.style.display='block';
            if(plainInput){{plainInput.disabled=true;plainInput.placeholder=isDe?'WebCrypto benötigt HTTPS oder localhost':'WebCrypto requires HTTPS or localhost';}}
          }}

          async function refreshLabels(){{
            currentKey=await importSessionKey();
            var labelNodes=document.querySelectorAll('[data-enc-label]');
            var anyLocked=false;
            for(var i=0;i<labelNodes.length;i++){{
              var el=labelNodes[i];
              var encVal=el.getAttribute('data-enc-label')||'';
              var pk=el.getAttribute('data-pubkey')||'';
              if(!encVal){{el.textContent='';continue;}}
              if(!currentKey){{el.textContent=isDe?'Gesperrt (Token nötig)':'Locked';anyLocked=true;continue;}}
              try{{
                var dec=await decryptWithKey(currentKey,pk,encVal);
                if(dec===null){{el.textContent=isDe?'Gesperrt (anderes Token)':'Locked (other token)';anyLocked=true;}}
                else{{el.textContent=dec;el.setAttribute('data-plain-label',dec);}}
              }}catch(e){{
                el.textContent=isDe?'Gesperrt (anderes Token)':'Locked (other token)';anyLocked=true;
              }}
            }}
            if(plainInput&&window.crypto&&window.crypto.subtle){{
              plainInput.disabled=!currentKey;
              plainInput.placeholder=currentKey?(isDe?'Optionale verschlüsselte Notiz (Name, Rechnung...)':'Optional browser-encrypted note (name, invoice...)'):(isDe?'Zuerst Notizen oben entsperren':'Unlock browser notes above first');
            }}
            if(unlockBox&&(!currentKey||anyLocked)&&window.crypto&&window.crypto.subtle){{
              unlockBox.style.display='block';
            }}else if(unlockBox&&currentKey&&!anyLocked){{
              unlockBox.style.display='none';
            }}
          }}
          refreshLabels();

          var unlockBtn=document.getElementById('unlockLabelsBtn');
          var unlockTok=document.getElementById('unlockTokenInput');
          if(unlockBtn&&unlockTok){{
            unlockBtn.addEventListener('click',async function(){{
              if(!unlockTok.value.trim())return;
              unlockBtn.disabled=true;
              try{{
                var d=await deriveFromToken(unlockTok.value);
                sessionStorage.setItem('humoco_admin_label_key',d.b64);
                unlockTok.value='';
                await refreshLabels();
              }}catch(e){{}}
              unlockBtn.disabled=false;
            }});
          }}

          var reencBtn=document.getElementById('reencryptLabelsBtn');
          var oldTokInp=document.getElementById('reencryptOldToken');
          var reencForm=document.getElementById('reencryptForm');
          var reencPayload=document.getElementById('reencryptPayload');
          if(reencBtn&&oldTokInp&&reencForm&&reencPayload){{
            reencBtn.addEventListener('click',async function(){{
              if(!currentKey||!oldTokInp.value.trim())return;
              reencBtn.disabled=true;
              try{{
                var oldD=await deriveFromToken(oldTokInp.value);
                var nodes=document.querySelectorAll('[data-enc-label]');
                var items=[];
                for(var i=0;i<nodes.length;i++){{
                  var el=nodes[i];
                  var encVal=el.getAttribute('data-enc-label')||'';
                  var pk=el.getAttribute('data-pubkey')||'';
                  if(!encVal||!pk)continue;
                  try{{
                    var pt=await decryptWithKey(oldD.key,pk,encVal);
                    if(pt!==null){{
                      var nextCt=await encryptWithKey(currentKey,pk,pt);
                      items.push({{pubkey:pk,encrypted_admin_label:nextCt}});
                    }}
                  }}catch(e){{}}
                }}
                if(items.length===0){{window.alert(isDe?'Auf dieser Seite passen keine Notizen zu diesem alten Token.':'No labels matched that older token on this page.');reencBtn.disabled=false;return;}}
                reencPayload.value=JSON.stringify(items);
                oldTokInp.value='';
                reencForm.submit();
              }}catch(e){{reencBtn.disabled=false;}}
            }});
          }}

          if(plainInput){{
            plainInput.addEventListener('input',function(){{
              labelModified=true;
              if(labelActionInput){{
                labelActionInput.value=plainInput.value.trim()===''?'clear':'set';
              }}
            }});
          }}
          if(clearLabelBtn&&plainInput&&labelActionInput&&encLabelInput){{
            clearLabelBtn.addEventListener('click',function(){{
              plainInput.value='';
              encLabelInput.value='';
              labelActionInput.value='clear';
              labelModified=true;
            }});
          }}
          if(profileForm){{
            profileForm.addEventListener('submit',async function(ev){{
              if(!labelModified||!labelActionInput||labelActionInput.value==='keep'||labelActionInput.value==='clear')return;
              if(!currentKey||!plainInput){{
                if(labelActionInput)labelActionInput.value='keep';
                return;
              }}
              if(profileForm.dataset.labelReady==='1')return;
              var pk=(document.getElementById('editPubkey')||{{value:''}}).value.trim().toLowerCase();
              if(!pk)return;
              ev.preventDefault();
              try{{
                encLabelInput.value=await encryptWithKey(currentKey,pk,plainInput.value.trim());
                labelActionInput.value='set';
              }}catch(e){{
                labelActionInput.value='keep';
              }}
              profileForm.dataset.labelReady='1';
              profileForm.submit();
            }});
          }}

          // Edit button populates top form & shows clear edit banner
          var editBanner=document.getElementById('editUserBanner');
          var editBannerText=document.getElementById('editUserBannerText');
          var cancelEditBtn=document.getElementById('cancelEditUserBtn');
          var profileCard=document.getElementById('adminProfileCard');
          document.querySelectorAll('.edit-user-btn').forEach(function(btn){{
            btn.addEventListener('click',function(){{
              var pk=btn.getAttribute('data-pk')||'';
              var shortPk=pk.length>12?(pk.slice(0,6)+'…'+pk.slice(-6)):pk;
              var prof=btn.getAttribute('data-prof')||'';
              var email=btn.getAttribute('data-email')||'';
              var lblCell=document.getElementById('lbl-'+pk);
              var plainLbl=lblCell?(lblCell.getAttribute('data-plain-label')||''):'';
              var fPk=document.getElementById('editPubkey');
              var fProf=document.getElementById('editProfile');
              var fExpMode=document.getElementById('editExpiryMode');
              var fDur=document.getElementById('editDurationDays');
              var fEmail=document.getElementById('editEmail');
              if(fPk)fPk.value=pk;
              if(fProf&&prof)fProf.value=prof;
              if(fExpMode)fExpMode.value='keep';
              if(fDur)fDur.value='';
              if(fEmail)fEmail.value=email;
              if(plainInput){{plainInput.value=plainLbl;}}
              if(labelActionInput)labelActionInput.value='keep';
              if(encLabelInput)encLabelInput.value='';
              labelModified=false;
              if(editBanner&&editBannerText){{
                editBannerText.textContent=(isDe?'Bearbeite Nutzer: ':'Editing user: ')+shortPk;
                editBanner.style.display='flex';
              }}
              if(profileCard){{
                profileCard.classList.remove('card-flash');
                void profileCard.offsetWidth;
                profileCard.classList.add('card-flash');
                profileCard.scrollIntoView({{behavior:'smooth',block:'start'}});
              }}
            }});
          }});
          if(cancelEditBtn&&profileForm){{
            cancelEditBtn.addEventListener('click',function(){{
              profileForm.reset();
              if(labelActionInput)labelActionInput.value='keep';
              if(encLabelInput)encLabelInput.value='';
              labelModified=false;
              if(editBanner)editBanner.style.display='none';
            }});
          }}

          // Client-side label quick filter on current page
          var labelFilter=document.getElementById('clientLabelFilter');
          if(labelFilter){{
            labelFilter.addEventListener('input',function(){{
              var q=labelFilter.value.trim().toLowerCase();
              document.querySelectorAll('#usersTableBody tr[data-user-row]').forEach(function(row){{
                if(!q){{row.style.display='';return;}}
                var pk=(row.getAttribute('data-user-row')||'').toLowerCase();
                var lblEl=document.getElementById('lbl-'+pk);
                var lblText=lblEl?(lblEl.textContent||'').toLowerCase():'';
                var rowTxt=(row.textContent||'').toLowerCase();
                row.style.display=(lblText.indexOf(q)!==-1||rowTxt.indexOf(q)!==-1)?'':'none';
              }});
            }});
          }}
          // One-time in-browser Ed25519 operator key bootstrap (private key never leaves browser)
          var bsBox=document.getElementById('lockBootstrapBox');
          if(bsBox){{
            var bsLockPub=(bsBox.getAttribute('data-lock-pub')||'').trim().toLowerCase();
            var bsWriteUrl=bsBox.getAttribute('data-write-url')||'';
            var bsReadUrl=bsBox.getAttribute('data-read-url')||'';
            var bsServerNow=parseInt(bsBox.getAttribute('data-server-now')||'0',10)||0;
            var bsHost=(bsBox.getAttribute('data-host')||'postbox').replace(/[^a-zA-Z0-9._-]/g,'-');
            var bsGenBtn=document.getElementById('lockGenKeyBtn');
            var bsKeyPanel=document.getElementById('lockBootstrapKeyPanel');
            var bsPubOut=document.getElementById('lockBootstrapPubOut');
            var bsRedlBtn=document.getElementById('lockRedownloadBtn');
            var bsConfirmChk=document.getElementById('lockBackupConfirmChk');
            var bsDelInput=document.getElementById('lockDelegationJsonInput');
            var bsSubmitBtn=document.getElementById('lockActivateSubmitBtn');
            var bsForm=document.getElementById('lockBootstrapForm');
            var bsMsg=document.getElementById('lockBootstrapMsg');
            var bsCliDet=document.getElementById('lockBootstrapCliFallback');
            var pendingSkHex=null;
            var keyReady=false;
            var bsFilename='humoco-postbox-admin-'+bsHost+'.key';

            function bytesToHex(u8){{
              var out='';
              for(var i=0;i<u8.length;i++){{out+=u8[i].toString(16).padStart(2,'0');}}
              return out;
            }}
            function extractEd25519SeedFromPkcs8(u8){{
              var pat=[0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20];
              for(var i=0;i<=u8.length-pat.length-32&&i<=16;i++){{
                var ok=true;
                for(var j=0;j<pat.length;j++){{if(u8[i+j]!==pat[j]){{ok=false;break;}}}}
                if(ok)return bytesToHex(u8.slice(i+pat.length,i+pat.length+32));
              }}
              throw new Error('Unsupported PKCS#8 Ed25519 export');
            }}
            function setBsMsg(text,isErr){{
              if(!bsMsg)return;
              bsMsg.textContent=text;
              bsMsg.className='alert '+(isErr?'err':'ok');
              bsMsg.hidden=false;
            }}
            function triggerKeyDownload(skHex){{
              var blob=new Blob([skHex+'\n'],{{type:'text/plain;charset=utf-8'}});
              var url=URL.createObjectURL(blob);
              var a=document.createElement('a');
              a.href=url;a.download=bsFilename;
              document.body.appendChild(a);a.click();a.remove();
              setTimeout(function(){{URL.revokeObjectURL(url);}},1000);
            }}
            function syncBsSubmit(){{
              if(bsSubmitBtn){{bsSubmitBtn.disabled=!(keyReady&&bsConfirmChk&&bsConfirmChk.checked);}}
            }}
            function showCliFallback(msg){{
              setBsMsg(msg,true);
              if(bsCliDet){{bsCliDet.open=true;}}
            }}

            if(!window.crypto||!window.crypto.subtle){{
              if(bsGenBtn)bsGenBtn.disabled=true;
              showCliFallback(isDe?'Dein Browser unterstützt hier kein WebCrypto (HTTPS + aktueller Browser nötig). Nutze bitte die SSH/CLI-Alternative unten.':'Your browser does not expose WebCrypto here (HTTPS + modern browser required). Please use the SSH/CLI alternative below.');
            }}else{{
              if(bsGenBtn){{
                bsGenBtn.addEventListener('click',async function(){{
                  bsGenBtn.disabled=true;
                  if(bsMsg)bsMsg.hidden=true;
                  try{{
                    var kp=await crypto.subtle.generateKey({{name:'Ed25519'}},true,['sign','verify']);
                    var pkcs8=new Uint8Array(await crypto.subtle.exportKey('pkcs8',kp.privateKey));
                    var rawPub=new Uint8Array(await crypto.subtle.exportKey('raw',kp.publicKey));
                    if(rawPub.length!==32)throw new Error('Unexpected Ed25519 public key length');
                    var skHex=extractEd25519SeedFromPkcs8(pkcs8);
                    var adminPubHex=bytesToHex(rawPub);
                    var issuedAt=Math.max(Math.floor(Date.now()/1000),bsServerNow,1);
                    var delMsg='HUMOCO-LOCK-DELEGATE-V1\n'+adminPubHex+'\n'+bsLockPub+'\n'+bsWriteUrl+'\n'+bsReadUrl+'\n'+String(issuedAt);
                    var msgBytes=new TextEncoder().encode(delMsg);
                    var sigBytes=new Uint8Array(await crypto.subtle.sign({{name:'Ed25519'}},kp.privateKey,msgBytes));
                    if(sigBytes.length!==64)throw new Error('Unexpected Ed25519 signature length');
                    var selfOk=await crypto.subtle.verify({{name:'Ed25519'}},kp.publicKey,sigBytes,msgBytes);
                    if(!selfOk)throw new Error('Local Ed25519 self-verification failed');
                    var payload=JSON.stringify({{
                      admin_pub:adminPubHex,
                      lock_pub:bsLockPub,
                      write_url:bsWriteUrl,
                      read_url:bsReadUrl,
                      issued_at:issuedAt,
                      sig:bytesToHex(sigBytes)
                    }});
                    pendingSkHex=skHex;
                    keyReady=true;
                    if(bsDelInput)bsDelInput.value=payload;
                    if(bsPubOut)bsPubOut.textContent=adminPubHex;
                    if(bsKeyPanel)bsKeyPanel.hidden=false;
                    triggerKeyDownload(pendingSkHex);
                    setBsMsg(isDe?('Schlüssel erzeugt und als „'+bsFilename+'“ heruntergeladen. Prüfe die gespeicherte Datei, setze unten den Haken und klicke auf Schritt 2.'):('Key generated and downloaded as "'+bsFilename+'". Verify the saved file, tick the checkbox below, and click Step 2.'),false);
                    syncBsSubmit();
                  }}catch(e){{
                    keyReady=false;pendingSkHex=null;
                    if(bsDelInput)bsDelInput.value='';
                    bsGenBtn.disabled=false;
                    syncBsSubmit();
                    showCliFallback(isDe?'Dieser Browser unterstützt Ed25519-WebCrypto noch nicht (z. B. ältere Version) oder hat die Erzeugung abgebrochen. Nutze einen aktuellen Chrome/Firefox/Safari oder die SSH/CLI-Alternative unten.':'This browser does not support WebCrypto Ed25519 yet or aborted key generation. Please use a current Chrome/Firefox/Safari or the SSH/CLI alternative below.');
                  }}
                }});
              }}
              if(bsRedlBtn){{
                bsRedlBtn.addEventListener('click',function(){{
                  if(pendingSkHex)triggerKeyDownload(pendingSkHex);
                }});
              }}
              if(bsConfirmChk){{
                bsConfirmChk.addEventListener('change',syncBsSubmit);
              }}
              if(bsForm){{
                bsForm.addEventListener('submit',function(ev){{
                  if(!keyReady||!bsDelInput||!bsDelInput.value||!bsConfirmChk||!bsConfirmChk.checked){{
                    ev.preventDefault();
                    return;
                  }}
                  if(bsSubmitBtn)bsSubmitBtn.disabled=true;
                  pendingSkHex=null;
                }});
              }}
            }}
          }}
{tip_js}
        }})();
        </script>"#,
        salt = escape_html(&label_salt),
        admin_base = escape_html(&admin_base),
        nonce = escape_html(&nonce),
        tip_js = tip_js
    );

    let mut resp = admin_html_response(
        StatusCode::OK,
        layout_html_with_lang(
            t(is_de, "Admin-Dashboard", "Admin Dashboard"),
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            &body,
            1160,
            is_de,
        ),
        &nonce,
    );
    attach_lang_cookie_if_explicit(
        &mut resp,
        explicit_lang,
        &state.config,
        &headers,
        &admin_base,
    );
    resp
}

fn render_users_tab(
    state: &AppState,
    admin_base: &str,
    csrf: &str,
    q: &AdminPageQuery,
    now: u64,
    is_de: bool,
    body: &mut String,
) {
    let mut profile_opts = String::new();
    for (name, p) in &state.config.profiles {
        let _ = write!(
            profile_opts,
            r#"<option value="{}">{} ({})</option>"#,
            escape_html(name),
            escape_html(&p.display_name),
            escape_html(&format_bytes(p.max_total_bytes))
        );
    }

    let h_zk_card = help_icon(
        is_de,
        "Private Admin-Notizen (z. B. echter Name oder Rechnungsnummer) werden nur in deinem Browser verschlüsselt. Der Server kennt den Klartext nicht und kann sie nicht entschlüsseln. „Neu verschlüsseln“ ist nur nötig, wenn du das Admin-Token in config.toml geändert hast.",
        "Private admin notes (e.g. real name or invoice #) are encrypted strictly inside your browser. This server never sees plaintext. Re-encryption is only needed after rotating the operator token in config.toml.",
    );
    let h_pubkey = help_icon(
        is_de,
        "Der öffentliche 64-stellige Hex-Sync-Schlüssel eines Nutzers. Nutzer finden ihn in der Human Money App unter Einstellungen → Synchronisation / Postbox.",
        "The user's 64-character hex Sync Pubkey. Users can copy it in the Human Money App under Settings → Sync / Postbox.",
    );
    let h_profile = help_icon(
        is_de,
        "Bestimmt Speicherplatz, erlaubte Kanäle und Optionen gemäß [profiles] in config.toml.",
        "Controls storage quota, allowed channels, and features as defined under [profiles] in config.toml.",
    );
    let h_email = help_icon(
        is_de,
        "Optional. Wird nur bei Profilen mit store_contact_email = true verschlüsselt gespeichert (z. B. für Rückfragen bei Bezahl-Konten).",
        "Optional. Stored encrypted only on profiles with store_contact_email = true (e.g. for billing contact on paid profiles).",
    );
    let h_expiry_mode = help_icon(
        is_de,
        "• Setzen / Verlängern: setzt oder verlängert die Laufzeit um die angegebenen Tage.\n• Bestehendes Ablaufdatum behalten: ideal, wenn du nur Profil, E-Mail oder Notiz änderst.\n• Dauerhaft: kein festes Ablaufdatum.\nHinweis: Für das Standard-Profil (z. B. free) gilt kein festes Ablaufdatum, sondern die automatische Löschung bei Inaktivität (storage.inactive_free_account_days).",
        "• Set / Extend: sets or extends expiry by the entered number of days.\n• Keep Existing: ideal when only changing profile, email, or note.\n• Make Permanent: removes fixed expiry.\nNote: The default public profile (e.g. free) never uses a fixed expiry date; it uses inactivity auto-deletion (storage.inactive_free_account_days) instead.",
    );
    let h_duration = help_icon(
        is_de,
        "Anzahl Tage beim Setzen/Verlängern. Bleibt das Feld bei einem neuen Nutzer leer, wird das Konto dauerhaft (ohne Ablaufdatum) angelegt.",
        "Number of days when setting or extending. Leave empty on a new user for permanent access (no expiry).",
    );
    let h_label = help_icon(
        is_de,
        "Wird lokal in deinem Browser mit deinem Admin-Token verschlüsselt, bevor es hochgeladen wird. Auf dem Server liegt nur unlesbarer Datenmüll.",
        "Encrypted locally in your browser with your operator token before upload. Only unreadable ciphertext is stored on the server.",
    );
    let tip_unlock = tip_attr(
        is_de,
        "Leitet den lokalen Entschlüsselungsschlüssel nur in diesem Browser-Tab ab. Das Token wird dabei NICHT an den Server gesendet.",
        "Derives the local decryption key inside this browser tab only. The token is NOT sent to the server here.",
    );
    let tip_reenc = tip_attr(
        is_de,
        "Entschlüsselt sichtbare Notizen auf dieser Seite lokal mit dem alten Token und verschlüsselt sie mit dem aktuellen Token neu.",
        "Locally decrypts visible labels on this page using the old token and re-encrypts them under your current token.",
    );
    let tip_clear_lbl = tip_attr(
        is_de,
        "Markiert die Notiz zum Löschen (wird erst beim Klick auf „Nutzer speichern“ übernommen).",
        "Marks this note to be cleared (applied when you click Save User).",
    );
    let tip_save = tip_attr(
        is_de,
        "Legt den Nutzer an oder speichert die geänderten Einstellungen sofort.",
        "Creates the user or immediately saves the updated settings.",
    );

    let _ = write!(
        body,
        r#"<div id="noWebCryptoNote" class="alert warn" style="display:none;">{no_wc}</div>
        <div id="labelUnlockBar" class="card" style="display:none;border-color:var(--warn);">
          <div class="heading-row"><h3>{zk_title}</h3>{h_zk_card}</div>
          <p class="muted">{zk_desc}</p>
          <div class="row">
            <div>
              <label for="unlockTokenInput">{unlock_lbl}</label>
              <input id="unlockTokenInput" type="password" placeholder="{unlock_ph}">
              <button type="button" class="secondary sm"{tip_unlock} id="unlockLabelsBtn">{unlock_btn}</button>
            </div>
            <div>
              <label for="reencryptOldToken">{reenc_lbl}</label>
              <input id="reencryptOldToken" type="password" placeholder="{reenc_ph}">
              <button type="button" class="secondary sm"{tip_reenc} id="reencryptLabelsBtn">{reenc_btn}</button>
              <form id="reencryptForm" method="POST" action="{admin_base}/users/reencrypt" style="display:none;">
                <input type="hidden" name="csrf" value="{csrf}">
                <input type="hidden" name="items_json" id="reencryptPayload" value="">
              </form>
            </div>
          </div>
        </div>
        <div id="adminProfileCard" class="card">
          <h2>{form_title}</h2>
          <div id="editUserBanner" class="edit-banner" role="status" aria-live="polite">
            <span id="editUserBannerText"></span>
            <button type="button" id="cancelEditUserBtn" class="secondary sm">{btn_cancel}</button>
          </div>
          <form id="adminProfileForm" method="POST" action="{admin_base}/users/profile">
            <input type="hidden" name="csrf" value="{csrf}">
            <input type="hidden" name="label_action" id="userLabelAction" value="keep">
            <input type="hidden" name="encrypted_admin_label" id="userLabelEncrypted" value="">
            <div class="row">
              <div>
                <div class="label-row"><label for="editPubkey">{lbl_pk}</label>{h_pubkey}</div>
                <input id="editPubkey" name="pubkey" placeholder="{ph_pk}" required>
                <div class="label-row"><label for="editProfile">{lbl_prof}</label>{h_profile}</div>
                <select id="editProfile" name="profile">{profile_opts}</select>
                <div class="label-row"><label for="editEmail">{lbl_email}</label>{h_email}</div>
                <input id="editEmail" name="contact_email" type="email" placeholder="{ph_email}">
              </div>
              <div>
                <div class="label-row"><label for="editExpiryMode">{lbl_exp_mode}</label>{h_expiry_mode}</div>
                <select id="editExpiryMode" name="expiry_mode">
                  <option value="days">{opt_days}</option>
                  <option value="keep">{opt_keep}</option>
                  <option value="permanent">{opt_perm}</option>
                </select>
                <div class="label-row"><label for="editDurationDays">{lbl_dur}</label>{h_duration}</div>
                <input id="editDurationDays" name="duration_days" type="number" min="1" placeholder="365">
                <div class="label-row"><label for="userLabelPlain">{lbl_zk}</label>{h_label}</div>
                <div style="display:flex;gap:.4rem;align-items:center;">
                  <input id="userLabelPlain" type="text" maxlength="400" placeholder="{ph_zk}">
                  <button type="button" id="clearLabelBtn" class="secondary sm"{tip_clear_lbl}>{btn_clear}</button>
                </div>
              </div>
            </div>
            <button type="submit"{tip_save}>{btn_save}</button>
          </form>
        </div>"#,
        no_wc = t(
            is_de,
            "Browser-WebCrypto ist nicht verfügbar (benötigt HTTPS oder localhost). Verschlüsselte Admin-Notizen sind sicherheitsbedingt deaktiviert und werden nicht im Klartext gesendet.",
            "Browser WebCrypto is unavailable (requires HTTPS or localhost). Zero-Knowledge admin labels are disabled in fail-closed mode and will not be sent in plaintext.",
        ),
        zk_title = t(
            is_de,
            "Zero-Knowledge-Notizen entsperren / neu verschlüsseln",
            "Unlock / Re-Encrypt Zero-Knowledge Labels",
        ),
        zk_desc = t(
            is_de,
            "Verschlüsselte Nutzer-Notizen bleiben lokal in deinem Browser. Gib dein aktuelles Admin-Token zum Entsperren ein — oder ein altes Token, um ältere Notizen auf das neue Token umzuschlüsseln.",
            "Encrypted user labels stay local to your browser. Enter your operator token to unlock labels in this tab, or enter a previous token to re-encrypt older labels to your current token.",
        ),
        unlock_lbl = t(
            is_de,
            "Admin-Token (nur lokal — wird hier nicht gesendet)",
            "Operator Token (local only — never submitted here)",
        ),
        unlock_ph = t(
            is_de,
            "Admin-Token zum Entsperren eingeben",
            "Enter operator token to unlock",
        ),
        unlock_btn = t(is_de, "Notizen lokal entsperren", "Unlock Labels Locally"),
        reenc_lbl = t(
            is_de,
            "Token geändert? Altes Admin-Token (lokale Entschlüsselung)",
            "Rotated Token? Old Operator Token (local decrypt)",
        ),
        reenc_ph = t(is_de, "Altes Token (optional)", "Old token (optional)"),
        reenc_btn = t(
            is_de,
            "Sichtbare Notizen neu verschlüsseln",
            "Re-Encrypt Visible Labels to Current Token",
        ),
        form_title = t(
            is_de,
            "Registrierten Nutzer anlegen / bearbeiten",
            "Assign / Edit Registered User",
        ),
        btn_cancel = t(is_de, "Abbrechen", "Cancel"),
        lbl_pk = t(is_de, "Sync-Pubkey (64 Hex-Zeichen)", "Sync Pubkey (64 hex)"),
        ph_pk = t(is_de, "64-stelliger Hex-Schlüssel", "64-hex key"),
        lbl_prof = t(is_de, "Profil", "Profile"),
        lbl_email = t(
            is_de,
            "Kontakt-E-Mail (optional; nur bei store_contact_email gespeichert)",
            "Contact Email (optional; stored encrypted only on profiles with store_contact_email)",
        ),
        ph_email = t(is_de, "Optionale Kontakt-E-Mail", "Optional contact email"),
        lbl_exp_mode = t(is_de, "Ablaufmodus", "Expiry Mode"),
        opt_days = t(
            is_de,
            "Nach Tagen setzen / verlängern",
            "Set / Extend by Duration Days",
        ),
        opt_keep = t(
            is_de,
            "Bestehendes Ablaufdatum behalten",
            "Keep Existing Expiry",
        ),
        opt_perm = t(
            is_de,
            "Dauerhaft (kein Ablaufdatum)",
            "Make Permanent (No Expiry)",
        ),
        lbl_dur = t(
            is_de,
            "Laufzeit in Tagen (leer bei neuem Nutzer = dauerhaft)",
            "Duration Days (when setting/extending; empty on new user = permanent)",
        ),
        lbl_zk = t(
            is_de,
            "Private Admin-Notiz (im Browser verschlüsselt)",
            "Zero-Knowledge Admin Label (browser-encrypted before upload)",
        ),
        ph_zk = t(
            is_de,
            "z. B. Bäckerei Müller / Rechnung #42",
            "e.g. Local Bakery / Invoice #42",
        ),
        btn_clear = t(is_de, "Leeren", "Clear"),
        btn_save = t(is_de, "Nutzer speichern", "Save User"),
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf),
        profile_opts = profile_opts
    );

    let h_filter = help_icon(
        is_de,
        "• Aktiv: normal nutzbar.\n• Gesperrt (Suspended): Zugriff pausiert/blockiert, Daten erhalten.\n• Kulanzfrist (Grace): Profil abgelaufen, noch in der Übergangsfrist.\n• Hybrid: sowohl App-Freund als auch registriertes Konto.",
        "• Active: normal access.\n• Suspended: access paused/blocked, data preserved.\n• Grace Period: profile expired, currently in transition window.\n• Hybrid: both App Friend and registered account.",
    );
    let h_client_filter = help_icon(
        is_de,
        "Da der Server deine privaten Notizen nicht lesen kann, durchsucht dieses Feld direkt in deinem Browser die entschlüsselten Einträge der aktuell sichtbaren Seite (bis 50 Nutzer).",
        "Because this server cannot read encrypted labels, this box filters only the decrypted rows currently loaded on this page (up to 50 users).",
    );

    let sort_key = match q.sort.as_str() {
        "bytes" | "activity" | "expiry" => q.sort.as_str(),
        _ => "created",
    };
    let effective_dir = match q.dir.as_str() {
        "asc" => "asc",
        "desc" => "desc",
        _ if sort_key == "expiry" => "asc",
        _ => "desc",
    };

    // Search & filter bar
    let _ = write!(
        body,
        r#"<div class="card">
        <h2>{heading}</h2>
        <form method="GET" action="{admin_base}" class="row" style="margin-bottom:.75rem;">
          <input type="hidden" name="tab" value="users">
          <div>
            <label for="userSearchInput">{lbl_search}</label>
            <input id="userSearchInput" name="q" value="{q_val}" placeholder="{ph_search}">
          </div>
          <div>
            <div class="label-row"><label for="userStatusSelect">{lbl_filter}</label>{h_filter}</div>
            <div style="display:flex;gap:.5rem;flex-wrap:wrap;">
              <select id="userStatusSelect" name="status" style="flex:1 1 120px;">
                <option value="all" {s_all}>{opt_all}</option>
                <option value="active" {s_act}>{opt_act}</option>
                <option value="suspended" {s_sus}>{opt_sus}</option>
                <option value="grace" {s_grc}>{opt_grc}</option>
                <option value="hybrid" {s_hyb}>{opt_hyb}</option>
              </select>
              <select id="userSortSelect" name="sort" aria-label="{aria_sort}" style="flex:1 1 140px;">
                <option value="created" {so_cre}>{so_cre_lbl}</option>
                <option value="bytes" {so_byt}>{so_byt_lbl}</option>
                <option value="activity" {so_act}>{so_act_lbl}</option>
                <option value="expiry" {so_exp}>{so_exp_lbl}</option>
              </select>
              <select id="userSortDirSelect" name="dir" aria-label="{aria_dir}" style="flex:0 1 140px;">
                <option value="desc" {sd_desc}>{sd_desc_lbl}</option>
                <option value="asc" {sd_asc}>{sd_asc_lbl}</option>
              </select>
              <button type="submit" class="secondary sm" style="white-space:nowrap;">{btn_apply}</button>
            </div>
          </div>
        </form>
        <div class="label-row"><label for="clientLabelFilter">{lbl_cf}</label>{h_client_filter}</div>
        <input id="clientLabelFilter" type="text" placeholder="{ph_cf}" style="margin-bottom:.75rem;">"#,
        heading = t(is_de, "Registrierte Nutzer", "Registered Users"),
        lbl_search = t(
            is_de,
            "Suche (Pubkey-Anfang oder Kontakt-E-Mail)",
            "Search (Pubkey prefix or Contact Email)",
        ),
        ph_search = t(
            is_de,
            "Nach Pubkey oder E-Mail suchen...",
            "Search pubkey or email...",
        ),
        lbl_filter = t(is_de, "Filter & Sortierung", "Filter & Sort"),
        opt_all = t(is_de, "Alle Nutzer", "All Users"),
        opt_act = t(is_de, "Aktiv", "Active"),
        opt_sus = t(is_de, "Gesperrt (Suspended)", "Suspended"),
        opt_grc = t(is_de, "Kulanzfrist (Grace)", "Grace Period"),
        opt_hyb = t(
            is_de,
            "Hybrid (App-Freund + registriert)",
            "Hybrid (App Friend + Registered)",
        ),
        aria_sort = t(is_de, "Nutzer sortieren", "Sort users"),
        so_cre_lbl = t(is_de, "Sort.: Erstellt", "Sort: Created"),
        so_byt_lbl = t(is_de, "Sort.: Speicherplatz", "Sort: Storage Used"),
        so_act_lbl = t(is_de, "Sort.: Letzte Aktivität", "Sort: Last Activity"),
        so_exp_lbl = t(
            is_de,
            "Sort.: Ablauf / Löschung",
            "Sort: Expiry / Auto-Delete"
        ),
        aria_dir = t(is_de, "Sortierrichtung", "Sort direction"),
        sd_desc_lbl = t(is_de, "↓ Absteigend", "↓ Descending"),
        sd_asc_lbl = t(is_de, "↑ Aufsteigend", "↑ Ascending"),
        btn_apply = t(is_de, "Anwenden", "Apply"),
        lbl_cf = t(
            is_de,
            "Schnellfilter für entschlüsselte Notizen auf dieser Seite",
            "Quick Filter Decrypted Labels on This Page",
        ),
        ph_cf = t(
            is_de,
            "Entschlüsselte Browser-Notizen filtern...",
            "Filter decrypted browser labels...",
        ),
        admin_base = escape_html(admin_base),
        q_val = escape_html(&q.q),
        s_all = if q.status.is_empty() || q.status == "all" {
            "selected"
        } else {
            ""
        },
        s_act = if q.status == "active" { "selected" } else { "" },
        s_sus = if q.status == "suspended" {
            "selected"
        } else {
            ""
        },
        s_grc = if q.status == "grace" { "selected" } else { "" },
        s_hyb = if q.status == "hybrid" { "selected" } else { "" },
        so_cre = if sort_key == "created" {
            "selected"
        } else {
            ""
        },
        so_byt = if sort_key == "bytes" { "selected" } else { "" },
        so_act = if sort_key == "activity" {
            "selected"
        } else {
            ""
        },
        so_exp = if sort_key == "expiry" { "selected" } else { "" },
        sd_desc = if effective_dir == "desc" {
            "selected"
        } else {
            ""
        },
        sd_asc = if effective_dir == "asc" {
            "selected"
        } else {
            ""
        },
    );

    match state.db.list_admin_users(&state.config, now) {
        Ok(all_users) => {
            let needle = q.q.trim().to_ascii_lowercase();
            let mut filtered: Vec<_> = all_users
                .into_iter()
                .filter(|u| match q.status.as_str() {
                    "active" => u.status == AccountStatus::Active,
                    "suspended" => u.status == AccountStatus::Suspended,
                    "grace" => u.in_grace_period,
                    "hybrid" => u.is_admin_member,
                    _ => true,
                })
                .filter(|u| {
                    if needle.is_empty() {
                        return true;
                    }
                    u.pubkey.contains(&needle)
                        || u.contact_email
                            .as_deref()
                            .is_some_and(|e| e.to_ascii_lowercase().contains(&needle))
                })
                .collect();

            let is_asc = effective_dir == "asc";
            filtered.sort_by(|a, b| {
                let ord = match sort_key {
                    "bytes" => a.used_bytes.cmp(&b.used_bytes),
                    "activity" => a
                        .last_activity_at
                        .max(a.updated_at)
                        .cmp(&b.last_activity_at.max(b.updated_at)),
                    "expiry" => a
                        .valid_until
                        .or(a.inactive_delete_at)
                        .unwrap_or(u64::MAX)
                        .cmp(&b.valid_until.or(b.inactive_delete_at).unwrap_or(u64::MAX)),
                    _ => a.created_at.cmp(&b.created_at),
                };
                let directed = if is_asc { ord } else { ord.reverse() };
                directed.then_with(|| a.pubkey.cmp(&b.pubkey))
            });

            let total = filtered.len();
            let page = q.page.max(1);
            let total_pages = total.div_ceil(PAGE_SIZE).max(1);
            let clamped_page = page.min(total_pages);
            let start = (clamped_page - 1) * PAGE_SIZE;

            let _ = write!(
                body,
                r#"<div class="table-wrap"><table><thead><tr><th>{c1}</th><th>{c2}</th><th>{c3}</th><th>{c4}</th><th>{c5}</th></tr></thead><tbody id="usersTableBody">"#,
                c1 = t(is_de, "Pubkey &amp; Notiz", "Pubkey &amp; Label"),
                c2 = t(is_de, "Profil &amp; Ablauf", "Profile &amp; Expiry"),
                c3 = t(is_de, "Nutzung &amp; Aktivität", "Usage &amp; Activity"),
                c4 = t(is_de, "Status", "Status"),
                c5 = t(is_de, "Aktionen", "Actions"),
            );
            if filtered.is_empty() {
                let _ = write!(
                    body,
                    r#"<tr><td colspan="5" class="muted">{}</td></tr>"#,
                    t(
                        is_de,
                        "Keine passenden registrierten Nutzer gefunden.",
                        "No matching registered users.",
                    )
                );
            }
            let tip_copy = tip_attr(
                is_de,
                "Kopiert den vollständigen 64-stelligen Pubkey in die Zwischenablage.",
                "Copies the full 64-character pubkey to your clipboard.",
            );
            let tip_edit = tip_attr(
                is_de,
                "Lädt diesen Nutzer in das Formular oben, um Profil, Ablaufdatum, E-Mail oder Notiz zu ändern.",
                "Loads this user into the form above to edit profile, expiry, email, or note.",
            );
            let tip_suspend = tip_attr(
                is_de,
                "Pausiert/blockiert den Zugriff sofort (auch Neu-Registrierung mit demselben Key). Gespeicherte Daten werden NICHT gelöscht und du kannst jederzeit wieder freischalten.",
                "Pauses/blocks access immediately (including self re-registration). Stored data is NOT deleted and you can re-activate anytime.",
            );
            let tip_activate = tip_attr(
                is_de,
                "Hebt die Sperre sofort auf und stellt den Sync-Zugriff wieder her.",
                "Lifts the suspension and restores sync access immediately.",
            );
            let tip_delete = tip_attr(
                is_de,
                "ENDGÜLTIG & UNWIDERRUFLICH: Löscht das Konto sowie alle Backups, Kontaktkarten, Medien und App-Freunde-Einträge. Blinde Sync-Locks bleiben unberührt.",
                "PERMANENT & IRREVERSIBLE: deletes the account and all stored slots, media blobs, and App Friend entries. Blind Sync-Locks remain untouched.",
            );
            let tip_active_badge = tip_attr(
                is_de,
                "Normaler Zugriff auf die Postbox.",
                "Normal postbox access.",
            );
            let tip_sus_badge = tip_attr(
                is_de,
                "Zugriff gesperrt. Daten bleiben gespeichert; kann über „Freischalten“ wieder aktiviert werden.",
                "Access blocked. Data is preserved; can be re-enabled via Activate.",
            );
            let tip_grace_badge = tip_attr(
                is_de,
                "Kulanzfrist: Das bezahlte/befristete Profil ist abgelaufen. Vor dem Rückfall auf das Gratis-Profil läuft eine Übergangsfrist.",
                "Grace period: time-limited profile expired. A transition window runs before downgrading to the free profile.",
            );
            let tip_hybrid_badge = tip_attr(
                is_de,
                "Dieser Nutzer ist sowohl registriert als auch als App-Freund eingetragen.",
                "This user is both registered and listed as an App Friend.",
            );
            let tip_hmac = tip_attr(
                is_de,
                "Es wird nur ein anonymer Prüfwert (HMAC) zur Begrenzung von Mehrfach-Registrierungen gespeichert — keine Klartext-E-Mail.",
                "Only an anonymous HMAC hash is stored to enforce per-email limits — no plaintext email.",
            );

            for u in filtered.iter().skip(start).take(PAGE_SIZE) {
                let short_pk = format_short_pubkey(&u.pubkey);
                let is_active = u.status == AccountStatus::Active;
                let next_status = if is_active { "suspended" } else { "active" };
                let status_label = if is_active {
                    t(is_de, "Sperren", "Suspend")
                } else {
                    t(is_de, "Freischalten", "Activate")
                };
                let status_tip = if is_active {
                    &tip_suspend
                } else {
                    &tip_activate
                };
                let status_confirm = if is_active {
                    format!(
                        r#" data-confirm="{}""#,
                        escape_html(&if is_de {
                            format!(
                                "Nutzer {short_pk} sperren? Der Zugriff wird sofort pausiert (gespeicherte Daten bleiben erhalten und die Sperre ist jederzeit rückgängig machbar)."
                            )
                        } else {
                            format!(
                                "Suspend user {short_pk}? Access is blocked immediately, stored data is preserved, and you can re-activate this account anytime."
                            )
                        })
                    )
                } else {
                    String::new()
                };
                let status_badge = if is_active {
                    format!(
                        r#"<span class="badge ok"{tip_active_badge}>{}</span>"#,
                        t(is_de, "Aktiv", "Active")
                    )
                } else {
                    format!(
                        r#"<span class="badge err"{tip_sus_badge}>{}</span>"#,
                        t(is_de, "Gesperrt", "Suspended")
                    )
                };
                let hybrid_badge = if u.is_admin_member {
                    format!(
                        r#" <span class="badge info"{tip_hybrid_badge}>{}</span>"#,
                        t(is_de, "Hybrid-Freund", "Hybrid Friend")
                    )
                } else {
                    String::new()
                };
                let grace_badge = if u.in_grace_period {
                    format!(
                        r#" <span class="badge warn"{tip_grace_badge}>{}</span>"#,
                        t(is_de, "Kulanzfrist", "Grace")
                    )
                } else {
                    String::new()
                };
                let email_info = u
                    .contact_email
                    .as_deref()
                    .map(|e| format!("<br><span class=\"muted\">{}</span>", escape_html(e)))
                    .unwrap_or_else(|| {
                        if u.has_email_hmac {
                            format!(
                                r#"<br><span class="muted"{tip_hmac}>email_hmac (Zero-PII)</span>"#
                            )
                        } else {
                            String::new()
                        }
                    });
                let enc_label_attr = u.encrypted_admin_label.as_deref().unwrap_or("");
                let inactive_days = state.config.storage.inactive_free_account_days;
                let exp_html = if let Some(exp_ts) = u.valid_until {
                    format!(
                        r#"<span class="muted">{}: {}</span>"#,
                        t(is_de, "Läuft ab", "Expires"),
                        escape_html(&format_utc_timestamp(exp_ts))
                    )
                } else if let Some(del_ts) = u.inactive_delete_at {
                    let tip = tip_attr(
                        is_de,
                        &format!(
                            "Standard-Profil ohne festes Ablaufdatum. Wird nach {inactive_days} Tagen ohne Schreib-/Sync-Aktivität automatisch gelöscht; jede Aktivität setzt die Frist zurück."
                        ),
                        &format!(
                            "Default profile with no fixed expiry date. Deleted automatically after {inactive_days} days without write/sync activity; any activity resets the timer."
                        ),
                    );
                    let overdue = if now >= del_ts {
                        t(is_de, " (überfällig)", " (overdue)")
                    } else {
                        ""
                    };
                    format!(
                        r#"<span class="muted"{tip}>{}: {}{overdue}</span>"#,
                        t(is_de, "Inaktiv-Löschung", "Auto-delete (inactive)"),
                        escape_html(&format_utc_timestamp(del_ts))
                    )
                } else {
                    let (why_de, why_en) = if u.status != AccountStatus::Active {
                        (
                            "Gesperrtes Konto: Sperreintrag bleibt dauerhaft erhalten und wird nicht automatisch gelöscht.",
                            "Suspended account: ban record is preserved permanently and never auto-deleted.",
                        )
                    } else if u.is_admin_member {
                        (
                            "Hybrid App-Freund: wird nicht automatisch wegen Inaktivität gelöscht.",
                            "Hybrid App Friend: exempt from inactivity auto-deletion.",
                        )
                    } else if !state
                        .config
                        .profiles
                        .get(&u.profile)
                        .is_some_and(|p| p.is_free_pool)
                    {
                        (
                            "Kein Free-Pool-Profil ohne festes Ablaufdatum: wird nicht automatisch gelöscht.",
                            "Non-free-pool profile without fixed expiry: never auto-deleted.",
                        )
                    } else if inactive_days == 0 {
                        (
                            "Automatische Inaktivitäts-Löschung ist in config.toml abgeschaltet (inactive_free_account_days = 0).",
                            "Inactivity auto-deletion is disabled in config.toml (inactive_free_account_days = 0).",
                        )
                    } else {
                        (
                            "Von der automatischen Inaktivitäts-Löschung ausgenommen (z. B. geschützter App-Freunde-Eintrag).",
                            "Exempt from inactivity auto-deletion (e.g. protected App Friend entry).",
                        )
                    };
                    format!(
                        r#"<span class="muted"{}>{}: {}</span>"#,
                        tip_attr(is_de, why_de, why_en),
                        t(is_de, "Läuft ab", "Expires"),
                        t(is_de, "Dauerhaft", "Permanent")
                    )
                };
                let prof_note = if u.effective_profile != u.profile {
                    format!(
                        "{} ({}: {})",
                        escape_html(&u.effective_profile),
                        t(is_de, "gespeichert", "stored"),
                        escape_html(&u.profile)
                    )
                } else {
                    escape_html(&u.effective_profile)
                };
                let delete_confirm = if is_de {
                    format!(
                        "Nutzer {short_pk} sowie ALLE gespeicherten Slots, Medien und App-Freunde-Einträge ENDGÜLTIG löschen?"
                    )
                } else {
                    format!(
                        "Permanently delete user {short_pk} and all stored slots, media, and app-friend entries?"
                    )
                };
                let _ = write!(
                    body,
                    r#"<tr data-user-row="{pk}">
                    <td>
                      <code title="{pk}">{short_pk}</code>
                      <button type="button" class="secondary sm"{tip_copy} data-copy="{pk}">{btn_copy}</button>
                      <div><strong id="lbl-{pk}" data-pubkey="{pk}" data-enc-label="{enc_lbl}"></strong></div>
                      {email_info}
                    </td>
                    <td>{prof_note}{grace_badge}{hybrid_badge}<br>{exp_html}<br><span class="muted">{lbl_gate}: {gate}</span></td>
                    <td>{used} ({slots} slots, {media} media)<br><span class="muted">{lbl_act}: {act_ts}</span></td>
                    <td>{status_badge}</td>
                    <td>
                      <div class="actions-cell">
                        <button type="button" class="secondary sm edit-user-btn"{tip_edit} data-pk="{pk}" data-prof="{raw_prof}" data-email="{raw_email}">{btn_edit}</button>
                        <form method="POST" action="{admin_base}/users/status" style="margin:0;"{status_confirm}>
                          <input type="hidden" name="csrf" value="{csrf}">
                          <input type="hidden" name="pubkey" value="{pk}">
                          <input type="hidden" name="status" value="{next_status}">
                          <button type="submit" class="secondary sm"{status_tip}>{status_label}</button>
                        </form>
                        <form method="POST" action="{admin_base}/users/delete" style="margin:0;" data-confirm="{delete_confirm}">
                          <input type="hidden" name="csrf" value="{csrf}">
                          <input type="hidden" name="pubkey" value="{pk}">
                          <button type="submit" class="danger sm"{tip_delete}>{btn_del}</button>
                        </form>
                      </div>
                    </td></tr>"#,
                    pk = escape_html(&u.pubkey),
                    short_pk = escape_html(&short_pk),
                    btn_copy = t(is_de, "Kopieren", "Copy"),
                    enc_lbl = escape_html(enc_label_attr),
                    email_info = email_info,
                    prof_note = prof_note,
                    grace_badge = grace_badge,
                    hybrid_badge = hybrid_badge,
                    lbl_gate = t(is_de, "Weg", "Gate"),
                    gate = escape_html(&u.registration_gate),
                    used = format_bytes(u.used_bytes),
                    slots = u.slot_count,
                    media = u.media_count,
                    lbl_act = t(is_de, "Aktiv", "Active"),
                    act_ts =
                        escape_html(&format_utc_timestamp(u.last_activity_at.max(u.updated_at))),
                    status_badge = status_badge,
                    raw_prof = escape_html(&u.profile),
                    raw_email = escape_html(u.contact_email.as_deref().unwrap_or("")),
                    btn_edit = t(is_de, "Bearbeiten", "Edit"),
                    btn_del = t(is_de, "Löschen", "Delete"),
                    delete_confirm = escape_html(&delete_confirm),
                    admin_base = escape_html(admin_base),
                    csrf = escape_html(csrf),
                    next_status = next_status,
                    status_label = status_label
                );
            }
            body.push_str("</tbody></table></div>");
            render_pagination(
                body,
                admin_base,
                &format!(
                    "tab=users&q={}&status={}&sort={}&dir={}",
                    url_encode(&q.q),
                    url_encode(&q.status),
                    url_encode(&q.sort),
                    url_encode(&q.dir)
                ),
                clamped_page,
                total_pages,
                total,
                is_de,
            );
        }
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">{}: {}</div>"#,
                t(
                    is_de,
                    "Registrierte Nutzer konnten nicht geladen werden",
                    "Failed to load registered users",
                ),
                escape_html(&sanitize_db_err_for_ui(&e))
            );
        }
    }
    body.push_str("</div>");

    // Read-only App Friends section
    if state.config.mode.enable_admin_app {
        let h_friends = help_icon(
            is_de,
            "Freunde werden direkt in deiner Human Money App verwaltet und hier nur angezeigt (read-only). Ein Löschen oben entfernt zwar ihre Einträge hier, die App kann sie beim nächsten Sync aber erneut eintragen, solange sie dort vertraut sind.",
            "App Friends are managed directly inside your Human Money App and shown here read-only. Deleting a hybrid user above clears their entries here, though the Admin App may re-push them on next sync if still trusted locally.",
        );
        let _ = write!(
            body,
            r#"<div class="card"><div class="heading-row"><h2>{title}</h2>{h_friends}</div><p class="muted">{desc}</p>"#,
            title = t(
                is_de,
                "App-Freunde (<code>ADMIN_MEMBERS</code> &mdash; nur lesbar)",
                "App Friends (<code>ADMIN_MEMBERS</code> &mdash; Read-Only)",
            ),
            desc = t(
                is_de,
                "Verwaltet über das Host-Admin-Panel der HuMoCo-App (<code>PUT ?members</code>). Hinweis: Das Löschen eines Hybrid-Nutzers oben leert seine Einträge hier ebenfalls, die App sendet sie jedoch ggf. neu, solange sie dort freigegeben sind.",
                "Managed via the HuMoCo App Host Admin panel (<code>PUT ?members</code>). Note: Deleting a hybrid user above also clears their entries here, though the Admin App may re-push them on next sync if still trusted locally.",
            )
        );
        match state.db.list_admin_members_summary() {
            Ok(members) => {
                let m_total = members.len();
                let m_page = q.friends_page.max(1);
                let m_pages = m_total.div_ceil(PAGE_SIZE).max(1);
                let m_clamped = m_page.min(m_pages);
                let m_start = (m_clamped - 1) * PAGE_SIZE;

                let _ = write!(
                    body,
                    r#"<div class="table-wrap"><table><thead><tr><th>{c1}</th><th>{c2}</th><th>{c3}</th><th>{c4}</th></tr></thead><tbody>"#,
                    c1 = t(is_de, "Stealth-Pubkey", "Stealth Pubkey"),
                    c2 = t(is_de, "Kanäle", "Channels"),
                    c3 = t(is_de, "Nutzung", "Usage"),
                    c4 = t(is_de, "Status-Markierungen", "Flags"),
                );
                if members.is_empty() {
                    let _ = write!(
                        body,
                        r#"<tr><td colspan="4" class="muted">{}</td></tr>"#,
                        t(
                            is_de,
                            "Noch keine App-Freunde eingetragen.",
                            "No App Friends configured yet.",
                        )
                    );
                }
                let tip_copy = tip_attr(
                    is_de,
                    "Kopiert den Stealth-Pubkey in die Zwischenablage.",
                    "Copies the stealth pubkey to your clipboard.",
                );
                let tip_hyb = tip_attr(
                    is_de,
                    "Sowohl über die App als Freund freigegeben als auch zusätzlich registriert.",
                    "Both authorized via the App and registered as an account.",
                );
                let tip_sus = tip_attr(
                    is_de,
                    "Durch eine Sperre im Bereich „Registrierte Nutzer“ blockiert.",
                    "Blocked because the matching registered account is suspended.",
                );
                let tip_fo = tip_attr(
                    is_de,
                    "Nur über die Admin-App als Freund freigegeben (nicht selbst registriert).",
                    "Authorized solely as an App Friend (not separately registered).",
                );
                for m in members.iter().skip(m_start).take(PAGE_SIZE) {
                    let short_pk = format_short_pubkey(&m.pubkey);
                    let mut flags = String::new();
                    if m.is_registered {
                        let _ = write!(
                            flags,
                            r#"<span class="badge info"{tip_hyb}>{}</span> "#,
                            t(is_de, "Hybrid registriert", "Hybrid Registered")
                        );
                    }
                    if m.is_suspended {
                        let _ = write!(
                            flags,
                            r#"<span class="badge err"{tip_sus}>{}</span>"#,
                            t(is_de, "Gesperrt (blockiert)", "Suspended (Blocked)")
                        );
                    }
                    if flags.is_empty() {
                        let _ = write!(
                            flags,
                            r#"<span class="badge ok"{tip_fo}>{}</span>"#,
                            t(is_de, "Nur Freund", "Friend Only")
                        );
                    }
                    let _ = write!(
                        body,
                        r#"<tr><td><code title="{pk}">{short_pk}</code> <button type="button" class="secondary sm"{tip_copy} data-copy="{pk}">{btn_copy}</button></td><td><code>{chs}</code></td><td>{used} ({slots} slots, {media} media)</td><td>{flags}</td></tr>"#,
                        pk = escape_html(&m.pubkey),
                        short_pk = escape_html(&short_pk),
                        btn_copy = t(is_de, "Kopieren", "Copy"),
                        chs = escape_html(&m.channels.join(", ")),
                        used = format_bytes(m.used_bytes),
                        slots = m.slot_count,
                        media = m.media_count,
                        flags = flags
                    );
                }
                body.push_str("</tbody></table></div>");
                if m_pages > 1 {
                    let _ = write!(
                        body,
                        r#"<div class="pager"><span class="muted">{summary}</span><div style="display:flex;gap:.5rem;">"#,
                        summary = if is_de {
                            format!(
                                "Zeige {}–{} von {} App-Freunden (Seite {} / {})",
                                m_start + 1,
                                (m_start + PAGE_SIZE).min(m_total),
                                m_total,
                                m_clamped,
                                m_pages
                            )
                        } else {
                            format!(
                                "Showing {}–{} of {} App Friends (page {} / {})",
                                m_start + 1,
                                (m_start + PAGE_SIZE).min(m_total),
                                m_total,
                                m_clamped,
                                m_pages
                            )
                        }
                    );
                    if m_clamped > 1 {
                        let _ = write!(
                            body,
                            r#"<a class="btn secondary sm" href="{}?tab=users&q={}&status={}&sort={}&dir={}&page={}&friends_page={}">{}</a>"#,
                            escape_html(admin_base),
                            url_encode(&q.q),
                            url_encode(&q.status),
                            url_encode(&q.sort),
                            url_encode(&q.dir),
                            q.page.max(1),
                            m_clamped - 1,
                            t(is_de, "Vorherige Freunde", "Prev Friends")
                        );
                    }
                    if m_clamped < m_pages {
                        let _ = write!(
                            body,
                            r#"<a class="btn secondary sm" href="{}?tab=users&q={}&status={}&sort={}&dir={}&page={}&friends_page={}">{}</a>"#,
                            escape_html(admin_base),
                            url_encode(&q.q),
                            url_encode(&q.status),
                            url_encode(&q.sort),
                            url_encode(&q.dir),
                            q.page.max(1),
                            m_clamped + 1,
                            t(is_de, "Nächste Freunde", "Next Friends")
                        );
                    }
                    body.push_str("</div></div>");
                }
            }
            Err(e) => {
                let _ = write!(
                    body,
                    r#"<div class="alert err">{}: {}</div>"#,
                    t(
                        is_de,
                        "App-Freunde konnten nicht geladen werden",
                        "Failed to load App Friends",
                    ),
                    escape_html(&sanitize_db_err_for_ui(&e))
                );
            }
        }
        body.push_str("</div>");
    }
}

fn render_codes_tab(
    state: &AppState,
    admin_base: &str,
    csrf: &str,
    q: &AdminPageQuery,
    now: u64,
    is_de: bool,
    body: &mut String,
) {
    let mut profile_opts = String::new();
    for (name, p) in &state.config.profiles {
        let _ = write!(
            profile_opts,
            r#"<option value="{}">{} ({})</option>"#,
            escape_html(name),
            escape_html(&p.display_name),
            escape_html(&format_bytes(p.max_total_bytes))
        );
    }

    let h_codes_card = help_icon(
        is_de,
        "Einlösecodes schalten ein Nutzerprofil über /register frei (z. B. für Vereinsmitglieder oder bezahlte Abos). Die erzeugten Codes werden einmalig direkt oben angezeigt.",
        "Redeem codes unlock a profile via /register (e.g. for members or paid plans). Generated codes are shown once in the box above right after creation.",
    );
    let h_dur = help_icon(
        is_de,
        "Wie lange das NUTZERKONTO nach dem Einlösen auf diesem Profil läuft. Leer = dauerhaft (kein Ablaufdatum).",
        "How long the USER ACCOUNT keeps this profile after redeeming the code. Empty = permanent (no expiry).",
    );
    let h_exp = help_icon(
        is_de,
        "Bis wann der CODE selbst noch eingelöst werden kann (z. B. 30 Tage gültiger Aktionscode). Beeinflusst nicht die spätere Laufzeit bereits eingelöster Konten.",
        "How long the CODE itself remains redeemable (e.g. a 30-day promo code). Does not shorten accounts that already redeemed it.",
    );
    let h_max_uses = help_icon(
        is_de,
        "1 = Einmal-Code für genau eine Person. Größere Zahl = Gruppen-/Vereins-Code für mehrere Personen.",
        "1 = single-use personal code. Higher value = shared code that multiple users can redeem.",
    );
    let h_prefix = help_icon(
        is_de,
        "Optionales Kürzel am Anfang jedes Codes zur besseren Zuordnung (z. B. VEREIN26).",
        "Optional prefix at the start of each generated code for easier identification (e.g. SPRING26).",
    );
    let h_note = help_icon(
        is_de,
        "Interne Kampagnen- oder Bestellnotiz. Achtung: Im Gegensatz zu Zero-Knowledge-Nutzernotizen wird diese Notiz im Klartext auf dem Server gespeichert — keine privaten Namen eintragen!",
        "Internal campaign or order note. Note: unlike Zero-Knowledge user labels, this note is stored in plaintext on the server — avoid personal data.",
    );
    let tip_create = tip_attr(
        is_de,
        "Erstellt die gewünschte Anzahl Einlösecodes und zeigt sie einmalig zum Kopieren oder Herunterladen an.",
        "Generates the requested batch of redeem codes and shows them once for copying or downloading.",
    );

    let _ = write!(
        body,
        r#"<div class="card">
        <div class="heading-row"><h2>{heading}</h2>{h_codes_card}</div>
        <form method="POST" action="{admin_base}/codes">
          <input type="hidden" name="csrf" value="{csrf}">
          <div class="row">
            <div>
              <label for="codeProfile">{lbl_prof}</label>
              <select id="codeProfile" name="profile">{profile_opts}</select>
              <label for="codeCount">{lbl_count}</label>
              <input id="codeCount" name="count" type="number" min="1" max="100" value="1">
              <div class="label-row"><label for="codeDuration">{lbl_dur}</label>{h_dur}</div>
              <input id="codeDuration" name="duration_days" type="number" min="1" placeholder="365">
            </div>
            <div>
              <div class="label-row"><label for="codeMaxUses">{lbl_max}</label>{h_max_uses}</div>
              <input id="codeMaxUses" name="max_uses" type="number" min="1" value="1">
              <div class="label-row"><label for="codeExpires">{lbl_exp}</label>{h_exp}</div>
              <input id="codeExpires" name="expires_in_days" type="number" min="1" placeholder="30">
              <div class="label-row"><label for="codePrefix">{lbl_prefix}</label>{h_prefix}</div>
              <input id="codePrefix" name="prefix" maxlength="24" placeholder="{ph_prefix}">
            </div>
          </div>
          <div class="label-row"><label for="codeNote">{lbl_note}</label>{h_note}</div>
          <input id="codeNote" name="note" maxlength="200" placeholder="{ph_note}">
          <button type="submit"{tip_create}>{btn_create}</button>
        </form></div>"#,
        heading = t(is_de, "Einlösecodes erstellen", "Generate Redeem Codes"),
        lbl_prof = t(is_de, "Profil", "Profile"),
        lbl_count = t(is_de, "Anzahl (1..100)", "Count (1..100)"),
        lbl_dur = t(
            is_de,
            "Konto-Laufzeit nach Einlösung (Tage, leer = dauerhaft)",
            "Account Duration After Redemption (Days, empty = permanent)",
        ),
        lbl_max = t(is_de, "Max. Nutzungen pro Code", "Max Uses Per Code"),
        lbl_exp = t(
            is_de,
            "Code einlösbar für (Tage, leer = läuft nie ab)",
            "Code Redeemable For (Days, empty = never expires)",
        ),
        lbl_prefix = t(
            is_de,
            "Eigenes Präfix (optional, z. B. VEREIN26)",
            "Custom Prefix (optional, e.g. SPRING26)",
        ),
        ph_prefix = t(is_de, "Optionales Präfix", "Optional prefix"),
        lbl_note = t(
            is_de,
            "Notiz (optional, max. 200 Zeichen, Klartext)",
            "Note (optional, max 200 chars)",
        ),
        ph_note = t(
            is_de,
            "Optionale Aktions- oder Bestellnotiz",
            "Optional campaign or order note",
        ),
        btn_create = t(is_de, "Codes erstellen", "Create Codes"),
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf),
        profile_opts = profile_opts
    );

    let h_code_status = help_icon(
        is_de,
        "• Verfügbar: kann noch eingelöst werden.\n• Aufgebraucht: maximale Nutzungszahl erreicht.\n• Abgelaufen: Einlösefrist überschritten.",
        "• Available: can still be redeemed.\n• Exhausted: max uses reached.\n• Expired: redemption deadline passed.",
    );

    let _ = write!(
        body,
        r#"<div class="card">
        <div class="heading-row"><h2>{heading}</h2>{h_code_status}</div>
        <form method="GET" action="{admin_base}" style="display:flex;gap:.5rem;align-items:end;margin-bottom:.75rem;flex-wrap:wrap;">
          <input type="hidden" name="tab" value="codes">
          <div style="min-width:220px;">
            <label for="codeFilterSelect">{lbl_filter}</label>
            <select id="codeFilterSelect" name="code_filter">
              <option value="all" {f_all}>{opt_all}</option>
              <option value="available" {f_av}>{opt_av}</option>
              <option value="exhausted" {f_exh}>{opt_exh}</option>
              <option value="expired" {f_exp}>{opt_exp}</option>
            </select>
          </div>
          <button type="submit" class="secondary sm">{btn_apply}</button>
        </form>"#,
        heading = t(is_de, "Einlösecodes", "Redeem Codes"),
        lbl_filter = t(is_de, "Status-Filter", "Status Filter"),
        opt_all = t(is_de, "Alle Codes", "All Codes"),
        opt_av = t(is_de, "Verfügbar", "Available"),
        opt_exh = t(is_de, "Aufgebraucht", "Exhausted"),
        opt_exp = t(is_de, "Abgelaufen", "Expired"),
        btn_apply = t(is_de, "Anwenden", "Apply"),
        admin_base = escape_html(admin_base),
        f_all = if q.code_filter.is_empty() || q.code_filter == "all" {
            "selected"
        } else {
            ""
        },
        f_av = if q.code_filter == "available" {
            "selected"
        } else {
            ""
        },
        f_exh = if q.code_filter == "exhausted" {
            "selected"
        } else {
            ""
        },
        f_exp = if q.code_filter == "expired" {
            "selected"
        } else {
            ""
        },
    );

    match state.db.list_redeem_codes() {
        Ok(all_codes) => {
            let filtered: Vec<_> = all_codes
                .into_iter()
                .filter(|c| {
                    let is_expired = c.expires_at.is_some_and(|exp| now > exp);
                    let is_exhausted = c.used_count >= c.max_uses;
                    match q.code_filter.as_str() {
                        "available" => !is_expired && !is_exhausted,
                        "exhausted" => is_exhausted,
                        "expired" => is_expired,
                        _ => true,
                    }
                })
                .collect();

            let total = filtered.len();
            let page = q.page.max(1);
            let total_pages = total.div_ceil(PAGE_SIZE).max(1);
            let clamped_page = page.min(total_pages);
            let start = (clamped_page - 1) * PAGE_SIZE;

            let _ = write!(
                body,
                r#"<div class="table-wrap"><table><thead><tr><th>{c1}</th><th>{c2}</th><th>{c3}</th><th>{c4}</th><th>{c5}</th><th>{c6}</th></tr></thead><tbody>"#,
                c1 = t(is_de, "Code", "Code"),
                c2 = t(is_de, "Profil &amp; Laufzeit", "Profile &amp; Duration"),
                c3 = t(is_de, "Nutzungen", "Uses"),
                c4 = t(is_de, "Status &amp; Ablauf", "Status &amp; Expiry"),
                c5 = t(is_de, "Notiz", "Note"),
                c6 = t(is_de, "Aktionen", "Actions"),
            );
            if filtered.is_empty() {
                let _ = write!(
                    body,
                    r#"<tr><td colspan="6" class="muted">{}</td></tr>"#,
                    t(
                        is_de,
                        "Keine passenden Einlösecodes gefunden.",
                        "No matching redeem codes.",
                    )
                );
            }
            let tip_copy = tip_attr(
                is_de,
                "Kopiert diesen Code in die Zwischenablage.",
                "Copies this code to your clipboard.",
            );
            let tip_revoke = tip_attr(
                is_de,
                "Löscht diesen Code dauerhaft, sodass offene Nutzungen nicht mehr eingelöst werden können. Nutzer, die den Code bereits eingelöst haben, behalten ihr Konto.",
                "Permanently deletes this code so remaining uses can no longer be redeemed. Users who already redeemed it keep their accounts.",
            );
            for c in filtered.iter().skip(start).take(PAGE_SIZE) {
                let is_expired = c.expires_at.is_some_and(|exp| now > exp);
                let is_exhausted = c.used_count >= c.max_uses;
                let st_badge = if is_expired {
                    format!(
                        r#"<span class="badge warn"{tip}>{}</span>"#,
                        t(is_de, "Abgelaufen", "Expired"),
                        tip = tip_attr(
                            is_de,
                            "Einlösefrist abgelaufen — nicht mehr einlösbar.",
                            "Redemption window elapsed — no longer usable."
                        )
                    )
                } else if is_exhausted {
                    format!(
                        r#"<span class="badge err"{tip}>{}</span>"#,
                        t(is_de, "Aufgebraucht", "Exhausted"),
                        tip = tip_attr(
                            is_de,
                            "Maximale Nutzungszahl erreicht.",
                            "Maximum number of uses reached."
                        )
                    )
                } else {
                    format!(
                        r#"<span class="badge ok"{tip}>{}</span>"#,
                        t(is_de, "Verfügbar", "Available"),
                        tip = tip_attr(
                            is_de,
                            "Kann noch über /register eingelöst werden.",
                            "Can still be redeemed on /register."
                        )
                    )
                };
                let dur_txt = c
                    .duration_days
                    .map(|d| {
                        if is_de {
                            if d == 1 {
                                "1 Tag".to_string()
                            } else {
                                format!("{} Tage", d)
                            }
                        } else {
                            format!("{}d", d)
                        }
                    })
                    .unwrap_or_else(|| t(is_de, "dauerhaft", "permanent").to_string());
                let exp_txt = c
                    .expires_at
                    .map(format_utc_timestamp)
                    .unwrap_or_else(|| t(is_de, "Nie", "Never").to_string());
                let revoke_confirm = if is_de {
                    format!(
                        "Einlösecode {} widerrufen und dauerhaft löschen? Bereits eingelöste Konten bleiben bestehen.",
                        c.code
                    )
                } else {
                    format!(
                        "Revoke and permanently delete redeem code {}? Already redeemed accounts stay intact.",
                        c.code
                    )
                };
                let _ = write!(
                    body,
                    r#"<tr>
                    <td><code>{code}</code> <button type="button" class="secondary sm"{tip_copy} data-copy="{code}">{btn_copy}</button></td>
                    <td>{prof} ({dur})</td>
                    <td>{used}/{max}</td>
                    <td>{st_badge}<br><span class="muted">{lbl_exp}: {exp}</span></td>
                    <td>{note}</td>
                    <td>
                      <form method="POST" action="{admin_base}/codes/delete" style="margin:0;" data-confirm="{revoke_confirm}">
                        <input type="hidden" name="csrf" value="{csrf}">
                        <input type="hidden" name="code" value="{code}">
                        <button type="submit" class="danger sm"{tip_revoke}>{btn_revoke}</button>
                      </form>
                    </td></tr>"#,
                    code = escape_html(&c.code),
                    btn_copy = t(is_de, "Kopieren", "Copy"),
                    prof = escape_html(&c.profile),
                    dur = dur_txt,
                    used = c.used_count,
                    max = c.max_uses,
                    st_badge = st_badge,
                    lbl_exp = t(is_de, "Gültig bis", "Expires"),
                    exp = escape_html(&exp_txt),
                    note = escape_html(c.note.as_deref().unwrap_or("")),
                    revoke_confirm = escape_html(&revoke_confirm),
                    btn_revoke = t(is_de, "Widerrufen", "Revoke"),
                    admin_base = escape_html(admin_base),
                    csrf = escape_html(csrf)
                );
            }
            body.push_str("</tbody></table></div>");
            render_pagination(
                body,
                admin_base,
                &format!("tab=codes&code_filter={}", url_encode(&q.code_filter)),
                clamped_page,
                total_pages,
                total,
                is_de,
            );
        }
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">{}: {}</div>"#,
                t(
                    is_de,
                    "Einlösecodes konnten nicht geladen werden",
                    "Failed to load redeem codes",
                ),
                escape_html(&sanitize_db_err_for_ui(&e))
            );
        }
    }
    body.push_str("</div>");
}

fn render_audit_tab(state: &AppState, is_de: bool, body: &mut String) {
    let h_audit = help_icon(
        is_de,
        "Häufige Aktionscodes:\n• login = Admin-Anmeldung\n• user_profile = Nutzer angelegt/geändert\n• user_status = gesperrt/freigeschaltet\n• user_delete = Konto gelöscht\n• codes_create / code_revoke = Codes erstellt/widerrufen\n• lock_selftest / lock_gc = Selbsttest / Lock-Bereinigung\n• maintenance = automatische oder manuelle Wartung\n• test_notification = Test-Benachrichtigung\n• labels_reencrypt = Notizen neu verschlüsselt",
        "Common action codes:\n• login = admin sign-in\n• user_profile = user created/updated\n• user_status = suspended/activated\n• user_delete = account deleted\n• codes_create / code_revoke = codes created/revoked\n• lock_selftest / lock_gc = selftest / lock cleanup\n• maintenance = automatic or manual maintenance\n• test_notification = test alert sent\n• labels_reencrypt = labels re-encrypted",
    );
    let _ = write!(
        body,
        r#"<div class="card"><div class="heading-row"><h2>{title}</h2>{h_audit}</div><p class="muted">{desc}</p>"#,
        title = t(
            is_de,
            "Zero-PII-Prüf- &amp; Wartungsprotokoll (letzte 100)",
            "Zero-PII Audit &amp; Maintenance Log (Latest 100)",
        ),
        desc = t(
            is_de,
            "Zeichnet angemeldete Admin-Änderungen und Wartungsläufe auf, ohne personenbezogene Daten, Klartext-Notizen oder Geheimnisse zu speichern.",
            "Records authenticated operator changes and non-empty maintenance runs without storing PII, plaintext labels, or secrets.",
        ),
    );
    match state.db.list_audit_log() {
        Ok(entries) => {
            let _ = write!(
                body,
                r#"<div class="table-wrap"><table><thead><tr><th>{c1}</th><th>{c2}</th><th>{c3}</th><th>{c4}</th><th>{c5}</th></tr></thead><tbody>"#,
                c1 = t(is_de, "Zeit (UTC)", "Time (UTC)"),
                c2 = t(is_de, "Akteur", "Actor"),
                c3 = t(is_de, "Aktion", "Action"),
                c4 = t(is_de, "Ziel", "Target"),
                c5 = t(is_de, "Detail", "Detail"),
            );
            if entries.is_empty() {
                let _ = write!(
                    body,
                    r#"<tr><td colspan="5" class="muted">{}</td></tr>"#,
                    t(
                        is_de,
                        "Noch keine Protokolleinträge vorhanden.",
                        "No audit events recorded yet.",
                    )
                );
            }
            for e in entries {
                let _ = write!(
                    body,
                    r#"<tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>"#,
                    escape_html(&format_utc_timestamp(e.timestamp)),
                    escape_html(&e.actor),
                    escape_html(&e.action),
                    escape_html(&e.target),
                    escape_html(&e.detail),
                );
            }
            body.push_str("</tbody></table></div>");
        }
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">{}: {}</div>"#,
                t(
                    is_de,
                    "Prüfprotokoll konnte nicht geladen werden",
                    "Failed to load audit log",
                ),
                escape_html(&sanitize_db_err_for_ui(&e))
            );
        }
    }
    body.push_str("</div>");
}

fn render_pagination(
    body: &mut String,
    admin_base: &str,
    base_query: &str,
    page: usize,
    total_pages: usize,
    total_items: usize,
    is_de: bool,
) {
    let summary = if is_de {
        format!("Seite {page} von {total_pages} ({total_items} Einträge)")
    } else {
        format!("Showing page {page} of {total_pages} ({total_items} item(s))")
    };
    let _ = write!(
        body,
        r#"<div style="display:flex;justify-content:space-between;align-items:center;margin-top:.75rem;flex-wrap:wrap;gap:.5rem;">
          <span class="muted">{summary}</span>
          <div class="actions-cell">"#
    );
    if page > 1 {
        let _ = write!(
            body,
            r#"<a class="btn secondary sm" href="{admin_base}?{base_query}&page={prev}">{}</a>"#,
            t(is_de, "Zurück", "Previous"),
            prev = page - 1
        );
    }
    if page < total_pages {
        let _ = write!(
            body,
            r#"<a class="btn secondary sm" href="{admin_base}?{base_query}&page={next}">{}</a>"#,
            t(is_de, "Weiter", "Next"),
            next = page + 1
        );
    }
    body.push_str("</div></div>");
}

#[derive(Deserialize)]
struct AdminLoginForm {
    token: String,
    #[serde(default)]
    ticket: String,
}

async fn admin_login_submit(
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Form(form): Form<AdminLoginForm>,
) -> Response {
    let ip = extract_client_ip(
        peer.map(|ConnectInfo(s)| s),
        &headers,
        state.config.server.trusted_proxy_hops,
    );
    let base = admin_base_path(&state.config);
    let now = unix_now();
    if !state.rate_limiter.allow_admin_auth_ip(ip) {
        return admin_redirect(&format!("{}?e=rate", base));
    }
    let (ticket_exp, ticket_hash) = match verify_admin_login_ticket_at(
        state.db.pepper(),
        &form.ticket,
        now,
        state.admin_login_ticket_min_age_secs,
    ) {
        Ok(pair) => pair,
        Err(AdminLoginTicketError::TooFast) => {
            return admin_redirect(&format!("{}?e=too_fast", base));
        }
        Err(_) => {
            return admin_redirect(&format!("{}?e=ticket", base));
        }
    };
    if !state
        .rate_limiter
        .consume_admin_login_ticket(ticket_hash, ticket_exp, now)
    {
        return admin_redirect(&format!("{}?e=ticket", base));
    }
    let ok = state
        .token_verifier
        .verify_token_async(
            state.config.security.admin_token_hash.clone(),
            form.token.trim().to_string(),
        )
        .await;
    if !ok {
        state.rate_limiter.record_admin_auth_failure(ip);
        state.metrics.inc_admin_auth_failure();
        state.metrics.record_security_event(
            crate::metrics::SecurityEventKind::AdminAuthFail,
            Some("web"),
        );
        tracing::warn!(%ip, "Rejected invalid admin UI login token");
        // Strictly after the Argon2 semaphore permit has been dropped.
        if !state.admin_auth_fail_delay.is_zero() {
            tokio::time::sleep(state.admin_auth_fail_delay).await;
        }
        return admin_redirect(&format!("{}?e=invalid", base));
    }
    state.rate_limiter.clear_admin_auth_failures(ip);
    let sid = random_hex(24);
    state.rate_limiter.create_admin_session(sid.clone(), 3600);
    let _ = state
        .db
        .append_audit_log("admin_ui", "login", "session", "authenticated", unix_now());
    let secure = if cookie_should_be_secure(&state.config, &headers) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path={}{}",
        ADMIN_SESSION_COOKIE, sid, base, secure
    );
    let mut resp = admin_redirect(&base);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

#[derive(Deserialize)]
struct CsrfOnlyForm {
    csrf: String,
}

async fn admin_logout_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    state.rate_limiter.revoke_admin_session(&sid);
    let secure = if cookie_should_be_secure(&state.config, &headers) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}=; Max-Age=0; HttpOnly; SameSite=Strict; Path={}{}",
        ADMIN_SESSION_COOKIE, base, secure
    );
    let mut resp = admin_redirect(&base);
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

#[derive(Deserialize)]
struct AdminProfileForm {
    csrf: String,
    pubkey: String,
    profile: String,
    #[serde(default)]
    duration_days: String,
    #[serde(default)]
    expiry_mode: String,
    #[serde(default)]
    contact_email: String,
    #[serde(default)]
    label_action: String,
    #[serde(default)]
    encrypted_admin_label: String,
}

async fn admin_user_profile_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminProfileForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let Some(pk) = normalize_pubkey_hex(&form.pubkey) else {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            t(
                is_de,
                "Ungültiges Pubkey-Format (64 Hex-Zeichen erwartet).",
                "Invalid pubkey format (expected 64 hex chars).",
            )
            .to_string(),
            Vec::new(),
        );
        return admin_tab_redirect(&state.config, "users");
    };
    let dur = match parse_optional_positive_days(&form.duration_days) {
        Ok(d) => d,
        Err(msg) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, msg.to_string(), Vec::new());
            return admin_tab_redirect(&state.config, "users");
        }
    };
    let expiry = match form.expiry_mode.trim() {
        "keep" => ExpiryUpdate::Keep,
        "permanent" => ExpiryUpdate::SetPermanent,
        _ => match dur {
            Some(d) => ExpiryUpdate::ExtendOrSetDays(d),
            None => ExpiryUpdate::SetPermanent,
        },
    };
    let label_update = match form.label_action.trim() {
        "clear" => LabelUpdate::Clear,
        "set" if !form.encrypted_admin_label.trim().is_empty() => {
            LabelUpdate::Set(form.encrypted_admin_label.clone())
        }
        _ => LabelUpdate::Keep,
    };
    let raw_email = Some(form.contact_email.trim()).filter(|s| !s.is_empty());
    let now = unix_now();
    match state.db.register_or_upgrade_user_admin(
        &state.config,
        &pk,
        form.profile.trim(),
        raw_email,
        expiry,
        label_update,
        now,
    ) {
        Ok(_) => {
            let _ = state.db.append_audit_log(
                "admin_ui",
                "user_profile",
                &format_short_pubkey(&pk),
                &format!("profile={}", form.profile.trim()),
                now,
            );
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                if is_de {
                    format!(
                        "Nutzer {} mit Profil {} gespeichert.",
                        format_short_pubkey(&pk),
                        form.profile.trim()
                    )
                } else {
                    format!(
                        "Saved user {} on profile {}.",
                        format_short_pubkey(&pk),
                        form.profile.trim()
                    )
                },
                Vec::new(),
            );
        }
        Err(e) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
    }
    admin_tab_redirect(&state.config, "users")
}

#[derive(Deserialize)]
struct AdminStatusForm {
    csrf: String,
    pubkey: String,
    status: String,
}

async fn admin_user_status_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminStatusForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let Some(pk) = normalize_pubkey_hex(&form.pubkey) else {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            t(is_de, "Ungültiger Pubkey.", "Invalid pubkey.").to_string(),
            Vec::new(),
        );
        return admin_tab_redirect(&state.config, "users");
    };
    let st = match form.status.as_str() {
        "active" => AccountStatus::Active,
        "suspended" => AccountStatus::Suspended,
        _ => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                t(is_de, "Ungültiger Status.", "Invalid status.").to_string(),
                Vec::new(),
            );
            return admin_tab_redirect(&state.config, "users");
        }
    };
    let now = unix_now();
    match state.db.set_user_status(&pk, st.clone(), now) {
        Ok(()) => {
            let _ = state.db.append_audit_log(
                "admin_ui",
                "user_status",
                &format_short_pubkey(&pk),
                &format!("status={:?}", st),
                now,
            );
            let status_txt = match st {
                AccountStatus::Active => t(is_de, "aktiv (freigeschaltet)", "active"),
                AccountStatus::Suspended => t(
                    is_de,
                    "gesperrt (Daten bleiben erhalten, jederzeit umkehrbar)",
                    "suspended (data preserved, reversible)",
                ),
            };
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                if is_de {
                    format!(
                        "Status von Nutzer {} geändert zu: {}.",
                        format_short_pubkey(&pk),
                        status_txt
                    )
                } else {
                    format!(
                        "Updated user {} status to {}.",
                        format_short_pubkey(&pk),
                        status_txt
                    )
                },
                Vec::new(),
            );
        }
        Err(e) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
    }
    admin_tab_redirect(&state.config, "users")
}

#[derive(Deserialize)]
struct AdminDeleteUserForm {
    csrf: String,
    pubkey: String,
}

async fn admin_user_delete_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminDeleteUserForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let Some(pk) = normalize_pubkey_hex(&form.pubkey) else {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            t(is_de, "Ungültiger Pubkey.", "Invalid pubkey.").to_string(),
            Vec::new(),
        );
        return admin_tab_redirect(&state.config, "users");
    };
    match state.db.delete_account_as_admin(&pk) {
        Ok(outcome) => {
            let _ = state.db.append_audit_log(
                "admin_ui",
                "user_delete",
                &format_short_pubkey(&pk),
                &format!(
                    "slots={}, media={}, admin_members={}",
                    outcome.deleted_slots, outcome.deleted_media, outcome.deleted_admin_members
                ),
                unix_now(),
            );
            let extra = if outcome.deleted_admin_members > 0 {
                if is_de {
                    format!(
                        " {} App-Freunde-Eintrag/-Einträge entfernt (Hinweis: Die Admin-App übermittelt sie ggf. neu, solange sie dort vertraut sind).",
                        outcome.deleted_admin_members
                    )
                } else {
                    format!(
                        " Removed {} App Friend entry/entries (note: the Admin App may re-push if still trusted locally).",
                        outcome.deleted_admin_members
                    )
                }
            } else {
                String::new()
            };
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                if is_de {
                    format!(
                        "Nutzer {} endgültig gelöscht ({} Slot(s), {} Medien-Blob(s)).{}",
                        format_short_pubkey(&pk),
                        outcome.deleted_slots,
                        outcome.deleted_media,
                        extra
                    )
                } else {
                    format!(
                        "Deleted user {} ({} slot(s), {} media blob(s)).{}",
                        format_short_pubkey(&pk),
                        outcome.deleted_slots,
                        outcome.deleted_media,
                        extra
                    )
                },
                Vec::new(),
            );
        }
        Err(e) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
    }
    admin_tab_redirect(&state.config, "users")
}

#[derive(Deserialize)]
struct AdminLabelForm {
    csrf: String,
    pubkey: String,
    #[serde(default)]
    encrypted_admin_label: String,
}

async fn admin_user_label_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminLabelForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let Some(pk) = normalize_pubkey_hex(&form.pubkey) else {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            t(is_de, "Ungültiger Pubkey.", "Invalid pubkey.").to_string(),
            Vec::new(),
        );
        return admin_tab_redirect(&state.config, "users");
    };
    let lbl = Some(form.encrypted_admin_label.as_str()).filter(|s| !s.trim().is_empty());
    let now = unix_now();
    match state.db.set_user_admin_label(&state.config, &pk, lbl, now) {
        Ok(_) => {
            let _ = state.db.append_audit_log(
                "admin_ui",
                "user_label",
                &format_short_pubkey(&pk),
                if lbl.is_some() { "updated" } else { "cleared" },
                now,
            );
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                if is_de {
                    format!(
                        "Verschlüsselte Notiz für {} aktualisiert.",
                        format_short_pubkey(&pk)
                    )
                } else {
                    format!("Updated encrypted label for {}.", format_short_pubkey(&pk))
                },
                Vec::new(),
            );
        }
        Err(e) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
    }
    admin_tab_redirect(&state.config, "users")
}

#[derive(Deserialize)]
struct AdminReencryptForm {
    csrf: String,
    items_json: String,
}

#[derive(Deserialize)]
struct ReencryptItem {
    pubkey: String,
    encrypted_admin_label: String,
}

async fn admin_users_reencrypt_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminReencryptForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let items: Vec<ReencryptItem> = match serde_json::from_str(&form.items_json) {
        Ok(v) => v,
        Err(_) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                t(
                    is_de,
                    "Ungültige Daten zum Neu-Verschlüsseln.",
                    "Invalid re-encryption payload.",
                )
                .to_string(),
                Vec::new(),
            );
            return admin_tab_redirect(&state.config, "users");
        }
    };
    let now = unix_now();
    let mut updated = 0usize;
    for item in items.into_iter().take(PAGE_SIZE) {
        let Some(pk) = normalize_pubkey_hex(&item.pubkey) else {
            continue;
        };
        if item.encrypted_admin_label.trim().is_empty() {
            continue;
        }
        if state
            .db
            .set_user_admin_label(&state.config, &pk, Some(&item.encrypted_admin_label), now)
            .is_ok()
        {
            updated += 1;
        }
    }
    let _ = state.db.append_audit_log(
        "admin_ui",
        "labels_reencrypt",
        "batch",
        &format!("updated={}", updated),
        now,
    );
    state.rate_limiter.set_admin_flash(
        &sid,
        false,
        if is_de {
            format!(
                "{} Nutzer-Notiz(en) mit dem aktuellen Admin-Token neu verschlüsselt.",
                updated
            )
        } else {
            format!(
                "Re-encrypted {} user label(s) to the current operator token.",
                updated
            )
        },
        Vec::new(),
    );
    admin_tab_redirect(&state.config, "users")
}

#[derive(Deserialize)]
struct AdminCreateCodeForm {
    csrf: String,
    profile: String,
    #[serde(default)]
    count: String,
    #[serde(default)]
    duration_days: String,
    #[serde(default)]
    max_uses: String,
    #[serde(default)]
    expires_in_days: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    note: String,
}

async fn admin_create_code_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminCreateCodeForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let count = match form.count.trim() {
        "" => 1usize,
        raw => match raw.parse::<usize>() {
            Ok(n) if (1..=100).contains(&n) => n,
            _ => {
                state.rate_limiter.set_admin_flash(
                    &sid,
                    true,
                    t(
                        is_de,
                        "Die Anzahl der Codes muss zwischen 1 und 100 liegen.",
                        "Code count must be between 1 and 100.",
                    )
                    .to_string(),
                    Vec::new(),
                );
                return admin_tab_redirect(&state.config, "codes");
            }
        },
    };
    let max_uses = match form.max_uses.trim() {
        "" => 1u32,
        raw => match raw.parse::<u32>() {
            Ok(n) if n >= 1 => n,
            _ => {
                state.rate_limiter.set_admin_flash(
                    &sid,
                    true,
                    t(
                        is_de,
                        "Max. Nutzungen muss mindestens 1 sein.",
                        "Max uses must be >= 1.",
                    )
                    .to_string(),
                    Vec::new(),
                );
                return admin_tab_redirect(&state.config, "codes");
            }
        },
    };
    let dur = match parse_optional_positive_days(&form.duration_days) {
        Ok(d) => d,
        Err(msg) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, msg.to_string(), Vec::new());
            return admin_tab_redirect(&state.config, "codes");
        }
    };
    let exp_days = match parse_optional_positive_days(&form.expires_in_days) {
        Ok(d) => d,
        Err(msg) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, msg.to_string(), Vec::new());
            return admin_tab_redirect(&state.config, "codes");
        }
    };
    let prefix = Some(form.prefix.trim()).filter(|s| !s.is_empty());
    let note = Some(form.note.trim().to_string()).filter(|s| !s.is_empty());
    let now = unix_now();
    match state.db.create_redeem_codes(
        &state.config,
        count,
        form.profile.trim(),
        dur,
        max_uses,
        exp_days,
        note,
        prefix,
        now,
    ) {
        Ok(created) => {
            let codes: Vec<String> = created.iter().map(|c| c.code.clone()).collect();
            let _ = state.db.append_audit_log(
                "admin_ui",
                "codes_create",
                form.profile.trim(),
                &format!("count={}, max_uses={}", codes.len(), max_uses),
                now,
            );
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                if is_de {
                    format!("{} Einlösecode(s) erstellt.", codes.len())
                } else {
                    format!("Created {} redeem code(s).", codes.len())
                },
                codes,
            );
        }
        Err(e) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
    }
    admin_tab_redirect(&state.config, "codes")
}

#[derive(Deserialize)]
struct AdminDeleteCodeForm {
    csrf: String,
    code: String,
}

async fn admin_delete_code_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AdminDeleteCodeForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    match state.db.delete_redeem_code(&form.code) {
        Ok(true) => {
            let _ = state.db.append_audit_log(
                "admin_ui",
                "code_revoke",
                form.code.trim(),
                "revoked",
                unix_now(),
            );
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                if is_de {
                    format!("Code {} widerrufen.", form.code.trim())
                } else {
                    format!("Revoked code {}.", form.code.trim())
                },
                Vec::new(),
            );
        }
        Ok(false) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                t(
                    is_de,
                    "Einlösecode nicht gefunden.",
                    "Redeem code not found.",
                )
                .to_string(),
                Vec::new(),
            );
        }
        Err(e) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
    }
    admin_tab_redirect(&state.config, "codes")
}

#[derive(Deserialize)]
struct LockBootstrapForm {
    csrf: String,
    delegation_json: String,
}

async fn admin_lock_bootstrap_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<LockBootstrapForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    if !state.config.lock.enabled {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            t(
                is_de,
                "Sync-Lock-Dienst ist deaktiviert.",
                "Sync-Lock service is disabled.",
            )
            .to_string(),
            Vec::new(),
        );
        return admin_tab_redirect(&state.config, "overview");
    }
    let raw_json = form.delegation_json.trim();
    if raw_json.is_empty() || raw_json.len() > 16 * 1024 {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            t(
                is_de,
                "Ungültige oder fehlende Delegations-Daten.",
                "Invalid or missing delegation payload.",
            )
            .to_string(),
            Vec::new(),
        );
        return admin_tab_redirect(&state.config, "overview");
    }
    let del: crate::locks::LockDelegation =
        match crate::sync_routes::parse_json_strict(raw_json.as_bytes()) {
            Ok(d) => d,
            Err(_) => {
                state.rate_limiter.set_admin_flash(
                    &sid,
                    true,
                    t(
                        is_de,
                        "Delegations-JSON konnte nicht gelesen werden.",
                        "Delegation JSON could not be parsed.",
                    )
                    .to_string(),
                    Vec::new(),
                );
                return admin_tab_redirect(&state.config, "overview");
            }
        };
    let now = unix_now();
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || {
        st.db
            .bootstrap_admin_pubkey_and_delegation(&st.config, del, now)
    })
    .await;
    match res {
        Ok(Ok(_saved)) => {
            let _ = state.db.append_audit_log(
                "admin_ui",
                "lock_bootstrap",
                "lock",
                "bootstrapped admin_pubkey + delegation",
                now,
            );
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                t(
                    is_de,
                    "Online-Gutscheinschutz aktiviert! Dein Betreiber-Schlüssel und die unterschriebene Vollmacht wurden einmalig gespeichert. Bewahre die heruntergeladene Schlüssel-Datei dauerhaft sicher offline auf.",
                    "Online voucher protection activated! Operator key and signed delegation were saved once. Keep your downloaded secret key file safely stored offline.",
                )
                .to_string(),
                Vec::new(),
            );
        }
        Ok(Err(e)) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
        Err(_) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                t(
                    is_de,
                    "Aktivierung fehlgeschlagen (interner Fehler).",
                    "Activation task failed.",
                )
                .to_string(),
                Vec::new(),
            );
        }
    }
    admin_tab_redirect(&state.config, "overview")
}

async fn admin_lock_selftest_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    if !state.config.lock.enabled {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            t(
                is_de,
                "Sync-Lock-Dienst ist deaktiviert.",
                "Sync-Lock service is disabled.",
            )
            .to_string(),
            Vec::new(),
        );
        return admin_tab_redirect(&state.config, "overview");
    }
    let now = unix_now();
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || st.db.run_lock_selftest(&st.config, now)).await;
    match res {
        Ok(Ok(report)) => {
            let _ = state.db.append_audit_log(
                "admin_ui",
                "lock_selftest",
                "lock",
                &format!("all_passed={}", report.all_passed),
                now,
            );
            state.rate_limiter.set_admin_flash(
                &sid,
                !report.all_passed,
                if is_de {
                    format!(
                        "Sync-Lock-Selbsttest abgeschlossen: alle bestanden = {}.",
                        if report.all_passed { "ja" } else { "nein" }
                    )
                } else {
                    format!(
                        "Sync-Lock selftest completed: all_passed={}.",
                        report.all_passed
                    )
                },
                Vec::new(),
            );
        }
        Ok(Err(e)) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
        Err(_) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                sanitize_db_err_for_ui(&DbError::Backend("Selftest task failed".to_string())),
                Vec::new(),
            );
        }
    }
    admin_tab_redirect(&state.config, "overview")
}

async fn admin_lock_gc_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let now = unix_now();
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || st.db.run_lock_gc(now)).await;
    match res {
        Ok(Ok((purged_buckets, purged_entries))) => {
            let _ = state.db.append_audit_log(
                "admin_ui",
                "lock_gc",
                "lock",
                &format!("buckets={}, entries={}", purged_buckets, purged_entries),
                now,
            );
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                if is_de {
                    format!(
                        "Lock-Bereinigung (GC) abgeschlossen: {} Bereich(e), {} Eintrag/Einträge entfernt.",
                        purged_buckets, purged_entries
                    )
                } else {
                    format!(
                        "Sync-Lock GC completed: {} bucket(s), {} entry/entries purged.",
                        purged_buckets, purged_entries
                    )
                },
                Vec::new(),
            );
        }
        Ok(Err(e)) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
        Err(_) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                t(
                    is_de,
                    "Lock-Bereinigung fehlgeschlagen.",
                    "Lock GC task failed.",
                )
                .to_string(),
                Vec::new(),
            );
        }
    }
    admin_tab_redirect(&state.config, "overview")
}

async fn admin_maintenance_run_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let now = unix_now();
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || st.run_maintenance_tracked(now)).await;
    match res {
        Ok(Ok(report)) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                if is_de {
                    format!("Wartung abgeschlossen: {}.", report.summary())
                } else {
                    format!("Maintenance completed: {}.", report.summary())
                },
                Vec::new(),
            );
        }
        Ok(Err(e)) => {
            state
                .rate_limiter
                .set_admin_flash(&sid, true, sanitize_db_err_for_ui(&e), Vec::new());
        }
        Err(_) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                t(is_de, "Wartung fehlgeschlagen.", "Maintenance task failed.").to_string(),
                Vec::new(),
            );
        }
    }
    admin_tab_redirect(&state.config, "overview")
}

async fn admin_ratelimit_reset_registrations_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let cleared = state.rate_limiter.reset_registration_subnets();
    state
        .metrics
        .record_security_event(crate::metrics::SecurityEventKind::RegLimitReset, None);
    state.rate_limiter.set_admin_flash(
        &sid,
        false,
        if is_de {
            format!(
                "Tages-Registrierungslimit zurückgesetzt ({} Netzwerk-Einträge geleert).",
                cleared
            )
        } else {
            format!(
                "Daily registration limit reset ({} subnet entries cleared).",
                cleared
            )
        },
        Vec::new(),
    );
    admin_tab_redirect(&state.config, "overview")
}

async fn admin_updates_check_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    let outcome = crate::update::run_update_check_pass(&state, unix_now(), true).await;
    let (is_err, msg) = match outcome {
        crate::update::UpdateCheckOutcome::Disabled => (
            true,
            t(
                is_de,
                "Update-Prüfungen sind in config.toml deaktiviert ([updates] enabled = false).",
                "Update checks are disabled in config.toml ([updates] enabled = false).",
            )
            .to_string(),
        ),
        crate::update::UpdateCheckOutcome::SkippedInterval => (
            false,
            t(
                is_de,
                "Update-Prüfung übersprungen.",
                "Update check skipped.",
            )
            .to_string(),
        ),
        crate::update::UpdateCheckOutcome::CooldownActive { retry_after_secs } => (
            true,
            if is_de {
                format!(
                    "Bitte warte {}s vor der nächsten manuellen Update-Prüfung.",
                    retry_after_secs
                )
            } else {
                format!(
                    "Please wait {}s before checking for updates again.",
                    retry_after_secs
                )
            },
        ),
        crate::update::UpdateCheckOutcome::Updated { summary } => (
            false,
            if is_de {
                format!(
                    "Geprüftes {}Update verfügbar: v{} (installiert: v{}).",
                    if summary.security { "Sicherheits-" } else { "" },
                    summary.version,
                    env!("CARGO_PKG_VERSION")
                )
            } else {
                format!(
                    "Verified {}update available: v{} (installed: v{}).",
                    if summary.security { "security " } else { "" },
                    summary.version,
                    env!("CARGO_PKG_VERSION")
                )
            },
        ),
        crate::update::UpdateCheckOutcome::UpToDate { version } => (
            false,
            if is_de {
                format!("Server ist aktuell (v{}).", version)
            } else {
                format!("Server is up to date (v{}).", version)
            },
        ),
        crate::update::UpdateCheckOutcome::Failed { error } => (
            true,
            if is_de {
                format!("Update-Prüfung fehlgeschlagen: {}", error)
            } else {
                format!("Update check failed: {}", error)
            },
        ),
    };
    state
        .rate_limiter
        .set_admin_flash(&sid, is_err, msg, Vec::new());
    admin_tab_redirect(&state.config, "overview")
}

async fn admin_notifications_test_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    let is_de = resolve_admin_lang(None, &headers);
    if !state.config.notifications.enabled {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            t(
                is_de,
                "Benachrichtigungen sind in config.toml deaktiviert.",
                "Notifications are disabled in config.toml.",
            )
            .to_string(),
            Vec::new(),
        );
        return admin_tab_redirect(&state.config, "overview");
    }
    match crate::notifier::send_test_notification(&state).await {
        Ok(detail) => {
            let _ = state.db.append_audit_log(
                "admin_ui",
                "test_notification",
                "notifications",
                &detail,
                unix_now(),
            );
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                if is_de {
                    format!("Test-Benachrichtigung: {}", detail)
                } else {
                    format!("Test notification: {}", detail)
                },
                Vec::new(),
            );
        }
        Err(err) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                if is_de {
                    format!("Test-Benachrichtigung fehlgeschlagen: {}", err)
                } else {
                    format!("Test notification failed: {}", err)
                },
                Vec::new(),
            );
        }
    }
    admin_tab_redirect(&state.config, "overview")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hash_admin_token;
    use axum::body::Body;
    use axum::http::Request;
    use tempfile::TempDir;
    use tower::ServiceExt;

    #[tokio::test]
    async fn test_s05_web_routes_panic_safety_and_https_logout_secure_cookie() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.server.db_path = dir.path().join("web_unit.redb");
        cfg.server.public_base_url = "https://sync.example.org".to_string();
        cfg.mode.enable_admin_app = false;
        cfg.mode.enable_public_registration = true;
        cfg.mode.registration_gates = vec!["email".to_string()];
        cfg.email.enabled = true;
        cfg.mode.default_public_profile = "missing_profile".to_string();

        let state = AppState::from_config(cfg).unwrap();
        let app = crate::build_router(state.clone());

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/register")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let sid = "test_session_id_123456".to_string();
        state.rate_limiter.create_admin_session(sid.clone(), 3600);
        let csrf = generate_session_csrf_pair(state.db.pepper(), &sid);
        let form_body = format!("csrf={}", url_encode(&csrf));
        let logout_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/logout")
                    .header(header::COOKIE, format!("{}={}", ADMIN_SESSION_COOKIE, sid))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(form_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout_resp.status(), StatusCode::SEE_OTHER);
        let sc = logout_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            sc.contains("; Secure"),
            "HTTPS logout must include ; Secure, got: {sc}"
        );
    }

    #[tokio::test]
    async fn test_s05_recheck_uppercase_https_cookie_secure_and_logout_csrf() {
        let dir = TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.server.db_path = dir.path().join("web_unit_https.redb");
        cfg.server.public_base_url = "HTTPS://sync.example.org".to_string();
        cfg.mode.enable_admin_app = false;
        cfg.security.admin_token_hash = hash_admin_token("secret-token").unwrap();

        let mut state = AppState::from_config(cfg).unwrap();
        state.admin_login_ticket_min_age_secs = 0;
        state.admin_auth_fail_delay = std::time::Duration::ZERO;
        let app = admin_ui_router(&state.config).with_state(state.clone());
        let ticket = create_admin_login_ticket(state.db.pepper(), unix_now());

        let login_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "token=secret-token&ticket={}",
                        url_encode(&ticket)
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            login_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let login_sc = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            login_sc.contains("; Secure"),
            "Uppercase HTTPS:// public_base_url must emit ; Secure on login cookie, got: {login_sc}"
        );
        let sess_cookie = login_sc.split(';').next().unwrap().to_string();

        // Logout with bogus CSRF must NOT clear cookie or revoke session
        let forged_logout = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/logout")
                    .header(header::COOKIE, &sess_cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("csrf=bad"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forged_logout.status(), StatusCode::SEE_OTHER);
        assert!(forged_logout.headers().get(header::SET_COOKIE).is_none());

        // Logout with valid CSRF must clear cookie with ; Secure and Cache-Control: no-store
        let sid = sess_cookie.split_once('=').unwrap().1;
        let csrf = generate_session_csrf_pair(state.db.pepper(), sid);
        let valid_logout = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/logout")
                    .header(header::COOKIE, &sess_cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("csrf={}", url_encode(&csrf))))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(valid_logout.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            valid_logout
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let logout_sc = valid_logout
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            logout_sc.contains("; Secure"),
            "Uppercase HTTPS:// public_base_url must emit ; Secure on logout cookie, got: {logout_sc}"
        );
    }
}
