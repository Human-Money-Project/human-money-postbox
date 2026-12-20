use std::fmt::Write as _;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;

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
    layout_html_with_width, parse_optional_positive_days, sanitize_db_err_for_ui, url_encode,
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
        .route("/admin/lock/selftest", post(admin_lock_selftest_submit))
        .route("/admin/lock/gc", post(admin_lock_gc_submit))
        .route("/admin/maintenance/run", post(admin_maintenance_run_submit))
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
    code_filter: String,
    #[serde(default)]
    page: usize,
    #[serde(default)]
    friends_page: usize,
    #[serde(default)]
    e: String,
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
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k.trim() == ADMIN_SESSION_COOKIE && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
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

fn map_login_error_code(code: &str) -> Option<&'static str> {
    match code {
        "invalid" => Some("Invalid operator admin token."),
        "rate" => Some("Too many failed login attempts. Please wait a few minutes."),
        "expired" => Some("Your admin session has expired. Please sign in again."),
        "ticket" => Some("Login form expired or invalid. Please try again."),
        "too_fast" => Some("Please wait a moment and submit again."),
        _ => None,
    }
}

async fn admin_dashboard(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AdminPageQuery>,
) -> Response {
    let nonce = random_hex(16);

    if state.config.security.admin_token_hash.trim().is_empty() {
        let html = layout_html_with_width(
            "Admin Setup Required",
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            r#"<div class="card"><h2>Admin Dashboard Locked</h2><p class="muted">Configure <code>security.admin_token_hash</code> in <code>config.toml</code> (generate via <code>human-money-postbox hash-token</code>).</p></div>"#,
            860,
        );
        return admin_html_response(StatusCode::SERVICE_UNAVAILABLE, html, &nonce);
    }

    let admin_base = admin_base_path(&state.config);
    let Some(sid) = extract_admin_session_cookie(&headers)
        .filter(|id| state.rate_limiter.validate_admin_session(id))
    else {
        let label_salt = state.db.admin_label_salt().unwrap_or_default();
        let login_ticket = create_admin_login_ticket(state.db.pepper(), unix_now());
        let mut body = String::new();
        if let Some(err_msg) = map_login_error_code(q.e.trim()) {
            let _ = write!(
                body,
                r#"<div class="alert err" role="alert" aria-live="polite">{}</div>"#,
                escape_html(err_msg)
            );
        }
        let _ = write!(
            body,
            r#"<div class="card"><h2>Operator Admin Login</h2>
            <p class="muted">Sign in with your configured operator token. Browser-encrypted user labels are derived locally in your browser via WebCrypto and never sent in plaintext.</p>
            <form id="adminLoginForm" method="POST" action="{admin_base}/login" data-label-salt="{salt}">
              <input type="hidden" name="ticket" value="{ticket}">
              <label for="admin-token-input">Operator Admin Token</label>
              <input id="admin-token-input" type="password" name="token" required autofocus autocomplete="current-password">
              <button id="adminLoginSubmit" type="submit">Sign In</button>
            </form></div>
            <script nonce="{nonce}">
            (function(){{
              var form=document.getElementById('adminLoginForm');
              if(!form)return;
              form.addEventListener('submit',async function(ev){{
                if(form.dataset.keyReady==='1')return;
                var inp=document.getElementById('admin-token-input');
                var btn=document.getElementById('adminLoginSubmit');
                var salt=form.getAttribute('data-label-salt')||'';
                if(!inp||!inp.value||!window.crypto||!window.crypto.subtle||!salt)return;
                ev.preventDefault();
                if(btn){{btn.disabled=true;btn.textContent='Deriving local label key...';}}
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
            admin_base = escape_html(&admin_base),
            salt = escape_html(&label_salt),
            ticket = escape_html(&login_ticket),
            nonce = escape_html(&nonce)
        );
        return admin_html_response(
            StatusCode::OK,
            layout_html_with_width(
                "Admin Login",
                &state.config.mode.service_name,
                &state.config.mode.operator_contact,
                &body,
                860,
            ),
            &nonce,
        );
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
                <h3>Generated Redeem Codes ({count})</h3>
                <p class="muted">Copy or download this batch now (codes are never placed in URLs).</p>
                <textarea id="newCodesBox" rows="{rows}" readonly style="font-family:monospace;">{codes}</textarea>
                <div class="actions-cell" style="margin-top:.6rem;">
                  <button type="button" class="secondary sm" id="copyAllCodesBtn">Copy All Codes</button>
                  <button type="button" class="secondary sm" id="downloadCodesBtn">Download .txt</button>
                </div></div>"#,
                count = f.created_codes.len(),
                rows = f.created_codes.len().clamp(2, 10),
                codes = escape_html(&joined)
            );
        }
    }

    // Header bar + tabs
    let _ = write!(
        body,
        r#"<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.75rem;margin-bottom:1rem;">
          <div style="display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;">
            <span class="badge ok">Authenticated Operator</span>
            <span class="badge info">v{ver}</span>
          </div>
          <form id="adminLogoutForm" method="POST" action="{admin_base}/logout" style="margin:0;">
            <input type="hidden" name="csrf" value="{csrf}">
            <button type="submit" class="secondary sm">Sign Out</button>
          </form>
        </div>
        <nav class="tabs" aria-label="Admin Sections">
          <a class="tab {ov_act}" href="{admin_base}">Overview &amp; Locks</a>
          <a class="tab {us_act}" href="{admin_base}?tab=users">Users</a>
          <a class="tab {cd_act}" href="{admin_base}?tab=codes">Redeem Codes</a>
          <a class="tab {au_act}" href="{admin_base}?tab=audit">Audit Log</a>
        </nav>"#,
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
                &mut body,
            )
            .await
        }
        "users" => render_users_tab(&state, &admin_base, &csrf, &q, now, &mut body),
        "codes" => render_codes_tab(&state, &admin_base, &csrf, &q, now, &mut body),
        "audit" => render_audit_tab(&state, &mut body),
        _ => {
            crate::admin_ui_overview::render_overview_tab(
                &state,
                &admin_base,
                &csrf,
                now,
                &mut body,
            )
            .await
        }
    }

    let label_salt = state.db.admin_label_salt().unwrap_or_default();
    let _ = write!(
        body,
        r#"<div id="adminScriptConfig" data-salt="{salt}" data-admin-base="{admin_base}" style="display:none;"></div>
        <script nonce="{nonce}">
        (function(){{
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
              try{{await navigator.clipboard.writeText(val);var prev=btn.textContent;btn.textContent='Copied';setTimeout(function(){{btn.textContent=prev;}},1400);}}catch(e){{}}
            }});
          }});

          // Confirm dialogs
          document.querySelectorAll('form[data-confirm]').forEach(function(f){{
            f.addEventListener('submit',function(ev){{
              var msg=f.getAttribute('data-confirm')||'Confirm?';
              if(!window.confirm(msg))ev.preventDefault();
            }});
          }});

          // Batch code copy / download
          var copyAll=document.getElementById('copyAllCodesBtn');
          var dlAll=document.getElementById('downloadCodesBtn');
          var codesBox=document.getElementById('newCodesBox');
          if(copyAll&&codesBox){{
            copyAll.addEventListener('click',async function(){{
              try{{await navigator.clipboard.writeText(codesBox.value);copyAll.textContent='Copied All';setTimeout(function(){{copyAll.textContent='Copy All Codes';}},1400);}}catch(e){{}}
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
            if(plainInput){{plainInput.disabled=true;plainInput.placeholder='WebCrypto requires HTTPS or localhost';}}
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
              if(!currentKey){{el.textContent='Locked';anyLocked=true;continue;}}
              try{{
                var dec=await decryptWithKey(currentKey,pk,encVal);
                if(dec===null){{el.textContent='Locked (other token)';anyLocked=true;}}
                else{{el.textContent=dec;el.setAttribute('data-plain-label',dec);}}
              }}catch(e){{
                el.textContent='Locked (other token)';anyLocked=true;
              }}
            }}
            if(plainInput&&window.crypto&&window.crypto.subtle){{
              plainInput.disabled=!currentKey;
              plainInput.placeholder=currentKey?'Optional browser-encrypted note (name, invoice...)':'Unlock browser notes above first';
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
                if(items.length===0){{window.alert('No labels matched that older token on this page.');reencBtn.disabled=false;return;}}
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

          // Edit button populates top form
          document.querySelectorAll('.edit-user-btn').forEach(function(btn){{
            btn.addEventListener('click',function(){{
              var pk=btn.getAttribute('data-pk')||'';
              var prof=btn.getAttribute('data-prof')||'';
              var email=btn.getAttribute('data-email')||'';
              var lblCell=document.getElementById('lbl-'+pk);
              var plainLbl=lblCell?(lblCell.getAttribute('data-plain-label')||''):'';
              var fPk=document.getElementById('editPubkey');
              var fProf=document.getElementById('editProfile');
              var fExpMode=document.getElementById('editExpiryMode');
              var fEmail=document.getElementById('editEmail');
              if(fPk)fPk.value=pk;
              if(fProf&&prof)fProf.value=prof;
              if(fExpMode)fExpMode.value='keep';
              if(fEmail)fEmail.value=email;
              if(plainInput){{plainInput.value=plainLbl;}}
              if(labelActionInput)labelActionInput.value='keep';
              if(encLabelInput)encLabelInput.value='';
              labelModified=false;
              if(fPk)fPk.scrollIntoView({{behavior:'smooth',block:'center'}});
            }});
          }});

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
        }})();
        </script>"#,
        salt = escape_html(&label_salt),
        admin_base = escape_html(&admin_base),
        nonce = escape_html(&nonce)
    );

    admin_html_response(
        StatusCode::OK,
        layout_html_with_width(
            "Admin Dashboard",
            &state.config.mode.service_name,
            &state.config.mode.operator_contact,
            &body,
            1160,
        ),
        &nonce,
    )
}

fn render_users_tab(
    state: &AppState,
    admin_base: &str,
    csrf: &str,
    q: &AdminPageQuery,
    now: u64,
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

    let _ = write!(
        body,
        r#"<div id="noWebCryptoNote" class="alert warn" style="display:none;">Browser WebCrypto is unavailable (requires HTTPS or localhost). Zero-Knowledge admin labels are disabled in fail-closed mode and will not be sent in plaintext.</div>
        <div id="labelUnlockBar" class="card" style="display:none;border-color:var(--warn);">
          <h3>Unlock / Re-Encrypt Zero-Knowledge Labels</h3>
          <p class="muted">Encrypted user labels stay local to your browser. Enter your operator token to unlock labels in this tab, or enter a previous token to re-encrypt older labels to your current token.</p>
          <div class="row">
            <div>
              <label for="unlockTokenInput">Operator Token (local only — never submitted here)</label>
              <input id="unlockTokenInput" type="password" placeholder="Enter operator token to unlock">
              <button type="button" class="secondary sm" id="unlockLabelsBtn">Unlock Labels Locally</button>
            </div>
            <div>
              <label for="reencryptOldToken">Rotated Token? Old Operator Token (local decrypt)</label>
              <input id="reencryptOldToken" type="password" placeholder="Old token (optional)">
              <button type="button" class="secondary sm" id="reencryptLabelsBtn">Re-Encrypt Visible Labels to Current Token</button>
              <form id="reencryptForm" method="POST" action="{admin_base}/users/reencrypt" style="display:none;">
                <input type="hidden" name="csrf" value="{csrf}">
                <input type="hidden" name="items_json" id="reencryptPayload" value="">
              </form>
            </div>
          </div>
        </div>
        <div class="card">
          <h2>Assign / Edit Registered User</h2>
          <form id="adminProfileForm" method="POST" action="{admin_base}/users/profile">
            <input type="hidden" name="csrf" value="{csrf}">
            <input type="hidden" name="label_action" id="userLabelAction" value="keep">
            <input type="hidden" name="encrypted_admin_label" id="userLabelEncrypted" value="">
            <div class="row">
              <div>
                <label for="editPubkey">Sync Pubkey (64 hex)</label>
                <input id="editPubkey" name="pubkey" placeholder="64-hex key" required>
                <label for="editProfile">Profile</label>
                <select id="editProfile" name="profile">{profile_opts}</select>
                <label for="editEmail">Contact Email (optional; stored encrypted only on profiles with store_contact_email)</label>
                <input id="editEmail" name="contact_email" type="email" placeholder="Optional contact email">
              </div>
              <div>
                <label for="editExpiryMode">Expiry Mode</label>
                <select id="editExpiryMode" name="expiry_mode">
                  <option value="days">Set / Extend by Duration Days</option>
                  <option value="keep">Keep Existing Expiry</option>
                  <option value="permanent">Make Permanent (No Expiry)</option>
                </select>
                <label for="editDurationDays">Duration Days (when setting/extending; empty on new user = permanent)</label>
                <input id="editDurationDays" name="duration_days" type="number" min="1" placeholder="365">
                <label for="userLabelPlain">Zero-Knowledge Admin Label (browser-encrypted before upload)</label>
                <div style="display:flex;gap:.4rem;align-items:center;">
                  <input id="userLabelPlain" type="text" maxlength="400" placeholder="e.g. Local Bakery / Invoice #42">
                  <button type="button" id="clearLabelBtn" class="secondary sm" title="Clear label">Clear</button>
                </div>
              </div>
            </div>
            <button type="submit">Save User</button>
          </form>
        </div>"#,
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf),
        profile_opts = profile_opts
    );

    // Search & filter bar
    let _ = write!(
        body,
        r#"<div class="card">
        <h2>Registered Users</h2>
        <form method="GET" action="{admin_base}" class="row" style="margin-bottom:.75rem;">
          <input type="hidden" name="tab" value="users">
          <div>
            <label for="userSearchInput">Search (Pubkey prefix or Contact Email)</label>
            <input id="userSearchInput" name="q" value="{q_val}" placeholder="Search pubkey or email...">
          </div>
          <div>
            <label for="userStatusSelect">Filter</label>
            <div style="display:flex;gap:.5rem;">
              <select id="userStatusSelect" name="status">
                <option value="all" {s_all}>All Users</option>
                <option value="active" {s_act}>Active</option>
                <option value="suspended" {s_sus}>Suspended</option>
                <option value="grace" {s_grc}>Grace Period</option>
                <option value="hybrid" {s_hyb}>Hybrid (App Friend + Registered)</option>
              </select>
              <select id="userSortSelect" name="sort" aria-label="Sort users">
                <option value="created" {so_cre}>Sort: Created</option>
                <option value="bytes" {so_byt}>Sort: Storage Used</option>
                <option value="activity" {so_act}>Sort: Last Activity</option>
                <option value="expiry" {so_exp}>Sort: Expiry</option>
              </select>
              <button type="submit" class="secondary sm" style="white-space:nowrap;">Apply</button>
            </div>
          </div>
        </form>
        <label for="clientLabelFilter">Quick Filter Decrypted Labels on This Page</label>
        <input id="clientLabelFilter" type="text" placeholder="Filter decrypted browser labels..." style="margin-bottom:.75rem;">"#,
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
        so_cre = if q.sort.is_empty() || q.sort == "created" {
            "selected"
        } else {
            ""
        },
        so_byt = if q.sort == "bytes" { "selected" } else { "" },
        so_act = if q.sort == "activity" { "selected" } else { "" },
        so_exp = if q.sort == "expiry" { "selected" } else { "" },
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

            match q.sort.as_str() {
                "bytes" => filtered.sort_by(|a, b| {
                    b.used_bytes
                        .cmp(&a.used_bytes)
                        .then_with(|| a.pubkey.cmp(&b.pubkey))
                }),
                "activity" => filtered.sort_by(|a, b| {
                    b.last_activity_at
                        .max(b.updated_at)
                        .cmp(&a.last_activity_at.max(a.updated_at))
                        .then_with(|| a.pubkey.cmp(&b.pubkey))
                }),
                "expiry" => filtered.sort_by(|a, b| {
                    let ax = a.valid_until.unwrap_or(u64::MAX);
                    let bx = b.valid_until.unwrap_or(u64::MAX);
                    ax.cmp(&bx).then_with(|| a.pubkey.cmp(&b.pubkey))
                }),
                _ => {}
            }

            let total = filtered.len();
            let page = q.page.max(1);
            let total_pages = total.div_ceil(PAGE_SIZE).max(1);
            let clamped_page = page.min(total_pages);
            let start = (clamped_page - 1) * PAGE_SIZE;

            body.push_str(r#"<div class="table-wrap"><table><thead><tr><th>Pubkey &amp; Label</th><th>Profile &amp; Expiry</th><th>Usage &amp; Activity</th><th>Status</th><th>Actions</th></tr></thead><tbody id="usersTableBody">"#);
            if filtered.is_empty() {
                body.push_str(
                    r#"<tr><td colspan="5" class="muted">No matching registered users.</td></tr>"#,
                );
            }
            for u in filtered.iter().skip(start).take(PAGE_SIZE) {
                let short_pk = format_short_pubkey(&u.pubkey);
                let next_status = if u.status == AccountStatus::Active {
                    "suspended"
                } else {
                    "active"
                };
                let status_label = if u.status == AccountStatus::Active {
                    "Suspend"
                } else {
                    "Activate"
                };
                let status_badge = if u.status == AccountStatus::Active {
                    r#"<span class="badge ok">Active</span>"#
                } else {
                    r#"<span class="badge err">Suspended</span>"#
                };
                let hybrid_badge = if u.is_admin_member {
                    r#" <span class="badge info">Hybrid Friend</span>"#
                } else {
                    ""
                };
                let grace_badge = if u.in_grace_period {
                    r#" <span class="badge warn">Grace</span>"#
                } else {
                    ""
                };
                let email_info = u
                    .contact_email
                    .as_deref()
                    .map(|e| format!("<br><span class=\"muted\">{}</span>", escape_html(e)))
                    .unwrap_or_else(|| {
                        if u.has_email_hmac {
                            "<br><span class=\"muted\">email_hmac (Zero-PII)</span>".to_string()
                        } else {
                            String::new()
                        }
                    });
                let enc_label_attr = u.encrypted_admin_label.as_deref().unwrap_or("");
                let exp_txt = u
                    .valid_until
                    .map(format_utc_timestamp)
                    .unwrap_or_else(|| "Permanent".to_string());
                let prof_note = if u.effective_profile != u.profile {
                    format!(
                        "{} (stored: {})",
                        escape_html(&u.effective_profile),
                        escape_html(&u.profile)
                    )
                } else {
                    escape_html(&u.effective_profile)
                };
                let _ = write!(
                    body,
                    r#"<tr data-user-row="{pk}">
                    <td>
                      <code title="{pk}">{short_pk}</code>
                      <button type="button" class="secondary sm" data-copy="{pk}">Copy</button>
                      <div><strong id="lbl-{pk}" data-pubkey="{pk}" data-enc-label="{enc_lbl}"></strong></div>
                      {email_info}
                    </td>
                    <td>{prof_note}{grace_badge}{hybrid_badge}<br><span class="muted">Expires: {exp_txt}</span><br><span class="muted">Gate: {gate}</span></td>
                    <td>{used} ({slots} slots, {media} media)<br><span class="muted">Active: {act_ts}</span></td>
                    <td>{status_badge}</td>
                    <td>
                      <div class="actions-cell">
                        <button type="button" class="secondary sm edit-user-btn" data-pk="{pk}" data-prof="{raw_prof}" data-email="{raw_email}">Edit</button>
                        <form method="POST" action="{admin_base}/users/status" style="margin:0;">
                          <input type="hidden" name="csrf" value="{csrf}">
                          <input type="hidden" name="pubkey" value="{pk}">
                          <input type="hidden" name="status" value="{next_status}">
                          <button type="submit" class="secondary sm">{status_label}</button>
                        </form>
                        <form method="POST" action="{admin_base}/users/delete" style="margin:0;" data-confirm="Permanently delete user {short_pk} and all stored slots, media, and app-friend entries?">
                          <input type="hidden" name="csrf" value="{csrf}">
                          <input type="hidden" name="pubkey" value="{pk}">
                          <button type="submit" class="danger sm">Delete</button>
                        </form>
                      </div>
                    </td></tr>"#,
                    pk = escape_html(&u.pubkey),
                    short_pk = escape_html(&short_pk),
                    enc_lbl = escape_html(enc_label_attr),
                    email_info = email_info,
                    prof_note = prof_note,
                    grace_badge = grace_badge,
                    hybrid_badge = hybrid_badge,
                    exp_txt = escape_html(&exp_txt),
                    gate = escape_html(&u.registration_gate),
                    used = format_bytes(u.used_bytes),
                    slots = u.slot_count,
                    media = u.media_count,
                    act_ts =
                        escape_html(&format_utc_timestamp(u.last_activity_at.max(u.updated_at))),
                    status_badge = status_badge,
                    raw_prof = escape_html(&u.profile),
                    raw_email = escape_html(u.contact_email.as_deref().unwrap_or("")),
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
                    "tab=users&q={}&status={}&sort={}",
                    url_encode(&q.q),
                    url_encode(&q.status),
                    url_encode(&q.sort)
                ),
                clamped_page,
                total_pages,
                total,
            );
        }
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">Failed to load registered users: {}</div>"#,
                escape_html(&sanitize_db_err_for_ui(&e))
            );
        }
    }
    body.push_str("</div>");

    // Read-only App Friends section
    if state.config.mode.enable_admin_app {
        body.push_str(r#"<div class="card"><h2>App Friends (<code>ADMIN_MEMBERS</code> &mdash; Read-Only)</h2><p class="muted">Managed via the HuMoCo App Host Admin panel (<code>PUT ?members</code>). Note: Deleting a hybrid user above also clears their entries here, though the Admin App may re-push them on next sync if still trusted locally.</p>"#);
        match state.db.list_admin_members_summary() {
            Ok(members) => {
                let m_total = members.len();
                let m_page = q.friends_page.max(1);
                let m_pages = m_total.div_ceil(PAGE_SIZE).max(1);
                let m_clamped = m_page.min(m_pages);
                let m_start = (m_clamped - 1) * PAGE_SIZE;

                body.push_str(r#"<div class="table-wrap"><table><thead><tr><th>Stealth Pubkey</th><th>Channels</th><th>Usage</th><th>Flags</th></tr></thead><tbody>"#);
                if members.is_empty() {
                    body.push_str(r#"<tr><td colspan="4" class="muted">No App Friends configured yet.</td></tr>"#);
                }
                for m in members.iter().skip(m_start).take(PAGE_SIZE) {
                    let short_pk = format_short_pubkey(&m.pubkey);
                    let mut flags = String::new();
                    if m.is_registered {
                        flags.push_str(r#"<span class="badge info">Hybrid Registered</span> "#);
                    }
                    if m.is_suspended {
                        flags.push_str(r#"<span class="badge err">Suspended (Blocked)</span>"#);
                    }
                    if flags.is_empty() {
                        flags.push_str(r#"<span class="badge ok">Friend Only</span>"#);
                    }
                    let _ = write!(
                        body,
                        r#"<tr><td><code title="{pk}">{short_pk}</code> <button type="button" class="secondary sm" data-copy="{pk}">Copy</button></td><td><code>{chs}</code></td><td>{used} ({slots} slots, {media} media)</td><td>{flags}</td></tr>"#,
                        pk = escape_html(&m.pubkey),
                        short_pk = escape_html(&short_pk),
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
                        r#"<div class="pager"><span class="muted">Showing {}–{} of {} App Friends (page {} / {})</span><div style="display:flex;gap:.5rem;">"#,
                        m_start + 1,
                        (m_start + PAGE_SIZE).min(m_total),
                        m_total,
                        m_clamped,
                        m_pages
                    );
                    if m_clamped > 1 {
                        let _ = write!(
                            body,
                            r#"<a class="btn secondary sm" href="{}?tab=users&q={}&status={}&sort={}&page={}&friends_page={}">Prev Friends</a>"#,
                            escape_html(admin_base),
                            url_encode(&q.q),
                            url_encode(&q.status),
                            url_encode(&q.sort),
                            q.page.max(1),
                            m_clamped - 1
                        );
                    }
                    if m_clamped < m_pages {
                        let _ = write!(
                            body,
                            r#"<a class="btn secondary sm" href="{}?tab=users&q={}&status={}&sort={}&page={}&friends_page={}">Next Friends</a>"#,
                            escape_html(admin_base),
                            url_encode(&q.q),
                            url_encode(&q.status),
                            url_encode(&q.sort),
                            q.page.max(1),
                            m_clamped + 1
                        );
                    }
                    body.push_str("</div></div>");
                }
            }
            Err(e) => {
                let _ = write!(
                    body,
                    r#"<div class="alert err">Failed to load App Friends: {}</div>"#,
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

    let _ = write!(
        body,
        r#"<div class="card">
        <h2>Generate Redeem Codes</h2>
        <form method="POST" action="{admin_base}/codes">
          <input type="hidden" name="csrf" value="{csrf}">
          <div class="row">
            <div>
              <label for="codeProfile">Profile</label>
              <select id="codeProfile" name="profile">{profile_opts}</select>
              <label for="codeCount">Count (1..100)</label>
              <input id="codeCount" name="count" type="number" min="1" max="100" value="1">
              <label for="codeDuration">Subscription Duration Days (empty = permanent)</label>
              <input id="codeDuration" name="duration_days" type="number" min="1" placeholder="365">
            </div>
            <div>
              <label for="codeMaxUses">Max Uses Per Code</label>
              <input id="codeMaxUses" name="max_uses" type="number" min="1" value="1">
              <label for="codeExpires">Code Redeemable For N Days (empty = never expires)</label>
              <input id="codeExpires" name="expires_in_days" type="number" min="1" placeholder="30">
              <label for="codePrefix">Custom Prefix (optional, e.g. SPRING26)</label>
              <input id="codePrefix" name="prefix" maxlength="24" placeholder="Optional prefix">
            </div>
          </div>
          <label for="codeNote">Note (optional, max 200 chars)</label>
          <input id="codeNote" name="note" maxlength="200" placeholder="Optional campaign or order note">
          <button type="submit">Create Codes</button>
        </form></div>"#,
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf),
        profile_opts = profile_opts
    );

    let _ = write!(
        body,
        r#"<div class="card">
        <h2>Redeem Codes</h2>
        <form method="GET" action="{admin_base}" style="display:flex;gap:.5rem;align-items:end;margin-bottom:.75rem;flex-wrap:wrap;">
          <input type="hidden" name="tab" value="codes">
          <div style="min-width:220px;">
            <label for="codeFilterSelect">Status Filter</label>
            <select id="codeFilterSelect" name="code_filter">
              <option value="all" {f_all}>All Codes</option>
              <option value="available" {f_av}>Available</option>
              <option value="exhausted" {f_exh}>Exhausted</option>
              <option value="expired" {f_exp}>Expired</option>
            </select>
          </div>
          <button type="submit" class="secondary sm">Apply</button>
        </form>"#,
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

            body.push_str(r#"<div class="table-wrap"><table><thead><tr><th>Code</th><th>Profile &amp; Duration</th><th>Uses</th><th>Status &amp; Expiry</th><th>Note</th><th>Actions</th></tr></thead><tbody>"#);
            if filtered.is_empty() {
                body.push_str(
                    r#"<tr><td colspan="6" class="muted">No matching redeem codes.</td></tr>"#,
                );
            }
            for c in filtered.iter().skip(start).take(PAGE_SIZE) {
                let is_expired = c.expires_at.is_some_and(|exp| now > exp);
                let is_exhausted = c.used_count >= c.max_uses;
                let st_badge = if is_expired {
                    r#"<span class="badge warn">Expired</span>"#
                } else if is_exhausted {
                    r#"<span class="badge err">Exhausted</span>"#
                } else {
                    r#"<span class="badge ok">Available</span>"#
                };
                let dur_txt = c
                    .duration_days
                    .map(|d| format!("{}d", d))
                    .unwrap_or_else(|| "permanent".to_string());
                let exp_txt = c
                    .expires_at
                    .map(format_utc_timestamp)
                    .unwrap_or_else(|| "Never".to_string());
                let _ = write!(
                    body,
                    r#"<tr>
                    <td><code>{code}</code> <button type="button" class="secondary sm" data-copy="{code}">Copy</button></td>
                    <td>{prof} ({dur})</td>
                    <td>{used}/{max}</td>
                    <td>{st_badge}<br><span class="muted">Expires: {exp}</span></td>
                    <td>{note}</td>
                    <td>
                      <form method="POST" action="{admin_base}/codes/delete" style="margin:0;" data-confirm="Revoke and permanently delete redeem code {code}?">
                        <input type="hidden" name="csrf" value="{csrf}">
                        <input type="hidden" name="code" value="{code}">
                        <button type="submit" class="danger sm">Revoke</button>
                      </form>
                    </td></tr>"#,
                    code = escape_html(&c.code),
                    prof = escape_html(&c.profile),
                    dur = dur_txt,
                    used = c.used_count,
                    max = c.max_uses,
                    st_badge = st_badge,
                    exp = escape_html(&exp_txt),
                    note = escape_html(c.note.as_deref().unwrap_or("")),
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
            );
        }
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">Failed to load redeem codes: {}</div>"#,
                escape_html(&sanitize_db_err_for_ui(&e))
            );
        }
    }
    body.push_str("</div>");
}

fn render_audit_tab(state: &AppState, body: &mut String) {
    body.push_str(r#"<div class="card"><h2>Zero-PII Audit &amp; Maintenance Log (Latest 100)</h2><p class="muted">Records authenticated operator changes and non-empty maintenance runs without storing PII, plaintext labels, or secrets.</p>"#);
    match state.db.list_audit_log() {
        Ok(entries) => {
            body.push_str(r#"<div class="table-wrap"><table><thead><tr><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>"#);
            if entries.is_empty() {
                body.push_str(
                    r#"<tr><td colspan="5" class="muted">No audit events recorded yet.</td></tr>"#,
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
                r#"<div class="alert err">Failed to load audit log: {}</div>"#,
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
) {
    let _ = write!(
        body,
        r#"<div style="display:flex;justify-content:space-between;align-items:center;margin-top:.75rem;flex-wrap:wrap;gap:.5rem;">
          <span class="muted">Showing page {page} of {total_pages} ({total_items} item(s))</span>
          <div class="actions-cell">"#
    );
    if page > 1 {
        let _ = write!(
            body,
            r#"<a class="btn secondary sm" href="{admin_base}?{base_query}&page={prev}">Previous</a>"#,
            prev = page - 1
        );
    }
    if page < total_pages {
        let _ = write!(
            body,
            r#"<a class="btn secondary sm" href="{admin_base}?{base_query}&page={next}">Next</a>"#,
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
    let Some(pk) = normalize_pubkey_hex(&form.pubkey) else {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            "Invalid pubkey format (expected 64 hex chars).".to_string(),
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
                format!(
                    "Saved user {} on profile {}.",
                    format_short_pubkey(&pk),
                    form.profile.trim()
                ),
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
    let Some(pk) = normalize_pubkey_hex(&form.pubkey) else {
        state
            .rate_limiter
            .set_admin_flash(&sid, true, "Invalid pubkey.".to_string(), Vec::new());
        return admin_tab_redirect(&state.config, "users");
    };
    let st = match form.status.as_str() {
        "active" => AccountStatus::Active,
        "suspended" => AccountStatus::Suspended,
        _ => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                "Invalid status.".to_string(),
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
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                format!(
                    "Updated user {} status to {:?}.",
                    format_short_pubkey(&pk),
                    st
                ),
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
    let Some(pk) = normalize_pubkey_hex(&form.pubkey) else {
        state
            .rate_limiter
            .set_admin_flash(&sid, true, "Invalid pubkey.".to_string(), Vec::new());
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
                format!(
                    " Removed {} App Friend entry/entries (note: the Admin App may re-push if still trusted locally).",
                    outcome.deleted_admin_members
                )
            } else {
                String::new()
            };
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                format!(
                    "Deleted user {} ({} slot(s), {} media blob(s)).{}",
                    format_short_pubkey(&pk),
                    outcome.deleted_slots,
                    outcome.deleted_media,
                    extra
                ),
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
    let Some(pk) = normalize_pubkey_hex(&form.pubkey) else {
        state
            .rate_limiter
            .set_admin_flash(&sid, true, "Invalid pubkey.".to_string(), Vec::new());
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
                format!("Updated encrypted label for {}.", format_short_pubkey(&pk)),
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
    let items: Vec<ReencryptItem> = match serde_json::from_str(&form.items_json) {
        Ok(v) => v,
        Err(_) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                "Invalid re-encryption payload.".to_string(),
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
        format!(
            "Re-encrypted {} user label(s) to the current operator token.",
            updated
        ),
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
    let count = match form.count.trim() {
        "" => 1usize,
        raw => match raw.parse::<usize>() {
            Ok(n) if (1..=100).contains(&n) => n,
            _ => {
                state.rate_limiter.set_admin_flash(
                    &sid,
                    true,
                    "Code count must be between 1 and 100.".to_string(),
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
                    "Max uses must be >= 1.".to_string(),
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
                format!("Created {} redeem code(s).", codes.len()),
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
                format!("Revoked code {}.", form.code.trim()),
                Vec::new(),
            );
        }
        Ok(false) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                "Redeem code not found.".to_string(),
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

async fn admin_lock_selftest_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let base = admin_base_path(&state.config);
    let Some(sid) = verify_admin_cookie_and_csrf(&state, &headers, &form.csrf) else {
        return admin_redirect(&format!("{}?e=expired", base));
    };
    if !state.config.lock.enabled {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            "Sync-Lock service is disabled.".to_string(),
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
                format!(
                    "Sync-Lock selftest completed: all_passed={}.",
                    report.all_passed
                ),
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
                format!(
                    "Sync-Lock GC completed: {} bucket(s), {} entry/entries purged.",
                    purged_buckets, purged_entries
                ),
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
                "Lock GC task failed.".to_string(),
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
    let now = unix_now();
    let st = state.clone();
    let res = tokio::task::spawn_blocking(move || st.run_maintenance_tracked(now)).await;
    match res {
        Ok(Ok(report)) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                false,
                format!("Maintenance completed: {}.", report.summary()),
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
                "Maintenance task failed.".to_string(),
                Vec::new(),
            );
        }
    }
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
    let outcome = crate::update::run_update_check_pass(&state, unix_now(), true).await;
    let (is_err, msg) = match outcome {
        crate::update::UpdateCheckOutcome::Disabled => (
            true,
            "Update checks are disabled in config.toml ([updates] enabled = false).".to_string(),
        ),
        crate::update::UpdateCheckOutcome::SkippedInterval => {
            (false, "Update check skipped.".to_string())
        }
        crate::update::UpdateCheckOutcome::CooldownActive { retry_after_secs } => (
            true,
            format!(
                "Please wait {}s before checking for updates again.",
                retry_after_secs
            ),
        ),
        crate::update::UpdateCheckOutcome::Updated { summary } => (
            false,
            format!(
                "Verified {}update available: v{} (installed: v{}).",
                if summary.security { "security " } else { "" },
                summary.version,
                env!("CARGO_PKG_VERSION")
            ),
        ),
        crate::update::UpdateCheckOutcome::UpToDate { version } => {
            (false, format!("Server is up to date (v{}).", version))
        }
        crate::update::UpdateCheckOutcome::Failed { error } => {
            (true, format!("Update check failed: {}", error))
        }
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
    if !state.config.notifications.enabled {
        state.rate_limiter.set_admin_flash(
            &sid,
            true,
            "Notifications are disabled in config.toml.".to_string(),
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
                format!("Test notification: {}", detail),
                Vec::new(),
            );
        }
        Err(err) => {
            state.rate_limiter.set_admin_flash(
                &sid,
                true,
                format!("Test notification failed: {}", err),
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
