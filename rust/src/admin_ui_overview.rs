use std::fmt::Write as _;

use crate::state::AppState;
use crate::web_routes::{escape_html, format_bytes, format_utc_timestamp, sanitize_db_err_for_ui};

fn pct(used: u64, max: u64) -> u64 {
    if max == 0 {
        0
    } else {
        used.saturating_mul(100).div_ceil(max).min(100)
    }
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{}d {}h {}m", days, hours, mins)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins)
    } else {
        format!("{}m", mins)
    }
}

fn render_selftest_details(selftest: Option<&serde_json::Value>) -> String {
    let Some(st) = selftest else {
        return String::new();
    };
    let Some(checks) = st.get("checks").and_then(|c| c.as_object()) else {
        return String::new();
    };
    let free_inodes = st.get("free_inodes").and_then(|v| v.as_u64()).unwrap_or(0);
    let mut rows = String::new();
    for (k, v) in checks {
        let val = v.as_str().unwrap_or("?");
        let badge = match val {
            "pass" | "ok" => "ok",
            "fail" => "err",
            _ => "info",
        };
        let _ = write!(
            rows,
            r#"<tr><td><code>{}</code></td><td><span class="badge {}">{}</span></td></tr>"#,
            escape_html(k),
            badge,
            escape_html(val)
        );
    }
    format!(
        r#"<details style="margin:.6rem 0;"><summary class="muted" style="cursor:pointer;">Selftest check details (free_inodes: {free_inodes})</summary><div class="table-wrap" style="margin-top:.4rem;"><table><thead><tr><th>Check</th><th>Result</th></tr></thead><tbody>{rows}</tbody></table></div></details>"#,
        free_inodes = free_inodes,
        rows = rows
    )
}

pub(crate) async fn render_overview_tab(
    state: &AppState,
    admin_base: &str,
    csrf: &str,
    now: u64,
    body: &mut String,
) {
    match state.db.get_revocation() {
        Ok(Some(rev)) => {
            let repl = rev
                .replacement
                .as_ref()
                .map(|r| r.write_url.as_str())
                .unwrap_or("none");
            let _ = write!(
                body,
                r#"<div class="alert warn"><strong>Active Revocation Notice:</strong> Replacement URL <code>{}</code> (effective {}, issued {}).</div>"#,
                escape_html(repl),
                escape_html(&format_utc_timestamp(rev.effective_at)),
                escape_html(&format_utc_timestamp(rev.issued_at))
            );
        }
        Ok(None) => {}
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">Failed to read revocation state: {}</div>"#,
                escape_html(&sanitize_db_err_for_ui(&e))
            );
        }
    }

    if !state.config.mode.enable_public_registration {
        body.push_str(
            r#"<div class="alert warn"><strong>Friends-Only Mode:</strong> <code>enable_public_registration</code> is <code>false</code>. Registered users &amp; redeem codes will not grant sync access unless public registration is enabled.</div>"#,
        );
    }
    if state.config.gate_enabled("email") && state.config.email.transport != "smtp" {
        let _ = write!(
            body,
            r#"<div class="alert warn"><strong>Mail Transport Notice:</strong> <code>email</code> registration gate is active, but <code>email.transport</code> is <code>{}</code> (emails are only logged, not delivered via SMTP).</div>"#,
            escape_html(&state.config.email.transport)
        );
    }

    let snapshot = match state.collect_ops_snapshot_async(now).await {
        Ok(s) => s,
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">Failed to load storage status: {}</div>"#,
                escape_html(&sanitize_db_err_for_ui(&e))
            );
            return;
        }
    };
    let Some(ops) = snapshot.ops.as_ref() else {
        return;
    };

    // High-contrast Emergency Banner for critical operational incidents
    let disk_used_pct = match (ops.disk_free_bytes, ops.disk_total_bytes) {
        (Some(free), Some(total)) if total > 0 => Some(pct(total.saturating_sub(free), total)),
        _ => None,
    };
    let disk_critical =
        disk_used_pct.is_some_and(|p| p >= state.config.notifications.disk_warn_percent as u64);
    if snapshot.lock_frozen_buckets > 0 {
        let _ = write!(
            body,
            r#"<div class="alert err"><strong>EMERGENCY &mdash; Lock Self-Freeze Detected:</strong> {} lock bucket(s) are self-frozen due to a rollback contradiction. Check host backups/snapshots immediately and review <code>OPERATOR_GUIDE.md</code>.</div>"#,
            snapshot.lock_frozen_buckets
        );
    }
    if snapshot.lock_selftest_passed == Some(false) {
        body.push_str(
            r#"<div class="alert err"><strong>EMERGENCY &mdash; Lock Selftest Failed:</strong> One or more Sync-Lock runtime checks failed. Inspect the details in the Sync-Lock card below.</div>"#,
        );
    }
    if disk_critical {
        let _ = write!(
            body,
            r#"<div class="alert err"><strong>EMERGENCY &mdash; Host Disk Space Low:</strong> Host disk is {}% full ({} free). Free space or expand storage immediately.</div>"#,
            disk_used_pct.unwrap_or(0),
            format_bytes(ops.disk_free_bytes.unwrap_or(0))
        );
    }
    if snapshot.soft_warning {
        let _ = write!(
            body,
            r#"<div class="alert warn"><strong>Storage Soft Warning:</strong> Used storage ({}) reached or exceeded soft warning threshold ({}).</div>"#,
            format_bytes(snapshot.used_bytes),
            format_bytes(snapshot.soft_limit_bytes)
        );
    }

    // Passive cached update banner (0 ms — never performs network I/O during page render)
    let update_state = state.update_state.read().clone();
    let current_version = env!("CARGO_PKG_VERSION");
    if let Some(latest) = update_state.latest.as_ref() {
        let is_newer = crate::update::compare_semver(current_version, &latest.version)
            == Ok(std::cmp::Ordering::Less);
        if is_newer {
            let alert_cls = if latest.security { "err" } else { "info" };
            let title = if latest.security {
                "Security Update Available"
            } else {
                "Update Available"
            };
            let cmd_html = match crate::update::detect_deploy_mode() {
                crate::update::DeployMode::NativeManaged => {
                    r#"<p style="margin-top:.4rem;">Update via SSH (verified signature + config pre-flight + auto-rollback): <code>sudo human-money-postbox-update</code></p>"#
                }
                crate::update::DeployMode::Docker => {
                    r#"<p style="margin-top:.4rem;">Update via SSH (verified Docker digest): <code>sudo human-money-postbox-update</code> <span class="muted">(manual Compose fallback: <code>docker compose pull &amp;&amp; docker compose up -d</code>)</span></p>"#
                }
                crate::update::DeployMode::Manual => {
                    r#"<p style="margin-top:.4rem;">Manual installation detected &mdash; download from the release link and verify with <code>human-money-postbox verify-release</code>.</p>"#
                }
            };
            let note = if latest.notes_en.is_empty() {
                latest.notes_de.as_str()
            } else {
                latest.notes_en.as_str()
            };
            let safe_rel = if latest.release_url.starts_with("https://") {
                escape_html(&latest.release_url)
            } else {
                String::new()
            };
            let rel_link = if safe_rel.is_empty() {
                String::new()
            } else {
                format!(
                    r#" &mdash; <a href="{url}" target="_blank" rel="noopener noreferrer">Release notes</a>"#,
                    url = safe_rel
                )
            };
            let _ = write!(
                body,
                r#"<div class="alert {cls}"><strong>{title}: v{ver}</strong> (installed: v{cur}){rel_link}<br><span class="muted">{note}</span>{cmd_html}</div>"#,
                cls = alert_cls,
                title = title,
                ver = escape_html(&latest.version),
                cur = escape_html(current_version),
                rel_link = rel_link,
                note = escape_html(note),
                cmd_html = cmd_html
            );
        }
    }

    // Storage & Server Overview Card
    let total_pct = pct(snapshot.used_bytes, snapshot.max_bytes);
    let free_pct = pct(snapshot.free_pool_used_bytes, snapshot.free_pool_max_bytes);
    let media_used = snapshot.channel_bytes.get("media").copied().unwrap_or(0);
    let media_pct = pct(media_used, ops.media_channel_max_bytes);
    let overrides_active = state
        .db
        .get_admin_config_overrides()
        .ok()
        .flatten()
        .is_some();

    let db_size_line = ops
        .db_file_bytes
        .map(|b| format!("<strong>DB File on Disk:</strong> {}", format_bytes(b)))
        .unwrap_or_else(|| {
            "<strong>DB File on Disk:</strong> <span class=\"muted\">unavailable</span>".to_string()
        });
    let disk_bar_html = match (ops.disk_free_bytes, ops.disk_total_bytes, disk_used_pct) {
        (Some(free), Some(total), Some(dp)) => format!(
            r#"<p><strong>Host Disk Used:</strong> {used} / {total} ({dp}% &mdash; {free} free)</p><div class="progress {cls}"><span style="width:{dp}%"></span></div>"#,
            used = format_bytes(total.saturating_sub(free)),
            total = format_bytes(total),
            dp = dp,
            free = format_bytes(free),
            cls = if disk_critical { "warn" } else { "" }
        ),
        _ => String::new(),
    };

    let mut ch_rows = String::new();
    for (ch, cnt) in &snapshot.channel_counts {
        let b = snapshot.channel_bytes.get(ch).copied().unwrap_or(0);
        let _ = write!(
            ch_rows,
            r#"<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>"#,
            escape_html(ch),
            cnt,
            format_bytes(b)
        );
    }
    if ch_rows.is_empty() {
        ch_rows.push_str(r#"<tr><td colspan="3" class="muted">No stored items yet.</td></tr>"#);
    }

    let mut profile_badges = String::new();
    for (prof, cnt) in &ops.users.profile_counts {
        let _ = write!(
            profile_badges,
            r#"<span class="badge info" style="margin:.1rem .25rem .1rem 0;">{}: {}</span>"#,
            escape_html(prof),
            cnt
        );
    }
    let free_users_cap = if ops.users.max_free_users == 0 {
        "unlimited".to_string()
    } else {
        ops.users.max_free_users.to_string()
    };
    let gates = if state.config.mode.registration_gates.is_empty() {
        "none".to_string()
    } else {
        state
            .config
            .mode
            .registration_gates
            .iter()
            .map(|g| {
                if g == "email" {
                    format!(
                        "email (max {}/addr)",
                        state.config.email.max_accounts_per_email
                    )
                } else {
                    g.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };

    let _ = write!(
        body,
        r#"<div class="card">
        <h2>Storage &amp; Server Overview</h2>
        <div class="row">
          <div>
            <p><strong>Logical Storage:</strong> {used} / {max} ({total_pct}%)</p>
            <div class="progress {warn_cls}"><span style="width:{total_pct}%"></span></div>
            <p><strong>Free Pool:</strong> {free_used} / {free_max} ({free_pct}%)</p>
            <div class="progress"><span style="width:{free_pct}%"></span></div>
            <p><strong>Media Channel:</strong> {media_used} / {media_max} ({media_pct}%)</p>
            <div class="progress"><span style="width:{media_pct}%"></span></div>
            {disk_bar_html}
            <p class="muted">{db_size_line} &bull; Stored items (slots + media): {slots}</p>
          </div>
          <div>
            <p><strong>Admin App Friends:</strong> {friends} / {max_friends} (max {user_cap}/user)</p>
            <p><strong>Registered Accounts:</strong> {reg_cnt} (Free: {free_users} / {free_users_cap})</p>
            <p><strong>User Status:</strong> active {st_act} &bull; grace {st_grc} &bull; suspended {st_sus}</p>
            <p>{profile_badges}</p>
            <p><strong>Gates:</strong> <code>{gates}</code> | <strong>Admin App:</strong> {admin_app}</p>
            <p class="muted">Protocol v{proto} | Server v{sver} ({rt}){overrides_badge}</p>
          </div>
        </div>
        <div class="table-wrap" style="margin-top:.75rem;">
          <table><thead><tr><th>Channel</th><th>Items</th><th>Logical Bytes</th></tr></thead><tbody>{ch_rows}</tbody></table>
        </div>
        </div>"#,
        used = format_bytes(snapshot.used_bytes),
        max = format_bytes(snapshot.max_bytes),
        total_pct = total_pct,
        warn_cls = if snapshot.soft_warning { "warn" } else { "" },
        free_used = format_bytes(snapshot.free_pool_used_bytes),
        free_max = format_bytes(snapshot.free_pool_max_bytes),
        free_pct = free_pct,
        media_used = format_bytes(media_used),
        media_max = format_bytes(ops.media_channel_max_bytes),
        media_pct = media_pct,
        disk_bar_html = disk_bar_html,
        db_size_line = db_size_line,
        slots = snapshot.slot_count,
        friends = snapshot.admin_members_count,
        max_friends = snapshot.max_members,
        user_cap = format_bytes(snapshot.max_user_bytes),
        reg_cnt = snapshot.registered_users_count,
        free_users = ops.users.free_users_count,
        free_users_cap = escape_html(&free_users_cap),
        st_act = ops.users.status_counts.get("active").copied().unwrap_or(0),
        st_grc = ops.users.status_counts.get("grace").copied().unwrap_or(0),
        st_sus = ops
            .users
            .status_counts
            .get("suspended")
            .copied()
            .unwrap_or(0),
        profile_badges = profile_badges,
        gates = escape_html(&gates),
        admin_app = if state.config.mode.enable_admin_app {
            "enabled"
        } else {
            "disabled"
        },
        proto = snapshot.protocol_version,
        sver = escape_html(&snapshot.server_version),
        rt = escape_html(&snapshot.runtime),
        overrides_badge = if overrides_active {
            r#" <span class="badge warn">Runtime PUT ?admin_config overrides active</span>"#
        } else {
            ""
        },
        ch_rows = ch_rows
    );

    // System, Maintenance & Zero-PII Security Counters Card
    let maint_html = match ops.last_maintenance.as_ref() {
        Some(m) => {
            let badge = if m.ok {
                r#"<span class="badge ok">OK</span>"#
            } else {
                r#"<span class="badge err">FAILED</span>"#
            };
            let detail = m.error.as_deref().unwrap_or(&m.summary);
            format!(
                "{} {} ({})",
                badge,
                escape_html(&format_utc_timestamp(m.ran_at)),
                escape_html(detail)
            )
        }
        None => {
            r#"<span class="muted">No run recorded since startup (runs hourly)</span>"#.to_string()
        }
    };
    let latest_q = snapshot
        .max_active_lock_quarter
        .and_then(|q| humoco_proto::format_quarter(q).ok())
        .unwrap_or_else(|| "none".to_string());
    let update_status_html = if !state.config.updates.enabled {
        r#"<span class="badge warn">Disabled</span> <span class="muted">(<code>[updates] enabled = false</code>)</span>"#.to_string()
    } else if update_state.last_checked_at > 0 {
        let checked_ts = escape_html(&format_utc_timestamp(update_state.last_checked_at));
        if let Some(err) = update_state.last_error.as_deref() {
            format!(
                r#"<span class="badge warn">Check failed</span> {} <span class="muted">({})</span>"#,
                checked_ts,
                escape_html(err)
            )
        } else if let Some(latest) = update_state.latest.as_ref() {
            if crate::update::compare_semver(current_version, &latest.version)
                == Ok(std::cmp::Ordering::Less)
            {
                format!(
                    r#"<span class="badge {}">v{} available</span> (checked {})"#,
                    if latest.security { "err" } else { "info" },
                    escape_html(&latest.version),
                    checked_ts
                )
            } else {
                format!(
                    r#"<span class="badge ok">Up to date</span> v{} (checked {})"#,
                    escape_html(current_version),
                    checked_ts
                )
            }
        } else {
            format!(r#"<span class="muted">checked {}</span>"#, checked_ts)
        }
    } else {
        r#"<span class="muted">No check recorded yet (checks every 24h)</span>"#.to_string()
    };
    let check_updates_form = if state.config.updates.enabled {
        format!(
            r#"<form method="post" action="{admin_base}/updates/check" style="display:inline-block;margin-left:.4rem;">
              <input type="hidden" name="csrf" value="{csrf}">
              <button type="submit" class="secondary sm">Check for Updates</button>
            </form>"#,
            admin_base = escape_html(admin_base),
            csrf = escape_html(csrf)
        )
    } else {
        String::new()
    };
    let _ = write!(
        body,
        r#"<div class="card">
        <h2>System, Maintenance &amp; Security Counters</h2>
        <div class="row">
          <div>
            <p><strong>Uptime:</strong> {uptime}</p>
            <p><strong>Last Maintenance:</strong> {maint_html}</p>
            <p><strong>Software Updates:</strong> {update_status_html}</p>
            <div style="margin-top:.5rem;">
              <form method="post" action="{admin_base}/maintenance/run" style="display:inline-block;">
                <input type="hidden" name="csrf" value="{csrf}">
                <button type="submit" class="secondary sm">Run Maintenance Now</button>
              </form>{check_updates_form}
            </div>
          </div>"#,
        uptime = escape_html(&format_uptime(ops.uptime_secs)),
        maint_html = maint_html,
        update_status_html = update_status_html,
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf),
        check_updates_form = check_updates_form
    );
    let _ = write!(
        body,
        r#"
          <div>
            <p><strong>Zero-PII Counters (since start):</strong></p>
            <p>
              <span class="badge info">429 Rate Limits: {c_rl}</span>
              <span class="badge info">Admin Auth Fails: {c_auth}</span>
              <span class="badge info">Mail/Webhook Fails: {c_mail}</span>
              <span class="badge info">Lock Conflicts: {c_conf}</span>
            </p>
            <p class="muted"><strong>Latest Active Lock Quarter (Sunset horizon):</strong> <code>{latest_q}</code></p>
            <p class="muted">Sunset &amp; server relocation (<code>PUT ?revoke</code> / <code>PUT ?lock_delegate</code>) are signed from the <em>Human Money App</em> so the operator signing key never resides on this server.</p>
          </div>
        </div>
        </div>"#,
        c_rl = ops.rate_limited_requests,
        c_auth = ops.admin_auth_failures,
        c_mail = ops.mail_failures,
        c_conf = ops.lock_conflicts,
        latest_q = escape_html(&latest_q)
    );

    // Notifications Card
    let ns = &ops.notifications;
    let notif_badge = if ns.enabled {
        r#"<span class="badge ok">Enabled</span>"#
    } else {
        r#"<span class="badge warn">Disabled</span>"#
    };
    let email_txt = if ns.email_configured {
        escape_html(&ns.admin_email)
    } else {
        r#"<span class="muted">not configured</span>"#.to_string()
    };
    let hook_txt = if ns.webhook_configured {
        format!(
            "<code>{}</code> ({})",
            escape_html(&ns.webhook_host),
            escape_html(&ns.webhook_format)
        )
    } else {
        r#"<span class="muted">not configured</span>"#.to_string()
    };
    let last_sent_txt = ns
        .last_sent_at
        .map(format_utc_timestamp)
        .unwrap_or_else(|| "never".to_string());
    let last_err_html = ns
        .last_error
        .as_deref()
        .map(|e| {
            format!(
                r#"<div class="alert warn" style="margin-top:.5rem;"><strong>Last delivery error:</strong> {}</div>"#,
                escape_html(e)
            )
        })
        .unwrap_or_default();
    let _ = write!(
        body,
        r#"<div class="card">
        <h2>Admin Notifications {notif_badge}</h2>
        <div class="row">
          <div>
            <p><strong>Email Target:</strong> {email_txt} (via <code>{transport}</code>)</p>
            <p><strong>Webhook Target:</strong> {hook_txt}</p>
          </div>
          <div>
            <p><strong>Language:</strong> <code>{lang}</code> | <strong>Report Schedule:</strong> <code>{sched}</code></p>
            <p class="muted"><strong>Last Sent:</strong> {last_sent_txt}{period_txt}</p>
          </div>
        </div>
        {last_err_html}
        <form method="post" action="{admin_base}/notifications/test" style="margin-top:.5rem;">
          <input type="hidden" name="csrf" value="{csrf}">
          <button type="submit" class="secondary sm"{disabled_attr}>Send Test Notification</button>
        </form>
        </div>"#,
        notif_badge = notif_badge,
        email_txt = email_txt,
        transport = escape_html(&state.config.email.transport),
        hook_txt = hook_txt,
        lang = escape_html(&ns.language),
        sched = escape_html(&ns.report_schedule),
        last_sent_txt = escape_html(&last_sent_txt),
        period_txt = ns
            .last_report_period
            .as_deref()
            .map(|p| format!(" | last period: {}", escape_html(p)))
            .unwrap_or_default(),
        last_err_html = last_err_html,
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf),
        disabled_attr = if ns.enabled { "" } else { " disabled" }
    );

    // Sync-Lock Card
    if !state.config.lock.enabled {
        body.push_str(r#"<div class="card"><h2>Sync-Lock Service</h2><span class="badge warn">Disabled</span><p class="muted">Enable <code>[lock] enabled = true</code> in <code>config.toml</code> to act as a Launch Blind Collision Lock node.</p></div>"#);
        return;
    }

    match state.db.get_lock_info_json(&state.config, now) {
        Ok(info) => {
            let lock_pub = info.get("lock_pub").and_then(|v| v.as_str()).unwrap_or("");
            let inode_warn = info
                .get("inode_warning")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let selftest_val = info.get("selftest");
            let selftest_ok = selftest_val
                .and_then(|s| s.get("all_passed"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let selftest_ts = selftest_val
                .and_then(|s| s.get("checked_at"))
                .and_then(|v| v.as_u64());
            let expected_write_url = format!(
                "{}/sync.php",
                state.config.server.public_base_url.trim_end_matches('/')
            );
            let expected_read_url = state.config.read_url();
            let del_obj = info.get("delegation").filter(|d| !d.is_null());
            let del_write = del_obj
                .and_then(|d| d.get("write_url"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let del_tuple = del_obj.map(|d| {
                (
                    d.get("admin_pub").and_then(|v| v.as_str()).unwrap_or(""),
                    d.get("lock_pub").and_then(|v| v.as_str()).unwrap_or(""),
                    del_write,
                    d.get("read_url").and_then(|v| v.as_str()).unwrap_or(""),
                )
            });
            let (delegation_badge, delegation_txt, delegation_warning_html) =
                match crate::admin_cli::evaluate_delegation_health(
                    &state.config.server.admin_pubkey,
                    lock_pub,
                    &expected_write_url,
                    &expected_read_url,
                    del_tuple,
                ) {
                    crate::admin_cli::DelegationHealth::AdminPubkeyMissing if del_obj.is_some() => {
                        (
                            r#"<span class="badge warn">admin_pubkey missing</span>"#,
                            format!("Delegated to <code>{}</code>", escape_html(del_write)),
                            format!(
                                r#"<div class="alert warn"><strong>Operator key missing:</strong> <code>server.admin_pubkey</code> is empty in <code>config.toml</code>. Clients reject online voucher protection as unverified. Run <code>human-money-postbox admin-keygen --out-key admin.key</code>, add <code>admin_pubkey</code> to <code>config.toml</code>, restart, then run <code>human-money-postbox activate-lock --url {} --sk-file admin.key</code>.</div>"#,
                                escape_html(&expected_write_url)
                            ),
                        )
                    }
                    crate::admin_cli::DelegationHealth::AdminPubkeyMissing => (
                        r#"<span class="badge warn">Delegation missing</span>"#,
                        "Not delegated (<code>server.admin_pubkey</code> is empty)".to_string(),
                        format!(
                            r#"<div class="alert warn"><strong>Online voucher protection not yet activated:</strong> <code>server.admin_pubkey</code> is empty and <code>lock.delegation</code> is missing. Clients reject online protection as unverified.<br>1. Run locally: <code>human-money-postbox admin-keygen --out-key admin.key</code><br>2. Set <code>admin_pubkey</code> under <code>[server]</code> in <code>config.toml</code> and restart.<br>3. Run: <code>human-money-postbox activate-lock --url {} --sk-file admin.key</code></div>"#,
                            escape_html(&expected_write_url)
                        ),
                    ),
                    crate::admin_cli::DelegationHealth::Missing => (
                        r#"<span class="badge warn">Delegation missing</span>"#,
                        "Not delegated".to_string(),
                        format!(
                            r#"<div class="alert warn"><strong>Online voucher protection not yet activated:</strong> <code>lock.delegation</code> is missing. Clients will show this postbox as unverified for online vouchers.<br>Run: <code>human-money-postbox activate-lock --url {} --sk-file admin.key</code> (or pair via Human Money App &rarr; Settings &rarr; Own Postbox).</div>"#,
                            escape_html(&expected_write_url)
                        ),
                    ),
                    crate::admin_cli::DelegationHealth::KeyMismatch => (
                        r#"<span class="badge warn">Delegation key mismatch</span>"#,
                        format!(
                            "Delegated to <code>{}</code> (stale key)",
                            escape_html(del_write)
                        ),
                        format!(
                            r#"<div class="alert warn"><strong>Delegation key mismatch:</strong> Saved delegation keys do not match current <code>server.admin_pubkey</code> or <code>lock_pub</code>. Clients reject online voucher protection as unverified until updated:<br><code>human-money-postbox activate-lock --url {} --sk-file admin.key</code></div>"#,
                            escape_html(&expected_write_url)
                        ),
                    ),
                    crate::admin_cli::DelegationHealth::UrlMismatch => (
                        r#"<span class="badge warn">Delegation URL mismatch</span>"#,
                        format!(
                            "Delegated to <code>{}</code> (expected <code>{}</code>)",
                            escape_html(del_write),
                            escape_html(&expected_write_url)
                        ),
                        format!(
                            r#"<div class="alert warn"><strong>Delegation URL mismatch:</strong> Saved delegation URLs do not match current <code>public_base_url</code> / <code>read_url</code>. Clients reject online voucher protection as unverified until updated:<br><code>human-money-postbox activate-lock --url {} --sk-file admin.key</code></div>"#,
                            escape_html(&expected_write_url)
                        ),
                    ),
                    crate::admin_cli::DelegationHealth::Ok => (
                        r#"<span class="badge ok">Delegated</span>"#,
                        format!("Delegated to <code>{}</code>", escape_html(del_write)),
                        String::new(),
                    ),
                };
            let inode_pct = pct(snapshot.lock_used_inodes, snapshot.lock_max_inodes);
            let bucket_pct = pct(snapshot.lock_used_buckets, snapshot.lock_max_buckets);
            let frozen_badge = if snapshot.lock_frozen_buckets > 0 {
                format!(
                    r#"<span class="badge err">Self-Frozen: {}</span>"#,
                    snapshot.lock_frozen_buckets
                )
            } else {
                r#"<span class="badge ok">Self-Frozen: 0</span>"#.to_string()
            };
            let selftest_details = render_selftest_details(selftest_val);

            let _ = write!(
                body,
                r#"<div class="card">
                <h2>Sync-Lock Service <span class="badge ok">Enabled</span> {delegation_badge} <span class="badge {st_cls}">Selftest: {st_lbl}</span> {frozen_badge}</h2>
                {delegation_warning_html}
                <p class="muted">{st_ts}</p>
                <p><strong>Lock Pubkey:</strong> <code title="{lock_pub}">{lock_pub}</code> <button type="button" class="secondary sm" data-copy="{lock_pub}">Copy</button></p>
                <p><strong>Delegation:</strong> {delegation}</p>
                <div class="row">
                  <div>
                    <p><strong>Lock Inodes:</strong> {u_inodes} / {m_inodes} ({inode_pct}%)</p>
                    <div class="progress {inode_warn_cls}"><span style="width:{inode_pct}%"></span></div>
                  </div>
                  <div>
                    <p><strong>Lock Buckets:</strong> {u_buckets} / {m_buckets} ({bucket_pct}%)</p>
                    <div class="progress"><span style="width:{bucket_pct}%"></span></div>
                  </div>
                </div>
                {selftest_details}
                <p class="muted">PoW base bits: <code>{pow_base}</code> | Public PoW tickets: <code>{pow_tickets}</code> ({ticket_bits} bits)</p>
                <div style="display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.75rem;">
                  <form method="post" action="{admin_base}/lock/selftest" style="display:inline;">
                    <input type="hidden" name="csrf" value="{csrf}">
                    <button type="submit" class="secondary sm">Run Selftest Now</button>
                  </form>
                  <form method="post" action="{admin_base}/lock/gc" style="display:inline;">
                    <input type="hidden" name="csrf" value="{csrf}">
                    <button type="submit" class="secondary sm">Run Lock GC Now</button>
                  </form>
                </div>
                </div>"#,
                st_cls = if selftest_ok { "ok" } else { "err" },
                st_lbl = if selftest_ok { "PASS" } else { "FAIL" },
                delegation_badge = delegation_badge,
                delegation_warning_html = delegation_warning_html,
                frozen_badge = frozen_badge,
                st_ts = selftest_ts
                    .map(|ts| format!("Last selftest: {}", escape_html(&format_utc_timestamp(ts))))
                    .unwrap_or_default(),
                lock_pub = escape_html(lock_pub),
                delegation = delegation_txt,
                u_inodes = snapshot.lock_used_inodes,
                m_inodes = snapshot.lock_max_inodes,
                inode_pct = inode_pct,
                inode_warn_cls = if inode_warn { "warn" } else { "" },
                u_buckets = snapshot.lock_used_buckets,
                m_buckets = snapshot.lock_max_buckets,
                bucket_pct = bucket_pct,
                selftest_details = selftest_details,
                pow_base = state.config.lock.pow_base_bits,
                pow_tickets = if state.config.lock.allow_pow_tickets {
                    "on"
                } else {
                    "off"
                },
                ticket_bits = state.config.lock.ticket_pow_bits,
                admin_base = escape_html(admin_base),
                csrf = escape_html(csrf)
            );
        }
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">Failed to load Sync-Lock info: {}</div>"#,
                escape_html(&sanitize_db_err_for_ui(&e))
            );
        }
    }
}
