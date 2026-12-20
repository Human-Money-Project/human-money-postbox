use std::fmt::Write as _;

use crate::admin_ui_help::{help_icon, t, tip_attr};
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

fn channel_explanation(ch: &str, is_de: bool) -> &'static str {
    match ch {
        "card" => t(
            is_de,
            "Verschlüsselte Kontaktkarten, Profilinformationen und öffentliche Angebote.",
            "Encrypted contact cards, profile details, and public offers.",
        ),
        "card_delta" => t(
            is_de,
            "Kleine Differenz-Updates für Kontaktkarten.",
            "Small incremental updates for contact cards.",
        ),
        "wot" => t(
            is_de,
            "Verschlüsselte Vertrauensbewertungen für das Web of Trust.",
            "Encrypted trust ratings for the Web of Trust.",
        ),
        "backup" => t(
            is_de,
            "Ende-zu-Ende-verschlüsselte Wallet-Sicherungen.",
            "End-to-end encrypted wallet backups.",
        ),
        "backup_delta" => t(
            is_de,
            "Kleine Differenz-Updates für Wallet-Sicherungen.",
            "Small incremental updates for wallet backups.",
        ),
        "post" => t(
            is_de,
            "Ticket-geschützter, verschlüsselter Nachrichten-Posteingang.",
            "Ticket-authenticated encrypted inbox messages.",
        ),
        "media" => t(
            is_de,
            "Verschlüsselte Profilbilder und Anhänge.",
            "Encrypted profile images and attachments.",
        ),
        "seal" => t(
            is_de,
            "Vertrauenssiegel für das Web of Trust.",
            "Trust seals for the Web of Trust.",
        ),
        _ => t(
            is_de,
            "Verschlüsselter Zero-Knowledge-Kanal (Inhalt für den Server unlesbar).",
            "Encrypted zero-knowledge channel (unreadable to this server).",
        ),
    }
}

fn selftest_check_explanation(key: &str, is_de: bool) -> &'static str {
    match key {
        "sha3_256" => t(
            is_de,
            "Prüft die eingebaute SHA3-256-Hashfunktion anhand eines festen Referenzwerts (FIPS-202-Selbsttest).",
            "Verifies the built-in SHA3-256 hash function against a known reference digest (FIPS-202 KAT).",
        ),
        "fsync" => t(
            is_de,
            "Prüft, dass Sperrdaten dauerhaft auf die Festplatte geschrieben werden (Schutz bei Stromausfall).",
            "Checks that lock state is durably flushed to disk (crash/power-loss durability).",
        ),
        "storage_writable" => t(
            is_de,
            "Schreibprobe in die Datenbank (redb), um sicherzustellen, dass neue Sperren gespeichert werden können.",
            "Write probe on the redb database confirming new locks can be persisted.",
        ),
        "inode_budget" => t(
            is_de,
            "Prüft, ob noch freie Kapazität für weitere Sperreinträge (Inode-Budget > 0) vorhanden ist.",
            "Checks that remaining capacity exists for new lock entries (inode budget > 0).",
        ),
        "ext_sodium" => t(
            is_de,
            "Reine PHP-Prüfung auf die Krypto-Erweiterung ext-sodium. Bei der Rust-Version ist „not_applicable“ normal.",
            "PHP-only check for the ext-sodium crypto extension. On the Rust daemon, not_applicable is normal.",
        ),
        "atomic_link_eexist" => t(
            is_de,
            "Reine PHP-Prüfung auf atomares Dateisystem-Write-Once (link()). Rust nutzt atomare redb-Transaktionen — „not_applicable“ ist normal.",
            "PHP-only filesystem write-once check (link()). Rust uses atomic redb transactions — not_applicable is normal.",
        ),
        "ignore_user_abort" => t(
            is_de,
            "Reine PHP-Prüfung gegen Abbruch durch getrennte Client-Verbindungen. Bei Rust ist „not_applicable“ normal.",
            "PHP-only guard against disconnected clients aborting a write. On Rust, not_applicable is normal.",
        ),
        "fastcgi_finish_request" => t(
            is_de,
            "Reine PHP-FPM-Prüfung für schnelle Antworten nach dem Sperrschreibvorgang. Bei Rust ist „not_applicable“ normal.",
            "PHP-FPM check for flushing responses early after lock writes. On Rust, not_applicable is normal.",
        ),
        _ => t(
            is_de,
            "Interner Laufzeittest für den Sync-Lock-Dienst.",
            "Internal runtime health check for the Sync-Lock service.",
        ),
    }
}

fn render_selftest_details(selftest: Option<&serde_json::Value>, is_de: bool) -> String {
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
        let badge_tip = if val == "not_applicable" {
            tip_attr(
                is_de,
                "Diese Prüfung betrifft nur die PHP-Version und ist beim Rust-Server absichtlich nicht zutreffend.",
                "This check only applies to the PHP runtime and is intentionally not applicable on the Rust daemon.",
            )
        } else {
            String::new()
        };
        let _ = write!(
            rows,
            r#"<tr><td><code>{key}</code> {h}</td><td><span class="badge {badge}"{badge_tip}>{val}</span></td></tr>"#,
            key = escape_html(k),
            h = help_icon(
                is_de,
                selftest_check_explanation(k, true),
                selftest_check_explanation(k, false)
            ),
            badge = badge,
            badge_tip = badge_tip,
            val = escape_html(val)
        );
    }
    let summary_lbl = t(
        is_de,
        "Selbsttest-Details anzeigen",
        "Selftest check details",
    );
    let col_check = t(is_de, "Prüfung", "Check");
    let col_res = t(is_de, "Ergebnis", "Result");
    format!(
        r#"<details style="margin:.6rem 0;"><summary class="muted" style="cursor:pointer;">{summary_lbl} (free_inodes: {free_inodes})</summary><div class="table-wrap" style="margin-top:.4rem;"><table><thead><tr><th>{col_check}</th><th>{col_res}</th></tr></thead><tbody>{rows}</tbody></table></div></details>"#,
    )
}

fn render_lock_bootstrap_box(
    cfg: &crate::config::Config,
    admin_base: &str,
    csrf: &str,
    lock_pub: &str,
    expected_write_url: &str,
    now: u64,
    is_de: bool,
) -> String {
    let cli_fallback = if is_de {
        format!(
            r#"<details id="lockBootstrapCliFallback" style="margin-top:.85rem;"><summary class="muted" style="cursor:pointer;">Alternative: Einrichtung per SSH / CLI (für <code>config.toml</code> oder ältere Browser)</summary><p class="muted" style="margin:.5rem 0;">Falls dein Browser kein Ed25519-WebCrypto unterstützt oder du den öffentlichen Schlüssel lieber direkt in <code>config.toml</code> hinterlegen möchtest:</p><p style="margin:.35rem 0;">1. Auf deinem eigenen Rechner: <code>human-money-postbox admin-keygen --out-key admin.key</code><br>2. Gedruckten <code>admin_pubkey</code> unter <code>[server]</code> in <code>config.toml</code> eintragen und Server neu starten.<br>3. Aktivieren: <code>human-money-postbox activate-lock --url {} --sk-file admin.key</code></p></details>"#,
            escape_html(expected_write_url)
        )
    } else {
        format!(
            r#"<details id="lockBootstrapCliFallback" style="margin-top:.85rem;"><summary class="muted" style="cursor:pointer;">Alternative: Setup via SSH / CLI (for <code>config.toml</code> or older browsers)</summary><p class="muted" style="margin:.5rem 0;">If your browser does not support WebCrypto Ed25519 or you prefer storing the public key directly in <code>config.toml</code>:</p><p style="margin:.35rem 0;">1. On your own computer: <code>human-money-postbox admin-keygen --out-key admin.key</code><br>2. Put the printed <code>admin_pubkey</code> under <code>[server]</code> in <code>config.toml</code> and restart.<br>3. Activate: <code>human-money-postbox activate-lock --url {} --sk-file admin.key</code></p></details>"#,
            escape_html(expected_write_url)
        )
    };

    let (canonical_write, clean_read) = match crate::locks::validate_bootstrap_public_urls(cfg) {
        Ok(urls) => urls,
        Err(reason) => {
            return if is_de {
                format!(
                    r#"<div class="alert warn"><strong>Online-Gutscheinschutz noch nicht aktiviert:</strong> Bevor du den Betreiber-Schlüssel hier einrichten kannst, muss zuerst die echte öffentliche Server-Adresse (<code>server.public_base_url</code>) in <code>config.toml</code> eingetragen und der Server neu gestartet werden.<br><span class="muted">Grund: {}</span>{cli_fallback}</div>"#,
                    escape_html(&reason)
                )
            } else {
                format!(
                    r#"<div class="alert warn"><strong>Online voucher protection not yet activated:</strong> Before setting up the operator key here, set your real public server URL (<code>server.public_base_url</code>) in <code>config.toml</code> and restart the server.<br><span class="muted">Reason: {}</span>{cli_fallback}</div>"#,
                    escape_html(&reason)
                )
            };
        }
    };

    let host = url::Url::parse(&canonical_write)
        .ok()
        .and_then(|u| u.host_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "postbox".to_string());
    let h_step1 = help_icon(
        is_de,
        "Erzeugt dein Schlüsselpaar lokal in deinem Browser. Der private Schlüssel wird als Backup-Datei heruntergeladen und niemals an diesen Server gesendet.",
        "Generates your keypair locally in your browser. The private key is downloaded as a backup file and never sent to this server.",
    );
    let h_once = help_icon(
        is_de,
        "Einmalige Einrichtung: Nach dem Aktivieren sind öffentlicher Schlüssel und Vollmacht fest in der Datenbank gespeichert und über dieses Webinterface nicht mehr überschreibbar. Ein späterer Eintrag in der Konfigurationsdatei hat weiterhin Vorrang.",
        "One-time setup: once activated, the public key and signed authorization are saved permanently in the database and cannot be overwritten via this web interface. A later entry in the config file still takes precedence.",
    );

    format!(
        r#"<div id="lockBootstrapBox" class="alert warn" style="padding:1rem 1.1rem;" data-lock-pub="{lock_pub}" data-write-url="{write_url}" data-read-url="{read_url}" data-server-now="{now}" data-host="{host}">
          <p style="margin:0 0 .45rem 0;"><strong>{title}</strong></p>
          <p style="margin:0 0 .5rem 0;">{why_what}</p>
          <details style="margin:0 0 .85rem 0;">
            <summary class="muted" style="cursor:pointer;">{why_browser_summary}</summary>
            <div class="muted" style="margin-top:.45rem;line-height:1.5;">
              <p style="margin:0 0 .4rem 0;">{detail_already}</p>
              <p style="margin:0 0 .4rem 0;">{detail_key_role}</p>
              <p style="margin:0 0 .4rem 0;">{detail_local}</p>
              <p style="margin:0;">{detail_apps}</p>
            </div>
          </details>
          <div style="border-top:1px solid var(--border);padding-top:.75rem;">
            <p style="margin:0 0 .3rem 0;"><strong>{s1_title}</strong> {h_step1}</p>
            <p class="muted" style="margin:0 0 .4rem 0;">{s1_desc}</p>
            <button type="button" id="lockGenKeyBtn" style="margin-top:.2rem;">{btn_gen}</button>
          </div>
          <div id="lockBootstrapKeyPanel" hidden style="margin-top:.85rem;padding:.75rem;border:1px solid var(--border);border-radius:8px;background:#0b1220;">
            <p style="margin:0 0 .35rem 0;"><strong>{pub_lbl}:</strong> <code id="lockBootstrapPubOut"></code></p>
            <p class="muted" style="margin:0 0 .45rem 0;">{backup_tip}</p>
            <button type="button" id="lockRedownloadBtn" class="secondary sm">{btn_redl}</button>
          </div>
          <div id="lockBootstrapMsg" hidden style="margin-top:.75rem;margin-bottom:0;"></div>
          <div style="border-top:1px solid var(--border);margin-top:.85rem;padding-top:.75rem;">
            <p style="margin:0 0 .35rem 0;"><strong>{s2_title}</strong> {h_once}</p>
            <p class="muted" style="margin:0 0 .5rem 0;">{s2_desc}</p>
            <label style="display:flex;align-items:flex-start;gap:.5rem;margin:0 0 .65rem 0;cursor:pointer;font-weight:normal;color:var(--text);">
              <input type="checkbox" id="lockBackupConfirmChk" style="margin-top:.2rem;">
              <span>{chk_lbl}</span>
            </label>
            <form id="lockBootstrapForm" method="post" action="{admin_base}/lock/bootstrap" style="margin:0;">
              <input type="hidden" name="csrf" value="{csrf}">
              <input type="hidden" id="lockDelegationJsonInput" name="delegation_json" value="">
              <button type="submit" id="lockActivateSubmitBtn" disabled style="margin-top:0;">{btn_activate}</button>
            </form>
          </div>
          {cli_fallback}
        </div>"#,
        lock_pub = escape_html(lock_pub),
        write_url = escape_html(&canonical_write),
        read_url = escape_html(&clean_read),
        now = now,
        host = escape_html(&host),
        title = t(
            is_de,
            "Online-Gutscheinschutz einmalig aktivieren (dauert ~30 Sekunden)",
            "Activate online voucher protection once (~30 seconds)",
        ),
        why_what = t(
            is_de,
            "Postfach &amp; Backups laufen bereits mit einem automatischen vorläufigen „Namensschild“. Für <strong>Online-Gutscheine</strong> braucht dein Server zusätzlich eine einmalige, von dir unterschriebene <strong>Vollmacht (Delegation)</strong> für genau diesen Sperr-Schlüssel und genau diese Server-Adresse — der Server sieht dabei weiterhin niemals Beträge, Währungen oder Personen.",
            "Mailbox sync &amp; backups already work using an automatic temporary identifier. For <strong>online vouchers</strong>, your server additionally needs a one-time signed <strong>authorization (delegation)</strong> from you confirming this exact lock key and server address — the server still never sees amounts, currencies, or identities.",
        ),
        why_browser_summary = t(
            is_de,
            "Warum ist das nötig?",
            "Why is this needed?",
        ),
        detail_already = t(
            is_de,
            "<strong>1. Warum laufen Postfach &amp; Backups schon, Online-Gutscheine aber noch nicht?</strong> Für Kontaktkarten, verschlüsselte Backups und Nachrichten genügt ein automatisch erzeugter vorläufiger Ersatz-Schlüssel als eindeutiges „Namensschild“. Online-Gutscheine brauchen zusätzlich eine vom Betreiber unterschriebene Vollmacht (Delegation), die genau diesen Sperr-Schlüssel und genau diese Server-URL bestätigt.",
            "<strong>1. Why do mailbox &amp; backups already work, while online vouchers do not?</strong> Contact cards, encrypted backups, and messages only need an automatically generated temporary key as a unique name tag. Online vouchers additionally need an operator-signed authorization (delegation) confirming this exact lock key and server URL.",
        ),
        detail_key_role = t(
            is_de,
            "<strong>2. Warum sind Betreiber-Schlüssel und Sperr-Schlüssel getrennt — und warum unterschreibt der Server nicht selbst?</strong> Der Sperr-Schlüssel liegt auf dem Server und stempelt im Alltag die Gutschein-Sperren. Der Betreiber-Schlüssel (Hauptschlüssel) gehört nur dir offline (z.&nbsp;B. im Passwort-Manager). Würde der Server seine Vollmacht selbst unterschreiben, gäbe es bei einem Server-Einbruch keine echte Trennung — und du hättest keinen eigenen Hauptschlüssel, um den Server später geordnet umzuziehen oder abzuschalten.",
            "<strong>2. Why are operator key and lock key separate — and why doesn't the server sign itself?</strong> The lock key lives on the server and stamps everyday voucher locks. The operator key (master key) belongs solely to you offline (e.g. in a password manager). If the server signed its own authorization, a server breach would break key separation — and you would have no independent master key to cleanly move or retire the server later.",
        ),
        detail_local = t(
            is_de,
            "<strong>3. Was passiert genau beim Klick — und was ist bei Verlust?</strong> Das Schlüsselpaar wird ausschließlich lokal in deinem Browser erzeugt; der private Schlüssel verlässt dein Gerät niemals und wird nicht an den Server gesendet. Im Alltag brauchst du ihn nicht mehr — er gehört sicher in den Passwort-Manager (nur für späteren Domain-Umzug oder Abschaltung). Nach dem Aktivieren werden öffentlicher Schlüssel und Vollmacht einmalig und nicht überschreibbar in der Datenbank gespeichert (ein späterer Eintrag in der Konfigurationsdatei hat weiterhin Vorrang). Bei Verlust kann der Schlüssel über dieses Webinterface nicht einfach neu vergeben werden — sichere also unbedingt zuerst das Backup!",
            "<strong>3. What happens on click — and what if the key is lost?</strong> The keypair is generated exclusively inside your browser; the private key never leaves your device and is never sent to the server. You will not need it in daily operation — store it safely in a password manager (only for a future domain move or retirement). After activation, the public key and signed authorization are stored once in the database and locked against overwriting (a later entry in the config file still takes precedence). If the private key is lost, it cannot be reset through this web panel — always verify your backup before activating!",
        ),
        detail_apps = t(
            is_de,
            "<strong>4. Was ändert sich für bereits verbundene Apps?</strong> Der bisherige vorläufige Ersatz-Schlüssel wechselt auf deinen neuen echten Betreiber-Schlüssel; der eigentliche Sperr-Schlüssel bleibt unverändert. Neue Nutzer merken nichts. Wer diesen Server vorher schon in der Human-Money-App gespeichert hatte, entfernt ihn dort einmal und fügt ihn neu hinzu. Bestehende Online-Gutscheine sind nicht betroffen, weil vorher noch keine freigegeben werden durften.",
            "<strong>4. What changes for already-connected apps?</strong> The previous temporary key switches to your new real operator key while the server's lock key stays unchanged. New users notice nothing. Anyone who already added this server in the Human Money App beforehand simply removes it once and adds it again. Existing online vouchers are unaffected because none could be authorized before.",
        ),
        s1_title = t(
            is_de,
            "Schritt 1: Betreiber-Schlüssel lokal erzeugen &amp; sichern",
            "Step 1: Generate &amp; back up operator key locally",
        ),
        s1_desc = t(
            is_de,
            "Erzeugt deinen Hauptschlüssel ausschließlich hier im Browser und lädt ihn direkt als Backup-Datei (<code>.key</code>) herunter — ohne Server-Upload und ohne SSH.",
            "Creates your master key exclusively in this browser and downloads it directly as a backup file (<code>.key</code>) — no server upload and no SSH needed.",
        ),
        btn_gen = t(
            is_de,
            "1. Schlüssel erzeugen &amp; Backup herunterladen",
            "1. Generate Key &amp; Download Backup",
        ),
        pub_lbl = t(
            is_de,
            "Dein öffentlicher Betreiber-Schlüssel",
            "Your public operator key",
        ),
        backup_tip = t(
            is_de,
            "Speichere die heruntergeladene <code>.key</code>-Datei sofort sicher im Passwort-Manager oder auf einem USB-Stick. Im Alltag brauchst du sie nicht — nur für einen späteren Umzug oder eine Abschaltung. Bei Verlust kann sie hier nicht neu vergeben werden. Lade sie <strong>niemals</strong> auf diesen Server hoch.",
            "Save the downloaded <code>.key</code> file right away in your password manager or on a USB stick. You won't need it in daily use — only for a future move or retirement. It cannot be reset here if lost. <strong>Never</strong> upload it to this server.",
        ),
        btn_redl = t(
            is_de,
            "Backup-Datei erneut herunterladen",
            "Download backup file again",
        ),
        s2_title = t(
            is_de,
            "Schritt 2: Vollmacht aktivieren (einmalig)",
            "Step 2: Activate authorization (one-time)",
        ),
        s2_desc = if is_de {
            format!(
                "Es werden <strong>nur</strong> dein öffentlicher Schlüssel und die unterschriebene Vollmacht für <code>{}</code> an den Server gesendet — niemals der private Schlüssel. Danach ist diese Einrichtung dauerhaft gesperrt.",
                escape_html(&canonical_write)
            )
        } else {
            format!(
                "<strong>Only</strong> your public key and the signed authorization for <code>{}</code> are sent to this server — never the private key. Afterwards this setup is permanently locked.",
                escape_html(&canonical_write)
            )
        },
        chk_lbl = t(
            is_de,
            "Ich habe die heruntergeladene Schlüssel-Datei sicher auf meinem eigenen Gerät gespeichert.",
            "I have safely saved the downloaded secret key file on my own device.",
        ),
        btn_activate = t(
            is_de,
            "2. Online-Gutscheinschutz jetzt aktivieren",
            "2. Activate Online Voucher Protection Now",
        ),
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf),
        cli_fallback = cli_fallback
    )
}

pub(crate) async fn render_overview_tab(
    state: &AppState,
    admin_base: &str,
    csrf: &str,
    now: u64,
    is_de: bool,
    body: &mut String,
) {
    match state.db.get_revocation() {
        Ok(Some(rev)) => {
            let repl = rev
                .replacement
                .as_ref()
                .map(|r| r.write_url.as_str())
                .unwrap_or(t(is_de, "keine", "none"));
            let _ = write!(
                body,
                r#"<div class="alert warn"><strong>{title}</strong> {repl_lbl} <code>{repl}</code> ({eff_lbl} {eff}, {iss_lbl} {iss}).</div>"#,
                title = t(
                    is_de,
                    "Aktiver Widerrufs-/Umzugshinweis:",
                    "Active Revocation Notice:",
                ),
                repl_lbl = t(is_de, "Ersatz-URL", "Replacement URL"),
                repl = escape_html(repl),
                eff_lbl = t(is_de, "wirksam ab", "effective"),
                eff = escape_html(&format_utc_timestamp(rev.effective_at)),
                iss_lbl = t(is_de, "ausgestellt", "issued"),
                iss = escape_html(&format_utc_timestamp(rev.issued_at))
            );
        }
        Ok(None) => {}
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">{}: {}</div>"#,
                t(
                    is_de,
                    "Widerrufsstatus konnte nicht gelesen werden",
                    "Failed to read revocation state",
                ),
                escape_html(&sanitize_db_err_for_ui(&e))
            );
        }
    }

    if !state.config.mode.enable_public_registration {
        let _ = write!(
            body,
            r#"<div class="alert warn"><strong>{}</strong> {}</div>"#,
            t(is_de, "Nur-Freunde-Modus:", "Friends-Only Mode:"),
            t(
                is_de,
                "<code>enable_public_registration</code> ist <code>false</code>. Registrierte Konten und Einlösecodes gewähren keinen Sync-Zugriff, solange die öffentliche Registrierung deaktiviert ist.",
                "<code>enable_public_registration</code> is <code>false</code>. Registered users &amp; redeem codes will not grant sync access unless public registration is enabled.",
            )
        );
    }
    if state.config.gate_enabled("email") && state.config.email.transport != "smtp" {
        let _ = write!(
            body,
            r#"<div class="alert warn"><strong>{title}</strong> {p1} <code>{transport}</code> {p2}</div>"#,
            title = t(is_de, "E-Mail-Versand Hinweis:", "Mail Transport Notice:"),
            p1 = t(
                is_de,
                "Das <code>email</code>-Registrierungstor ist aktiv, aber <code>email.transport</code> steht auf",
                "<code>email</code> registration gate is active, but <code>email.transport</code> is",
            ),
            transport = escape_html(&state.config.email.transport),
            p2 = t(
                is_de,
                "(E-Mails werden nur ins Protokoll geschrieben und nicht per SMTP zugestellt).",
                "(emails are only logged, not delivered via SMTP).",
            )
        );
    }

    let snapshot = match state.collect_ops_snapshot_async(now).await {
        Ok(s) => s,
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">{}: {}</div>"#,
                t(
                    is_de,
                    "Speicherstatus konnte nicht geladen werden",
                    "Failed to load storage status",
                ),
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
            r#"<div class="alert err"><strong>{title}</strong> {msg}</div>"#,
            title = t(
                is_de,
                "NOTFALL &mdash; Lock-Selbstsperre ausgelöst:",
                "EMERGENCY &mdash; Lock Self-Freeze Detected:",
            ),
            msg = if is_de {
                format!(
                    "{} Sperr-Bereich(e) wurden wegen eines Rückspiel-Widerspruchs (Rollback) automatisch eingefroren. Prüfe sofort Server-Backups/Snapshots und lies <code>OPERATOR_GUIDE.md</code>.",
                    snapshot.lock_frozen_buckets
                )
            } else {
                format!(
                    "{} lock bucket(s) are self-frozen due to a rollback contradiction. Check host backups/snapshots immediately and review <code>OPERATOR_GUIDE.md</code>.",
                    snapshot.lock_frozen_buckets
                )
            }
        );
    }
    if snapshot.lock_selftest_passed == Some(false) {
        let _ = write!(
            body,
            r#"<div class="alert err"><strong>{}</strong> {}</div>"#,
            t(
                is_de,
                "NOTFALL &mdash; Lock-Selbsttest fehlgeschlagen:",
                "EMERGENCY &mdash; Lock Selftest Failed:",
            ),
            t(
                is_de,
                "Eine oder mehrere Sync-Lock-Prüfungen sind fehlgeschlagen. Sieh dir die Details in der Sync-Lock-Karte weiter unten an.",
                "One or more Sync-Lock runtime checks failed. Inspect the details in the Sync-Lock card below.",
            )
        );
    }
    if disk_critical {
        let _ = write!(
            body,
            r#"<div class="alert err"><strong>{title}</strong> {msg}</div>"#,
            title = t(
                is_de,
                "NOTFALL &mdash; Wenig freier Speicherplatz:",
                "EMERGENCY &mdash; Host Disk Space Low:",
            ),
            msg = if is_de {
                format!(
                    "Die Server-Festplatte ist zu {}% belegt ({} frei). Bitte sofort Platz freigeben oder Speicher erweitern.",
                    disk_used_pct.unwrap_or(0),
                    format_bytes(ops.disk_free_bytes.unwrap_or(0))
                )
            } else {
                format!(
                    "Host disk is {}% full ({} free). Free space or expand storage immediately.",
                    disk_used_pct.unwrap_or(0),
                    format_bytes(ops.disk_free_bytes.unwrap_or(0))
                )
            }
        );
    }
    if snapshot.soft_warning {
        let _ = write!(
            body,
            r#"<div class="alert warn"><strong>{title}</strong> {msg}</div>"#,
            title = t(is_de, "Speicher-Vorwarnung:", "Storage Soft Warning:"),
            msg = if is_de {
                format!(
                    "Der genutzte Speicher ({}) hat die Warnschwelle ({}) erreicht oder überschritten.",
                    format_bytes(snapshot.used_bytes),
                    format_bytes(snapshot.soft_limit_bytes)
                )
            } else {
                format!(
                    "Used storage ({}) reached or exceeded soft warning threshold ({}).",
                    format_bytes(snapshot.used_bytes),
                    format_bytes(snapshot.soft_limit_bytes)
                )
            }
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
                t(
                    is_de,
                    "Sicherheits-Update verfügbar",
                    "Security Update Available",
                )
            } else {
                t(is_de, "Update verfügbar", "Update Available")
            };
            let cmd_html = match crate::update::detect_deploy_mode() {
                crate::update::DeployMode::NativeManaged => t(
                    is_de,
                    r#"<p style="margin-top:.4rem;">Update per SSH einspielen (geprüfte Signatur + Konfigurations-Test + automatisches Rollback): <code>sudo human-money-postbox-update</code></p>"#,
                    r#"<p style="margin-top:.4rem;">Update via SSH (verified signature + config pre-flight + auto-rollback): <code>sudo human-money-postbox-update</code></p>"#,
                ),
                crate::update::DeployMode::Docker => t(
                    is_de,
                    r#"<p style="margin-top:.4rem;">Update per SSH einspielen (geprüfter Docker-Digest): <code>sudo human-money-postbox-update</code> <span class="muted">(manueller Compose-Fallback: <code>docker compose pull &amp;&amp; docker compose up -d</code>)</span></p>"#,
                    r#"<p style="margin-top:.4rem;">Update via SSH (verified Docker digest): <code>sudo human-money-postbox-update</code> <span class="muted">(manual Compose fallback: <code>docker compose pull &amp;&amp; docker compose up -d</code>)</span></p>"#,
                ),
                crate::update::DeployMode::Manual => t(
                    is_de,
                    r#"<p style="margin-top:.4rem;">Manuelle Installation erkannt &mdash; Datei über den Release-Link laden und mit <code>human-money-postbox verify-release</code> prüfen.</p>"#,
                    r#"<p style="margin-top:.4rem;">Manual installation detected &mdash; download from the release link and verify with <code>human-money-postbox verify-release</code>.</p>"#,
                ),
            };
            let note = if is_de {
                if latest.notes_de.is_empty() {
                    latest.notes_en.as_str()
                } else {
                    latest.notes_de.as_str()
                }
            } else if latest.notes_en.is_empty() {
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
                    r#" &mdash; <a href="{url}" target="_blank" rel="noopener noreferrer">{lbl}</a>"#,
                    url = safe_rel,
                    lbl = t(is_de, "Versionshinweise", "Release notes")
                )
            };
            let _ = write!(
                body,
                r#"<div class="alert {cls}"><strong>{title}: v{ver}</strong> ({inst_lbl}: v{cur}){rel_link}<br><span class="muted">{note}</span>{cmd_html}</div>"#,
                cls = alert_cls,
                title = title,
                ver = escape_html(&latest.version),
                inst_lbl = t(is_de, "installiert", "installed"),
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

    let db_help = help_icon(
        is_de,
        "Die Datenbankdatei (redb) auf der Festplatte kann größer sein als die logischen Nutzdaten, weil sie Platz für schnelle Indizes und gelöschte Seiten vorhält.",
        "The redb database file on disk can be larger than logical payload bytes because it keeps internal indexes and reusable free pages.",
    );
    let db_size_line = ops
        .db_file_bytes
        .map(|b| {
            format!(
                "<strong>{}:</strong> {} {}",
                t(is_de, "DB-Datei auf Festplatte", "DB File on Disk"),
                format_bytes(b),
                db_help
            )
        })
        .unwrap_or_else(|| {
            format!(
                r#"<strong>{}:</strong> <span class="muted">{}</span> {}"#,
                t(is_de, "DB-Datei auf Festplatte", "DB File on Disk"),
                t(is_de, "nicht verfügbar", "unavailable"),
                db_help
            )
        });
    let disk_bar_html = match (ops.disk_free_bytes, ops.disk_total_bytes, disk_used_pct) {
        (Some(free), Some(total), Some(dp)) => format!(
            r#"<p><strong>{lbl}:</strong> {used} / {total} ({dp}% &mdash; {free} {free_lbl})</p><div class="progress {cls}"><span style="width:{dp}%"></span></div>"#,
            lbl = t(is_de, "Server-Festplatte belegt", "Host Disk Used"),
            used = format_bytes(total.saturating_sub(free)),
            total = format_bytes(total),
            dp = dp,
            free = format_bytes(free),
            free_lbl = t(is_de, "frei", "free"),
            cls = if disk_critical { "warn" } else { "" }
        ),
        _ => String::new(),
    };

    let mut ch_rows = String::new();
    for (ch, cnt) in &snapshot.channel_counts {
        let b = snapshot.channel_bytes.get(ch).copied().unwrap_or(0);
        let exp_de = channel_explanation(ch, true);
        let exp_en = channel_explanation(ch, false);
        let _ = write!(
            ch_rows,
            r#"<tr><td><code>{ch}</code> {h}</td><td>{cnt}</td><td>{bytes}</td></tr>"#,
            ch = escape_html(ch),
            h = help_icon(is_de, exp_de, exp_en),
            cnt = cnt,
            bytes = format_bytes(b)
        );
    }
    if ch_rows.is_empty() {
        let _ = write!(
            ch_rows,
            r#"<tr><td colspan="3" class="muted">{}</td></tr>"#,
            t(
                is_de,
                "Noch keine gespeicherten Elemente.",
                "No stored items yet.",
            )
        );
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
        t(is_de, "unbegrenzt", "unlimited").to_string()
    } else {
        ops.users.max_free_users.to_string()
    };
    let gates = if state.config.mode.registration_gates.is_empty() {
        t(is_de, "keine", "none").to_string()
    } else {
        state
            .config
            .mode
            .registration_gates
            .iter()
            .map(|g| {
                if g == "email" {
                    format!(
                        "email (max {}/{})",
                        state.config.email.max_accounts_per_email,
                        t(is_de, "Adresse", "addr")
                    )
                } else {
                    g.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };

    let h_logical = help_icon(
        is_de,
        "Summe der verschlüsselten Nutzdaten aller Nutzer (ohne Datenbank-Overhead).",
        "Sum of encrypted payload bytes across all users (excluding database overhead).",
    );
    let h_freepool = help_icon(
        is_de,
        "Gemeinsamer Speicherpuffer für kostenlose Konten. Getrennt von bezahlten oder manuell zugewiesenen Profilen.",
        "Shared storage pool reserved for free accounts, separate from paid or custom profiles.",
    );
    let h_media = help_icon(
        is_de,
        "Separates Limit für Ende-zu-Ende-verschlüsselte Profilbilder und Anhänge.",
        "Dedicated quota for end-to-end encrypted profile pictures and attachments.",
    );
    let h_friends = help_icon(
        is_de,
        "Konten, die direkt aus der eigenen Human Money App als Freunde freigeschaltet wurden (Verwaltung über die App, nicht hier).",
        "Accounts authorized directly as friends from the operator's Human Money App (managed in the app, not here).",
    );
    let h_reg = help_icon(
        is_de,
        "Konten, die sich selbst über /register oder per Einlösecode registriert bzw. vom Admin angelegt wurden.",
        "Accounts registered via /register, redeem codes, or created manually by the admin.",
    );
    let h_status = help_icon(
        is_de,
        "Aktiv: normaler Sync-Zugriff.\nKulanzfrist (grace): Zeitlich begrenztes Profil abgelaufen — Übergangsfrist vor Rückfall auf das Gratis-Profil.\nGesperrt (suspended): Zugriff manuell blockiert, gespeicherte Daten bleiben erhalten und jederzeit wieder freischaltbar.",
        "Active: normal sync access.\nGrace: paid/time-limited profile expired — temporary grace window before automatic downgrade to free.\nSuspended: access manually blocked; stored data is preserved and can be re-enabled anytime.",
    );
    let h_gates = help_icon(
        is_de,
        "Aktive Zugangstore auf /register:\n• email = E-Mail-Bestätigung (nur Spamschutz)\n• code = Einlösecode erforderlich\n• pow = kurze Browser-Rechenaufgabe\n• open = direkt ohne Hürde",
        "Enabled onboarding gates on /register:\n• email = email confirmation (spam protection only)\n• code = redeem code required\n• pow = short browser Proof-of-Work\n• open = open signup without checks",
    );
    let h_channels = help_icon(
        is_de,
        "Übersicht pro Zero-Knowledge-Kanal. Der Server sieht nur Größen und Mengen — niemals Inhalte, Beträge oder Kontakte.",
        "Breakdown per zero-knowledge channel. This server only sees sizes and counts — never contents, amounts, or contacts.",
    );
    let overrides_tip = tip_attr(
        is_de,
        "Einige Werte aus config.toml werden zur Laufzeit durch Einstellungen aus der Admin-App überschrieben (PUT ?admin_config).",
        "Some config.toml values are currently overridden at runtime by settings pushed from the Admin App (PUT ?admin_config).",
    );

    let _ = write!(
        body,
        r#"<div class="card">
        <h2>{heading}</h2>
        <div class="row">
          <div>
            <p><strong>{lbl_logical}:</strong> {used} / {max} ({total_pct}%) {h_logical}</p>
            <div class="progress {warn_cls}"><span style="width:{total_pct}%"></span></div>
            <p><strong>{lbl_free}:</strong> {free_used} / {free_max} ({free_pct}%) {h_freepool}</p>
            <div class="progress"><span style="width:{free_pct}%"></span></div>
            <p><strong>{lbl_media}:</strong> {media_used} / {media_max} ({media_pct}%) {h_media}</p>
            <div class="progress"><span style="width:{media_pct}%"></span></div>
            {disk_bar_html}
            <p class="muted">{db_size_line} &bull; {lbl_items}: {slots}</p>
          </div>
          <div>
            <p><strong>{lbl_friends}:</strong> {friends} / {max_friends} (max {user_cap}/{lbl_user}) {h_friends}</p>
            <p><strong>{lbl_reg}:</strong> {reg_cnt} ({lbl_free_u}: {free_users} / {free_users_cap}) {h_reg}</p>
            <p><strong>{lbl_status}:</strong> {st_act_lbl} {st_act} &bull; {st_grc_lbl} {st_grc} &bull; {st_sus_lbl} {st_sus} {h_status}</p>
            <p>{profile_badges}</p>
            <p><strong>{lbl_gates}:</strong> <code>{gates}</code> {h_gates} | <strong>Admin App:</strong> {admin_app}</p>
            <p class="muted">{lbl_proto} v{proto} | Server v{sver} ({rt}){overrides_badge}</p>
          </div>
        </div>
        <div class="table-wrap" style="margin-top:.75rem;">
          <table><thead><tr><th>{col_ch} {h_channels}</th><th>{col_items}</th><th>{col_bytes}</th></tr></thead><tbody>{ch_rows}</tbody></table>
        </div>
        </div>"#,
        heading = t(
            is_de,
            "Speicher &amp; Server-Übersicht",
            "Storage &amp; Server Overview"
        ),
        lbl_logical = t(is_de, "Logischer Speicher", "Logical Storage"),
        lbl_free = t(is_de, "Free-Pool (Gratis)", "Free Pool"),
        lbl_media = t(is_de, "Medien-Kanal", "Media Channel"),
        lbl_items = t(
            is_de,
            "Gespeicherte Elemente (Slots + Medien)",
            "Stored items (slots + media)"
        ),
        lbl_friends = t(is_de, "Admin-App-Freunde", "Admin App Friends"),
        lbl_user = t(is_de, "Nutzer", "user"),
        lbl_reg = t(is_de, "Registrierte Konten", "Registered Accounts"),
        lbl_free_u = t(is_de, "Gratis", "Free"),
        lbl_status = t(is_de, "Nutzerstatus", "User Status"),
        st_act_lbl = t(is_de, "aktiv", "active"),
        st_grc_lbl = t(is_de, "Kulanzfrist", "grace"),
        st_sus_lbl = t(is_de, "gesperrt", "suspended"),
        lbl_gates = t(is_de, "Zugangstore (Gates)", "Gates"),
        lbl_proto = t(is_de, "Protokoll", "Protocol"),
        col_ch = t(is_de, "Kanal", "Channel"),
        col_items = t(is_de, "Elemente", "Items"),
        col_bytes = t(is_de, "Logische Bytes", "Logical Bytes"),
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
            t(is_de, "aktiviert", "enabled")
        } else {
            t(is_de, "deaktiviert", "disabled")
        },
        proto = snapshot.protocol_version,
        sver = escape_html(&snapshot.server_version),
        rt = escape_html(&snapshot.runtime),
        overrides_badge = if overrides_active {
            format!(
                r#" <span class="badge warn"{tip}>{lbl}</span>"#,
                tip = overrides_tip,
                lbl = t(
                    is_de,
                    "Laufzeit-Überschreibungen (PUT ?admin_config) aktiv",
                    "Runtime PUT ?admin_config overrides active",
                )
            )
        } else {
            String::new()
        },
        ch_rows = ch_rows
    );

    // System, Maintenance & Zero-PII Security Counters Card
    let maint_html = match ops.last_maintenance.as_ref() {
        Some(m) => {
            let badge = if m.ok {
                r#"<span class="badge ok">OK</span>"#
            } else {
                if is_de {
                    r#"<span class="badge err">FEHLER</span>"#
                } else {
                    r#"<span class="badge err">FAILED</span>"#
                }
            };
            let detail = m.error.as_deref().unwrap_or(&m.summary);
            format!(
                "{} {} ({})",
                badge,
                escape_html(&format_utc_timestamp(m.ran_at)),
                escape_html(detail)
            )
        }
        None => format!(
            r#"<span class="muted">{}</span>"#,
            t(
                is_de,
                "Seit dem Start noch kein Lauf aufgezeichnet (läuft stündlich).",
                "No run recorded since startup (runs hourly)",
            )
        ),
    };
    let latest_q = snapshot
        .max_active_lock_quarter
        .and_then(|q| humoco_proto::format_quarter(q).ok())
        .unwrap_or_else(|| t(is_de, "keins", "none").to_string());
    let update_status_html = if !state.config.updates.enabled {
        format!(
            r#"<span class="badge warn">{}</span> <span class="muted">(<code>[updates] enabled = false</code>)</span>"#,
            t(is_de, "Deaktiviert", "Disabled")
        )
    } else if update_state.last_checked_at > 0 {
        let checked_ts = escape_html(&format_utc_timestamp(update_state.last_checked_at));
        if let Some(err) = update_state.last_error.as_deref() {
            format!(
                r#"<span class="badge warn">{lbl}</span> {checked_ts} <span class="muted">({err})</span>"#,
                lbl = t(is_de, "Prüfung fehlgeschlagen", "Check failed"),
                err = escape_html(err)
            )
        } else if let Some(latest) = update_state.latest.as_ref() {
            if crate::update::compare_semver(current_version, &latest.version)
                == Ok(std::cmp::Ordering::Less)
            {
                format!(
                    r#"<span class="badge {cls}">v{ver} {avail}</span> ({chk_lbl} {checked_ts})"#,
                    cls = if latest.security { "err" } else { "info" },
                    ver = escape_html(&latest.version),
                    avail = t(is_de, "verfügbar", "available"),
                    chk_lbl = t(is_de, "geprüft", "checked"),
                )
            } else {
                format!(
                    r#"<span class="badge ok">{lbl}</span> v{ver} ({chk_lbl} {checked_ts})"#,
                    lbl = t(is_de, "Aktuell", "Up to date"),
                    ver = escape_html(current_version),
                    chk_lbl = t(is_de, "geprüft", "checked"),
                )
            }
        } else {
            format!(
                r#"<span class="muted">{} {checked_ts}</span>"#,
                t(is_de, "geprüft", "checked")
            )
        }
    } else {
        format!(
            r#"<span class="muted">{}</span>"#,
            t(
                is_de,
                "Noch keine Prüfung gespeichert (prüft alle 24 Std.).",
                "No check recorded yet (checks every 24h)",
            )
        )
    };
    let check_updates_tip = tip_attr(
        is_de,
        "Liest nur das offline-signierte Release-Manifest aus dem Netz. Installiert nichts und startet den Server niemals neu. Abkühlzeit zwischen manuellen Prüfungen: ca. 60 Sekunden.",
        "Only fetches and verifies the offline-signed release manifest. Never installs anything or restarts the server. Manual check cooldown applies.",
    );
    let check_updates_form = if state.config.updates.enabled {
        format!(
            r#"<form method="post" action="{admin_base}/updates/check" style="display:inline-block;margin-left:.4rem;">
              <input type="hidden" name="csrf" value="{csrf}">
              <button type="submit" class="secondary sm"{tip}>{lbl}</button>
            </form>"#,
            admin_base = escape_html(admin_base),
            csrf = escape_html(csrf),
            tip = check_updates_tip,
            lbl = t(is_de, "Nach Updates suchen", "Check for Updates")
        )
    } else {
        String::new()
    };
    let h_maint = help_icon(
        is_de,
        "Räumt stündlich abgelaufene Login-/Action-Tokens, überfällige Abo-Downgrades, inaktive Gratis-Konten, alte Einlösecodes und abgelaufene Lock-Bereiche auf. Wenn nichts zu tun ist, wird nichts auf die Festplatte geschrieben.",
        "Hourly cleanup of expired nonces/tokens, overdue downgrades, inactive free accounts, old redeem codes, and retention-expired lock buckets. Skips disk writes when nothing changed.",
    );
    let h_updates = help_icon(
        is_de,
        "Passive Update-Prüfung gegen ein offline-signiertes Release-Manifest (kein Auto-Update). Zum tatsächlichen Aktualisieren wird der angezeigte SSH-Befehl ausgeführt.",
        "Passive check against an offline-signed release manifest (no auto-update). Installing an update always requires running the SSH command shown in the banner.",
    );
    let maint_btn_tip = tip_attr(
        is_de,
        "Führt die Wartung sofort aus. Sicher und jederzeit klickbar — aktive Daten und gültige Gutscheine bleiben unangetastet.",
        "Runs maintenance immediately. Safe anytime — active user data and valid locks remain untouched.",
    );
    let _ = write!(
        body,
        r#"<div class="card">
        <h2>{heading}</h2>
        <div class="row">
          <div>
            <p><strong>{lbl_uptime}:</strong> {uptime}</p>
            <p><strong>{lbl_maint}:</strong> {maint_html} {h_maint}</p>
            <p><strong>{lbl_updates}:</strong> {update_status_html} {h_updates}</p>
            <div style="margin-top:.5rem;">
              <form method="post" action="{admin_base}/maintenance/run" style="display:inline-block;">
                <input type="hidden" name="csrf" value="{csrf}">
                <button type="submit" class="secondary sm"{maint_btn_tip}>{btn_maint}</button>
              </form>{check_updates_form}
            </div>
          </div>"#,
        heading = t(
            is_de,
            "System, Wartung &amp; Sicherheitszähler",
            "System, Maintenance &amp; Security Counters",
        ),
        lbl_uptime = t(is_de, "Laufzeit (Uptime)", "Uptime"),
        lbl_maint = t(is_de, "Letzte Wartung", "Last Maintenance"),
        lbl_updates = t(is_de, "Software-Updates", "Software Updates"),
        btn_maint = t(is_de, "Wartung jetzt starten", "Run Maintenance Now"),
        uptime = escape_html(&format_uptime(ops.uptime_secs)),
        maint_html = maint_html,
        update_status_html = update_status_html,
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf),
        check_updates_form = check_updates_form
    );

    let h_counters = help_icon(
        is_de,
        "Reine Anzahlen seit dem letzten Serverstart. Es werden keine IP-Adressen, Namen oder anderen personenbezogenen Daten gespeichert (Zero-PII).",
        "Simple counters since last server restart. No IP addresses, names, or personal data are stored (Zero-PII).",
    );
    let tip_rl = tip_attr(
        is_de,
        "Anfragen, die wegen zu hoher Geschwindigkeit kurz gebremst wurden (HTTP 429). Einzelne Treffer sind normal.",
        "Requests temporarily throttled for sending too fast (HTTP 429). Occasional hits are normal.",
    );
    let tip_auth = tip_attr(
        is_de,
        "Fehlgeschlagene Admin-Anmeldungen. Viele Versuche können auf ein vergessenes Token oder fremde Rate-Versuche hindeuten.",
        "Failed admin login attempts. High spikes may indicate typos or unauthorized guessing attempts.",
    );
    let tip_mail = tip_attr(
        is_de,
        "Fehlgeschlagene E-Mail- oder Webhook-Zustellungen (z. B. SMTP-Passwort oder Zielserver nicht erreichbar).",
        "Failed email or webhook deliveries (e.g. SMTP credentials or target endpoint unreachable).",
    );
    let tip_conf = tip_attr(
        is_de,
        "Doppelte bzw. widersprüchliche Lock-Anfragen, die der Server abgewiesen hat (HTTP 409). Zeigt, dass der Schutz arbeitet.",
        "Conflicting double-spend lock requests rejected by this server (HTTP 409). Shows protection is working.",
    );
    let h_sunset = help_icon(
        is_de,
        "Spätestes Kalenderquartal, bis zu dem aktuell aktive Gutscheine auf diese Sperrliste angewiesen sind. Wichtig bei geplantem Server-Umzug oder geordneter Abschaltung (Sunset).",
        "Furthest calendar quarter until which currently active vouchers rely on this server's blind lock. Needed when planning a host relocation or orderly shutdown (sunset).",
    );

    let tip_reg_lim = tip_attr(
        is_de,
        "Abgelehnte Neuregistrierungen wegen erreichtem Tageslimit pro Netzwerk-Bereich (HTTP 429 daily_registration_limit).",
        "Rejected new registrations due to the daily per-subnet registration limit (HTTP 429 daily_registration_limit).",
    );
    let tip_blocked_sub = tip_attr(
        is_de,
        "Anzahl der Netzwerk-Bereiche (/24 bzw. /48), die heute ihr Tages-Registrierungslimit ausgeschöpft haben.",
        "Number of subnets (/24 or /48) that have reached their daily registration limit today.",
    );
    let blocked_cls = if ops.blocked_registration_subnets_today > 0 {
        "warn"
    } else {
        "info"
    };

    let _ = write!(
        body,
        r#"
          <div>
            <p><strong>{lbl_cnt}</strong> {h_counters}</p>
            <p>
              <span class="badge info"{tip_rl}>{lbl_rl}: {c_rl}</span>
              <span class="badge info"{tip_reg_lim}>{lbl_reg_lim}: {c_reg_lim}</span>
              <span class="badge {blocked_cls}"{tip_blocked_sub}>{lbl_blocked_sub}: {c_blocked_sub}</span>
              <span class="badge info"{tip_auth}>{lbl_auth}: {c_auth}</span>
              <span class="badge info"{tip_mail}>{lbl_mail}: {c_mail}</span>
              <span class="badge info"{tip_conf}>{lbl_conf}: {c_conf}</span>
            </p>
            <form method="post" action="{admin_base}/ratelimit/reset-registrations" style="margin:8px 0 10px 0">
              <input type="hidden" name="csrf" value="{csrf}">
              <button type="submit" class="secondary sm">{btn_reset_reg}</button>
            </form>
            <p class="muted"><strong>{lbl_sunset}:</strong> <code>{latest_q}</code> {h_sunset}</p>
            <p class="muted">{sunset_note}</p>
          </div>
        </div>
        </div>"#,
        lbl_cnt = t(
            is_de,
            "Zero-PII-Zähler (seit Start):",
            "Zero-PII Counters (since start):",
        ),
        lbl_rl = t(is_de, "429 Tempolimits", "429 Rate Limits"),
        lbl_reg_lim = t(is_de, "Registrierungs-Tageslimits", "Reg Daily Limits"),
        lbl_blocked_sub = t(is_de, "Heute blockierte Netze", "Blocked Subnets Today"),
        btn_reset_reg = t(
            is_de,
            "Tages-Registrierungslimit zurücksetzen",
            "Reset Daily Registration Limit",
        ),
        lbl_auth = t(is_de, "Admin-Fehllogins", "Admin Auth Fails"),
        lbl_mail = t(is_de, "Mail/Webhook-Fehler", "Mail/Webhook Fails"),
        lbl_conf = t(is_de, "Lock-Konflikte", "Lock Conflicts"),
        lbl_sunset = t(
            is_de,
            "Letztes aktives Lock-Quartal (Sunset-Horizont)",
            "Latest Active Lock Quarter (Sunset horizon)",
        ),
        sunset_note = t(
            is_de,
            "Abschaltung &amp; Server-Umzug (<code>PUT ?revoke</code> / <code>PUT ?lock_delegate</code>) werden direkt in der <em>Human Money App</em> signiert, damit dein Betreiber-Schlüssel niemals auf diesem Server liegt.",
            "Sunset &amp; server relocation (<code>PUT ?revoke</code> / <code>PUT ?lock_delegate</code>) are signed from the <em>Human Money App</em> so the operator signing key never resides on this server.",
        ),
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf),
        c_rl = ops.rate_limited_requests,
        c_reg_lim = ops.registration_limit_hits,
        c_blocked_sub = ops.blocked_registration_subnets_today,
        c_auth = ops.admin_auth_failures,
        c_mail = ops.mail_failures,
        c_conf = ops.lock_conflicts,
        latest_q = escape_html(&latest_q)
    );

    // Server-Wide Activity Card (Zero-PII, RAM 168h ring buffer)
    if let Some(ref act) = ops.activity {
        let activity_label = |key: &str| -> &'static str {
            match key {
                "total" => t(is_de, "Gesamt", "Total"),
                "lock" => t(is_de, "Online-Schutz (Locks)", "Blind Locks"),
                "post" => t(is_de, "Briefkasten (Post)", "Inbox (Post)"),
                "card" => t(is_de, "Kontaktkarten", "Contact Cards"),
                "backup" => t(is_de, "Sicherungen", "Backups"),
                "wot" => t(is_de, "Web of Trust", "Web of Trust"),
                "media" => t(is_de, "Medien", "Media"),
                "seal" => t(is_de, "Siegel", "Seals"),
                "register" => t(is_de, "Registrierungen", "Registrations"),
                _ => t(is_de, "Sonstiges", "Other"),
            }
        };
        let fmt_avg = |avg: Option<f64>| -> String {
            match avg {
                Some(v) => format!("{:.1}", v),
                None => "–".to_string(),
            }
        };
        let h_act = help_icon(
            is_de,
            "Zählt nur gültige, erfolgreich beantwortete Kanal-Anfragen (2xx/304) im Arbeitsspeicher — ohne IP-Adressen, Schlüssel oder Inhalte. Keine Health-Checks, Admin-Aufrufe oder 404-Bots.",
            "Counts only valid, successful channel requests (2xx/304) in RAM — no IP addresses, keys, or payloads. Excludes health checks, admin requests, and 404 bots.",
        );
        let h_avg = help_icon(
            is_de,
            "Gleitender Tages-Durchschnitt der letzten 7 Tage. Wird ehrlich erst ab 24 Stunden Server-Laufzeit berechnet.",
            "Rolling daily average over the last 7 days. Shown honestly once uptime reaches at least 24 hours.",
        );
        let _ = write!(
            body,
            r#"
        <div class="card">
          <h3>{title} {h_act}</h3>
          <div class="table-wrap"><table>
            <thead>
              <tr><th>{th_area}</th><th>{th_24h}</th><th>{th_7d} {h_avg}</th><th>{th_total}</th></tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>{lbl_tot}</strong></td>
                <td><strong>{tot_24}</strong></td>
                <td><strong>{tot_avg}</strong></td>
                <td><strong>{tot_all}</strong></td>
              </tr>"#,
            title = t(
                is_de,
                "Serverweite Aktivität (RAM, Zero-PII)",
                "Server-Wide Activity (RAM, Zero-PII)",
            ),
            th_area = t(is_de, "Bereich", "Category"),
            th_24h = t(is_de, "Letzte 24 Std.", "Last 24h"),
            th_7d = t(is_de, "Ø / Tag (7 Tage)", "Avg / Day (7d)"),
            th_total = t(is_de, "Gesamt (seit Start)", "Total (since start)"),
            lbl_tot = activity_label("total"),
            tot_24 = act.total.last_24h,
            tot_avg = fmt_avg(act.total.daily_avg_7d),
            tot_all = act.total.total
        );
        for row in &act.categories {
            let _ = write!(
                body,
                "<tr><td>{lbl}</td><td>{c24}</td><td>{avg}</td><td>{all}</td></tr>",
                lbl = activity_label(&row.key),
                c24 = row.last_24h,
                avg = fmt_avg(row.daily_avg_7d),
                all = row.total
            );
        }
        body.push_str("</tbody></table></div></div>");
    }

    // In-Memory Security & Limit Events Card (Zero-PII, last 30 coalesced entries)
    {
        let h_ev = help_icon(
            is_de,
            "Die letzten 30 zusammengefassten Limit- und Sicherheitsereignisse seit Serverstart (nur im Arbeitsspeicher, garantiert ohne IP-Adressen oder Nutzer-Schlüssel).",
            "Last 30 coalesced limit and security events since startup (RAM only, strictly without IP addresses or user keys).",
        );
        let _ = write!(
            body,
            r#"
        <div class="card">
          <h3>{title} {h_ev}</h3>"#,
            title = t(
                is_de,
                "Sicherheits- &amp; Limit-Ereignisse (RAM, letzte 30)",
                "Security &amp; Limit Events (RAM, last 30)",
            )
        );
        if ops.security_events.is_empty() {
            let _ = write!(
                body,
                r#"<p class="muted">{}</p>"#,
                t(
                    is_de,
                    "Keine Ereignisse seit Serverstart.",
                    "No events since server startup.",
                )
            );
        } else {
            body.push_str(r#"<div class="table-wrap"><table><thead><tr>"#);
            let _ = write!(
                body,
                "<th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
                t(is_de, "Zeit (UTC)", "Time (UTC)"),
                t(is_de, "Ereignis", "Event"),
                t(is_de, "Anzahl", "Count")
            );
            for ev in &ops.security_events {
                let kind_label = match ev.kind {
                    crate::metrics::SecurityEventKind::RegSubnetLimit => match ev.detail.as_deref()
                    {
                        Some("pow") => t(
                            is_de,
                            "Registrierungs-Tageslimit (Rechenaufgabe)",
                            "Daily registration limit (PoW)",
                        ),
                        Some("email") => t(
                            is_de,
                            "Registrierungs-Tageslimit (E-Mail)",
                            "Daily registration limit (email)",
                        ),
                        Some("open") => t(
                            is_de,
                            "Registrierungs-Tageslimit (Offen)",
                            "Daily registration limit (open)",
                        ),
                        _ => t(
                            is_de,
                            "Registrierungs-Tageslimit",
                            "Daily registration limit",
                        ),
                    },
                    crate::metrics::SecurityEventKind::IpRateLimit => t(
                        is_de,
                        "Minuten-Tempolimit (429)",
                        "Per-minute rate limit (429)",
                    ),
                    crate::metrics::SecurityEventKind::AdminAuthFail => {
                        match ev.detail.as_deref() {
                            Some("api") => {
                                t(is_de, "Admin-Fehllogin (API)", "Admin auth fail (API)")
                            }
                            Some("web") => {
                                t(is_de, "Admin-Fehllogin (Web)", "Admin auth fail (Web)")
                            }
                            _ => t(is_de, "Admin-Fehllogin", "Admin auth fail"),
                        }
                    }
                    crate::metrics::SecurityEventKind::RegLimitReset => t(
                        is_de,
                        "Tages-Registrierungslimit zurückgesetzt",
                        "Daily registration limit reset",
                    ),
                };
                let _ = write!(
                    body,
                    "<tr><td class=\"muted\">{}</td><td>{}</td><td>×{}</td></tr>",
                    escape_html(&format_utc_timestamp(ev.last_ts)),
                    kind_label,
                    ev.count
                );
            }
            body.push_str("</tbody></table></div>");
        }
        body.push_str("</div>");
    }

    append_active_config_card(body, &state.config, is_de);

    // Notifications Card
    let ns = &ops.notifications;
    let notif_badge = if ns.enabled {
        format!(
            r#"<span class="badge ok">{}</span>"#,
            t(is_de, "Aktiv", "Enabled")
        )
    } else {
        format!(
            r#"<span class="badge warn">{}</span>"#,
            t(is_de, "Deaktiviert", "Disabled")
        )
    };
    let email_txt = if ns.email_configured {
        escape_html(&ns.admin_email)
    } else {
        format!(
            r#"<span class="muted">{}</span>"#,
            t(is_de, "nicht eingerichtet", "not configured")
        )
    };
    let hook_txt = if ns.webhook_configured {
        format!(
            "<code>{}</code> ({})",
            escape_html(&ns.webhook_host),
            escape_html(&ns.webhook_format)
        )
    } else {
        format!(
            r#"<span class="muted">{}</span>"#,
            t(is_de, "nicht eingerichtet", "not configured")
        )
    };
    let last_sent_txt = ns
        .last_sent_at
        .map(format_utc_timestamp)
        .unwrap_or_else(|| t(is_de, "noch nie", "never").to_string());
    let last_err_html = ns
        .last_error
        .as_deref()
        .map(|e| {
            format!(
                r#"<div class="alert warn" style="margin-top:.5rem;"><strong>{lbl}:</strong> {err}</div>"#,
                lbl = t(is_de, "Letzter Zustellfehler", "Last delivery error"),
                err = escape_html(e)
            )
        })
        .unwrap_or_default();
    let h_notif = help_icon(
        is_de,
        "Sendet Warnungen bei Notfällen (z. B. wenig Speicher, Lock-Selbstsperre), Sicherheits-Updates und regelmäßige Statusberichte an deine konfigurierte E-Mail oder deinen Webhook.",
        "Sends emergency alerts (e.g. low disk, lock self-freeze), security update alerts, and periodic status reports to your configured email or webhook.",
    );
    let notif_btn_tip = if ns.enabled {
        tip_attr(
            is_de,
            "Sendet eine harmlose Testnachricht, um E-Mail- und Webhook-Einstellungen sofort zu prüfen.",
            "Sends a harmless test message to verify your email and webhook settings right away.",
        )
    } else {
        tip_attr(
            is_de,
            "Inaktiv, weil [notifications] enabled = false in config.toml gesetzt ist.",
            "Disabled because [notifications] enabled = false is set in config.toml.",
        )
    };
    let notif_btn_html = if ns.enabled {
        format!(
            r#"<button type="submit" class="secondary sm"{notif_btn_tip}>{btn_test}</button>"#,
            btn_test = t(
                is_de,
                "Test-Benachrichtigung senden",
                "Send Test Notification"
            ),
        )
    } else {
        format!(
            r#"<span class="tip-wrap"{notif_btn_tip}><button type="submit" class="secondary sm" disabled>{btn_test}</button></span>"#,
            btn_test = t(
                is_de,
                "Test-Benachrichtigung senden",
                "Send Test Notification"
            ),
        )
    };
    let _ = write!(
        body,
        r#"<div class="card">
        <div class="heading-row"><h2>{heading} {notif_badge}</h2>{h_notif}</div>
        <div class="row">
          <div>
            <p><strong>{lbl_email}:</strong> {email_txt} ({via_lbl} <code>{transport}</code>)</p>
            <p><strong>{lbl_hook}:</strong> {hook_txt}</p>
          </div>
          <div>
            <p><strong>{lbl_lang}:</strong> <code>{lang}</code> | <strong>{lbl_sched}:</strong> <code>{sched}</code></p>
            <p class="muted"><strong>{lbl_sent}:</strong> {last_sent_txt}{period_txt}</p>
          </div>
        </div>
        {last_err_html}
        <form method="post" action="{admin_base}/notifications/test" style="margin-top:.5rem;">
          <input type="hidden" name="csrf" value="{csrf}">
          {notif_btn_html}
        </form>
        </div>"#,
        heading = t(is_de, "Admin-Benachrichtigungen", "Admin Notifications"),
        lbl_email = t(is_de, "E-Mail-Ziel", "Email Target"),
        via_lbl = t(is_de, "über", "via"),
        lbl_hook = t(is_de, "Webhook-Ziel", "Webhook Target"),
        lbl_lang = t(is_de, "Sprache", "Language"),
        lbl_sched = t(is_de, "Berichtsintervall", "Report Schedule"),
        lbl_sent = t(is_de, "Zuletzt gesendet", "Last Sent"),
        notif_btn_html = notif_btn_html,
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
            .map(|p| format!(
                " | {}: {}",
                t(is_de, "letzter Zeitraum", "last period"),
                escape_html(p)
            ))
            .unwrap_or_default(),
        last_err_html = last_err_html,
        admin_base = escape_html(admin_base),
        csrf = escape_html(csrf)
    );

    // Sync-Lock Card
    if !state.config.lock.enabled {
        let _ = write!(
            body,
            r#"<div class="card"><h2>{title}</h2><span class="badge warn">{badge}</span><p class="muted">{msg}</p></div>"#,
            title = t(is_de, "Sync-Lock-Dienst", "Sync-Lock Service"),
            badge = t(is_de, "Deaktiviert", "Disabled"),
            msg = t(
                is_de,
                "Setze <code>[lock] enabled = true</code> in <code>config.toml</code>, um diesen Server als blinden Doppelausgabe-Schutz zu betreiben.",
                "Enable <code>[lock] enabled = true</code> in <code>config.toml</code> to act as a Launch Blind Collision Lock node.",
            )
        );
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
            let effective_admin = state
                .db
                .effective_admin_pubkey(&state.config)
                .unwrap_or_default();
            let bootstrapped_from_db = state.config.server.admin_pubkey.is_empty()
                && state.db.has_bootstrapped_admin_pubkey();
            // Keep exact EN badge markup (<span class="badge ok">Delegated</span>) for existing test compatibility
            let (delegation_badge, delegation_txt, delegation_warning_html) =
                match crate::admin_cli::evaluate_delegation_health(
                    &effective_admin,
                    lock_pub,
                    &expected_write_url,
                    &expected_read_url,
                    del_tuple,
                ) {
                    crate::admin_cli::DelegationHealth::AdminPubkeyMissing if del_obj.is_some() => {
                        (
                            t(
                                is_de,
                                r#"<span class="badge warn">admin_pubkey fehlt</span>"#,
                                r#"<span class="badge warn">admin_pubkey missing</span>"#,
                            ),
                            format!(
                                "{} <code>{}</code>",
                                t(is_de, "Delegiert an", "Delegated to"),
                                escape_html(del_write)
                            ),
                            if is_de {
                                format!(
                                    r#"<div class="alert warn"><strong>Betreiber-Schlüssel fehlt:</strong> <code>server.admin_pubkey</code> ist in <code>config.toml</code> leer. Clients lehnen den Online-Gutscheinschutz als ungeprüft ab. Führe <code>human-money-postbox admin-keygen --out-key admin.key</code> aus, trage <code>admin_pubkey</code> in <code>config.toml</code> ein, starte neu und führe danach <code>human-money-postbox activate-lock --url {} --sk-file admin.key</code> aus.</div>"#,
                                    escape_html(&expected_write_url)
                                )
                            } else {
                                format!(
                                    r#"<div class="alert warn"><strong>Operator key missing:</strong> <code>server.admin_pubkey</code> is empty in <code>config.toml</code>. Clients reject online voucher protection as unverified. Run <code>human-money-postbox admin-keygen --out-key admin.key</code>, add <code>admin_pubkey</code> to <code>config.toml</code>, restart, then run <code>human-money-postbox activate-lock --url {} --sk-file admin.key</code>.</div>"#,
                                    escape_html(&expected_write_url)
                                )
                            },
                        )
                    }
                    crate::admin_cli::DelegationHealth::AdminPubkeyMissing => (
                        t(
                            is_de,
                            r#"<span class="badge warn">Delegation fehlt</span>"#,
                            r#"<span class="badge warn">Delegation missing</span>"#,
                        ),
                        t(
                            is_de,
                            "Nicht delegiert (noch kein Betreiber-Schlüssel hinterlegt)",
                            "Not delegated (no operator key configured yet)",
                        )
                        .to_string(),
                        render_lock_bootstrap_box(
                            &state.config,
                            admin_base,
                            csrf,
                            lock_pub,
                            &expected_write_url,
                            now,
                            is_de,
                        ),
                    ),
                    crate::admin_cli::DelegationHealth::Missing => (
                        t(
                            is_de,
                            r#"<span class="badge warn">Delegation fehlt</span>"#,
                            r#"<span class="badge warn">Delegation missing</span>"#,
                        ),
                        t(is_de, "Nicht delegiert", "Not delegated").to_string(),
                        if is_de {
                            format!(
                                r#"<div class="alert warn"><strong>Online-Gutscheinschutz noch nicht aktiviert:</strong> <code>lock.delegation</code> fehlt. Clients zeigen diese Postbox für Online-Gutscheine als ungeprüft an.<br>Ausführen: <code>human-money-postbox activate-lock --url {} --sk-file admin.key</code> (oder in der Human Money App koppeln: Einstellungen &rarr; Eigene Postbox).</div>"#,
                                escape_html(&expected_write_url)
                            )
                        } else {
                            format!(
                                r#"<div class="alert warn"><strong>Online voucher protection not yet activated:</strong> <code>lock.delegation</code> is missing. Clients will show this postbox as unverified for online vouchers.<br>Run: <code>human-money-postbox activate-lock --url {} --sk-file admin.key</code> (or pair via Human Money App &rarr; Settings &rarr; Own Postbox).</div>"#,
                                escape_html(&expected_write_url)
                            )
                        },
                    ),
                    crate::admin_cli::DelegationHealth::KeyMismatch => (
                        t(
                            is_de,
                            r#"<span class="badge warn">Delegations-Schlüssel weicht ab</span>"#,
                            r#"<span class="badge warn">Delegation key mismatch</span>"#,
                        ),
                        format!(
                            "{} <code>{}</code> ({})",
                            t(is_de, "Delegiert an", "Delegated to"),
                            escape_html(del_write),
                            t(is_de, "veralteter Schlüssel", "stale key")
                        ),
                        if is_de {
                            format!(
                                r#"<div class="alert warn"><strong>Delegations-Schlüssel weicht ab:</strong> Die gespeicherte Delegation passt nicht zum aktuellen <code>server.admin_pubkey</code> oder <code>lock_pub</code>. Clients lehnen den Online-Schutz ab, bis sie erneuert wird:<br><code>human-money-postbox activate-lock --url {} --sk-file admin.key</code></div>"#,
                                escape_html(&expected_write_url)
                            )
                        } else {
                            format!(
                                r#"<div class="alert warn"><strong>Delegation key mismatch:</strong> Saved delegation keys do not match current <code>server.admin_pubkey</code> or <code>lock_pub</code>. Clients reject online voucher protection as unverified until updated:<br><code>human-money-postbox activate-lock --url {} --sk-file admin.key</code></div>"#,
                                escape_html(&expected_write_url)
                            )
                        },
                    ),
                    crate::admin_cli::DelegationHealth::UrlMismatch => (
                        t(
                            is_de,
                            r#"<span class="badge warn">Delegations-URL weicht ab</span>"#,
                            r#"<span class="badge warn">Delegation URL mismatch</span>"#,
                        ),
                        format!(
                            "{} <code>{}</code> ({} <code>{}</code>)",
                            t(is_de, "Delegiert an", "Delegated to"),
                            escape_html(del_write),
                            t(is_de, "erwartet", "expected"),
                            escape_html(&expected_write_url)
                        ),
                        if is_de {
                            format!(
                                r#"<div class="alert warn"><strong>Delegations-URL weicht ab:</strong> Die gespeicherten URLs passen nicht zur aktuellen <code>public_base_url</code> / <code>read_url</code>. Clients lehnen den Online-Schutz ab, bis sie erneuert wird:<br><code>human-money-postbox activate-lock --url {} --sk-file admin.key</code></div>"#,
                                escape_html(&expected_write_url)
                            )
                        } else {
                            format!(
                                r#"<div class="alert warn"><strong>Delegation URL mismatch:</strong> Saved delegation URLs do not match current <code>public_base_url</code> / <code>read_url</code>. Clients reject online voucher protection as unverified until updated:<br><code>human-money-postbox activate-lock --url {} --sk-file admin.key</code></div>"#,
                                escape_html(&expected_write_url)
                            )
                        },
                    ),
                    crate::admin_cli::DelegationHealth::Ok => (
                        t(
                            is_de,
                            r#"<span class="badge ok">Delegiert</span>"#,
                            r#"<span class="badge ok">Delegated</span>"#,
                        ),
                        format!(
                            "{} <code>{}</code>",
                            t(is_de, "Delegiert an", "Delegated to"),
                            escape_html(del_write)
                        ),
                        String::new(),
                    ),
                };
            let inode_pct = pct(snapshot.lock_used_inodes, snapshot.lock_max_inodes);
            let bucket_pct = pct(snapshot.lock_used_buckets, snapshot.lock_max_buckets);
            let frozen_lbl = t(is_de, "Selbst-gesperrt", "Self-Frozen");
            let frozen_badge = if snapshot.lock_frozen_buckets > 0 {
                format!(
                    r#"<span class="badge err">{frozen_lbl}: {}</span>"#,
                    snapshot.lock_frozen_buckets
                )
            } else {
                format!(r#"<span class="badge ok">{frozen_lbl}: 0</span>"#)
            };
            let selftest_details = render_selftest_details(selftest_val, is_de);

            let h_lock_svc = help_icon(
                is_de,
                "Blinder Doppelausgabe-Schutz für Online-Gutscheine. Der Server speichert nur anonyme Prüfsummen und sieht niemals Beträge, Währungen oder Personen.",
                "Blind double-spend protection for online vouchers. This server stores only anonymous digests and never sees amounts, currencies, or identities.",
            );
            let h_delegation = help_icon(
                is_de,
                "Vom Betreiber unterschriebene Vollmacht, die genau diesen Sperr-Schlüssel und genau diese Server-URL bestätigt. Sperr-Schlüssel (auf dem Server für den Alltag) und Betreiber-Schlüssel (offline im Passwort-Manager für Umzug oder Abschaltung) bleiben getrennt. Wer den Server schon vor der Aktivierung in der App gespeichert hatte, entfernt ihn dort einmal und fügt ihn neu hinzu.",
                "Operator-signed authorization confirming this exact lock key and server URL. This keeps the everyday server lock key separate from your offline master key (stored in a password manager for future moves or retirement). Anyone who added this server before activation simply removes and re-adds it once in the app.",
            );
            let h_frozen = help_icon(
                is_de,
                "Sicherheitsbremse gegen zurückgespielte Server-Backups (Rollbacks). Erkennt der Server einen Widerspruch, friert er betroffene Bereiche sofort selbst ein. 0 = alles gesund.",
                "Anti-rollback safety brake. If a server backup/snapshot was rolled back and creates a contradiction, affected buckets freeze themselves automatically. 0 = healthy.",
            );
            let h_inodes = help_icon(
                is_de,
                "Anzahl der belegten Einzelsperren (Dateisystem-Slots) im Vergleich zum konfigurierten Limit.",
                "Number of stored individual lock entries (inode quota) compared to the configured cap.",
            );
            let h_buckets = help_icon(
                is_de,
                "Anzahl der belegten Lock-Gruppen (Buckets) im Vergleich zum Limit.",
                "Number of active lock buckets compared to the configured cap.",
            );
            let h_pow = help_icon(
                is_de,
                "Kurze Rechenaufgabe (Proof-of-Work), die anonyme Clients vor dem Setzen einer Sperre lösen müssen. Dient als reiner Spamschutz gegen Überlastung.",
                "Small client-side Proof-of-Work required for unauthenticated lock writes to prevent spam/flooding.",
            );
            let copy_tip = tip_attr(
                is_de,
                "Kopiert den öffentlichen Sync-Lock-Schlüssel in die Zwischenablage.",
                "Copies the public Sync-Lock key to your clipboard.",
            );
            let st_btn_tip = tip_attr(
                is_de,
                "Führt einen sicheren, nicht-destruktiven Laufzeittest für Speicher, Dateirechte und Schlüssel durch.",
                "Runs a safe, non-destructive runtime check of storage durability, inodes, and signing keys.",
            );
            let gc_btn_tip = tip_attr(
                is_de,
                "Sichere Bereinigung (Garbage Collection): Löscht ausschließlich Lock-Bereiche, deren Ablaufzeit + 30 Tage Puffer vollständig vorbei ist. Aktive Gutscheine werden niemals angefasst.",
                "Safe cleanup (Garbage Collection): deletes ONLY lock buckets whose expiry + 30-day grace period has fully elapsed. Active vouchers are never touched.",
            );

            let admin_key_line_html = if bootstrapped_from_db && !effective_admin.is_empty() {
                let h_db_key = help_icon(
                    is_de,
                    "Dieser Betreiber-Schlüssel wurde einmalig über /admin eingerichtet und ist nicht überschreibbar in der Datenbank gespeichert. Optional kannst du ihn zusätzlich in config.toml eintragen — die Konfigurationsdatei hat immer Vorrang.",
                    "This operator key was configured once via /admin and is stored write-once in the database. Optionally, you can also add it to config.toml — the config file always takes precedence.",
                );
                let admin_copy_tip = tip_attr(
                    is_de,
                    "Kopiert den öffentlichen Betreiber-Schlüssel in die Zwischenablage.",
                    "Copies the public operator key to your clipboard.",
                );
                format!(
                    r#"<p><strong>{lbl}:</strong> <code title="{pk}">{pk}</code> <button type="button" class="secondary sm"{admin_copy_tip} data-copy="{pk}">{btn_copy}</button> {h_db_key}</p>"#,
                    lbl = t(
                        is_de,
                        "Betreiber-Schlüssel (in DB gespeichert)",
                        "Operator Pubkey (stored in DB)",
                    ),
                    pk = escape_html(&effective_admin),
                    admin_copy_tip = admin_copy_tip,
                    btn_copy = t(is_de, "Kopieren", "Copy"),
                    h_db_key = h_db_key
                )
            } else {
                String::new()
            };

            let _ = write!(
                body,
                r#"<div class="card">
                <div class="heading-row"><h2>{heading} {h_lock_svc} <span class="badge ok">{enabled_lbl}</span> {delegation_badge} <span class="badge {st_cls}">{st_prefix}: {st_lbl}</span> {frozen_badge} {h_frozen}</h2></div>
                {delegation_warning_html}
                <p class="muted">{st_ts}</p>
                <p><strong>{lbl_lock_pub}:</strong> <code title="{lock_pub}">{lock_pub}</code> <button type="button" class="secondary sm"{copy_tip} data-copy="{lock_pub}">{btn_copy}</button></p>
                {admin_key_line_html}
                <p><strong>{lbl_deleg}:</strong> {delegation} {h_delegation}</p>
                <div class="row">
                  <div>
                    <p><strong>{lbl_inodes}:</strong> {u_inodes} / {m_inodes} ({inode_pct}%) {h_inodes}</p>
                    <div class="progress {inode_warn_cls}"><span style="width:{inode_pct}%"></span></div>
                  </div>
                  <div>
                    <p><strong>{lbl_buckets}:</strong> {u_buckets} / {m_buckets} ({bucket_pct}%) {h_buckets}</p>
                    <div class="progress"><span style="width:{bucket_pct}%"></span></div>
                  </div>
                </div>
                {selftest_details}
                <p class="muted">{lbl_pow_base}: <code>{pow_base}</code> | {lbl_pow_tix}: <code>{pow_tickets}</code> ({ticket_bits} bits) {h_pow}</p>
                <div style="display:flex;gap:.5rem;flex-wrap:wrap;margin-top:.75rem;">
                  <form method="post" action="{admin_base}/lock/selftest" style="display:inline;">
                    <input type="hidden" name="csrf" value="{csrf}">
                    <button type="submit" class="secondary sm"{st_btn_tip}>{btn_st}</button>
                  </form>
                  <form method="post" action="{admin_base}/lock/gc" style="display:inline;">
                    <input type="hidden" name="csrf" value="{csrf}">
                    <button type="submit" class="secondary sm"{gc_btn_tip}>{btn_gc}</button>
                  </form>
                </div>
                </div>"#,
                heading = t(is_de, "Sync-Lock-Dienst", "Sync-Lock Service"),
                enabled_lbl = t(is_de, "Aktiv", "Enabled"),
                st_prefix = t(is_de, "Selbsttest", "Selftest"),
                st_cls = if selftest_ok { "ok" } else { "err" },
                st_lbl = if selftest_ok {
                    t(is_de, "OK", "PASS")
                } else {
                    t(is_de, "FEHLER", "FAIL")
                },
                delegation_badge = delegation_badge,
                delegation_warning_html = delegation_warning_html,
                frozen_badge = frozen_badge,
                st_ts = selftest_ts
                    .map(|ts| format!(
                        "{}: {}",
                        t(is_de, "Letzter Selbsttest", "Last selftest"),
                        escape_html(&format_utc_timestamp(ts))
                    ))
                    .unwrap_or_default(),
                lbl_lock_pub = t(is_de, "Lock-Pubkey", "Lock Pubkey"),
                btn_copy = t(is_de, "Kopieren", "Copy"),
                lbl_deleg = t(is_de, "Delegation", "Delegation"),
                lbl_inodes = t(is_de, "Lock-Einträge (Inodes)", "Lock Inodes"),
                lbl_buckets = t(is_de, "Lock-Bereiche (Buckets)", "Lock Buckets"),
                lbl_pow_base = t(is_de, "PoW-Basisbits", "PoW base bits"),
                lbl_pow_tix = t(is_de, "Öffentliche PoW-Tickets", "Public PoW tickets"),
                btn_st = t(is_de, "Selbsttest starten", "Run Selftest Now"),
                btn_gc = t(is_de, "Lock-Bereinigung (GC) starten", "Run Lock GC Now"),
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
                    t(is_de, "an", "on")
                } else {
                    t(is_de, "aus", "off")
                },
                ticket_bits = state.config.lock.ticket_pow_bits,
                admin_base = escape_html(admin_base),
                csrf = escape_html(csrf)
            );
        }
        Err(e) => {
            let _ = write!(
                body,
                r#"<div class="alert err">{}: {}</div>"#,
                t(
                    is_de,
                    "Sync-Lock-Informationen konnten nicht geladen werden",
                    "Failed to load Sync-Lock info",
                ),
                escape_html(&sanitize_db_err_for_ui(&e))
            );
        }
    }
}

/// Renders a strictly read-only, explicit-allowlist overview of non-secret runtime settings.
/// Never serializes or debug-formats `Config`, and never renders secret values or hashes.
fn append_active_config_card(body: &mut String, cfg: &crate::config::Config, is_de: bool) {
    let bool_label = |v: bool| -> &'static str {
        if v {
            t(is_de, "Aktiv", "Enabled")
        } else {
            t(is_de, "Deaktiviert", "Disabled")
        }
    };
    let secret_state = |s: &str| -> &'static str {
        if s.trim().is_empty() {
            t(is_de, "nicht gesetzt", "not set")
        } else {
            t(is_de, "gesetzt", "set")
        }
    };
    let active_gates: Vec<&str> = if cfg.mode.enable_public_registration {
        cfg.mode
            .registration_gates
            .iter()
            .filter(|g| cfg.gate_enabled(g))
            .map(String::as_str)
            .collect()
    } else {
        Vec::new()
    };
    let gates_display = if active_gates.is_empty() {
        "–".to_string()
    } else {
        escape_html(&active_gates.join(", "))
    };
    let write_row = |out: &mut String, label: &str, value_html: &str| {
        let _ = write!(
            out,
            "<tr><td><code>{}</code></td><td>{}</td></tr>",
            escape_html(label),
            value_html
        );
    };

    let _ = write!(
        body,
        r#"<div class="card"><details id="activeConfigDetails"><summary><strong>{summary}</strong></summary><p class="muted">{note}</p>"#,
        summary = t(
            is_de,
            "Aktive Konfiguration (schreibgeschützt)",
            "Active Configuration (read-only)",
        ),
        note = t(
            is_de,
            "Schreibgeschützt: Änderungen erfolgen in <code>config.toml</code> mit anschließendem Server-Neustart.",
            "Read-only: changes are made in <code>config.toml</code> followed by a server restart.",
        ),
    );

    // 1. Registration & PoW
    let _ = write!(
        body,
        r#"<h3>{}</h3><div class="table-wrap"><table><tbody>"#,
        t(is_de, "Registrierung &amp; PoW", "Registration &amp; PoW"),
    );
    write_row(
        body,
        "mode.enable_public_registration",
        bool_label(cfg.mode.enable_public_registration),
    );
    write_row(body, "active_registration_gates", &gates_display);
    write_row(
        body,
        "mode.register_path",
        &escape_html(&cfg.mode.register_path),
    );
    write_row(
        body,
        "mode.default_public_profile",
        &escape_html(&cfg.mode.default_public_profile),
    );
    write_row(
        body,
        "security.pow_difficulty_bits",
        &cfg.security.pow_difficulty_bits.to_string(),
    );
    write_row(
        body,
        "email.max_accounts_per_email",
        &cfg.email.max_accounts_per_email.to_string(),
    );
    body.push_str("</tbody></table></div>");

    // 2. Rate Limits
    let _ = write!(
        body,
        r#"<h3>{}</h3><div class="table-wrap"><table><tbody>"#,
        t(is_de, "Rate-Limits", "Rate Limits"),
    );
    write_row(
        body,
        "security.max_registrations_per_ipv4_24_per_day",
        &cfg.security
            .max_registrations_per_ipv4_24_per_day
            .to_string(),
    );
    write_row(
        body,
        "security.max_registrations_per_ipv6_48_per_day",
        &cfg.security
            .max_registrations_per_ipv6_48_per_day
            .to_string(),
    );
    write_row(
        body,
        "security.ip_requests_per_minute",
        &cfg.security.ip_requests_per_minute.to_string(),
    );
    write_row(
        body,
        "security.pubkey_requests_per_minute",
        &cfg.security.pubkey_requests_per_minute.to_string(),
    );
    write_row(
        body,
        "security.seal_ip_requests_per_minute",
        &cfg.security.seal_ip_requests_per_minute.to_string(),
    );
    write_row(
        body,
        "security.seal_pubkey_requests_per_minute",
        &cfg.security.seal_pubkey_requests_per_minute.to_string(),
    );
    body.push_str("</tbody></table></div>");

    // 3. Storage & Retention
    let _ = write!(
        body,
        r#"<h3>{}</h3><div class="table-wrap"><table><tbody>"#,
        t(
            is_de,
            "Speicher &amp; Aufbewahrung",
            "Storage &amp; Retention",
        ),
    );
    write_row(
        body,
        "storage.max_total_storage_mb",
        &cfg.storage.max_total_storage_mb.to_string(),
    );
    write_row(
        body,
        "storage.max_free_pool_mb",
        &cfg.storage.max_free_pool_mb.to_string(),
    );
    write_row(
        body,
        "storage.max_free_users",
        &cfg.storage.max_free_users.to_string(),
    );
    write_row(
        body,
        "storage.inactive_free_account_days",
        &cfg.storage.inactive_free_account_days.to_string(),
    );
    write_row(
        body,
        "storage.downgrade_grace_days",
        &cfg.storage.downgrade_grace_days.to_string(),
    );
    body.push_str("</tbody></table></div>");

    // 4. Lock & Mail/Notifications (+ boolean-only secret presence)
    let _ = write!(
        body,
        r#"<h3>{}</h3><div class="table-wrap"><table><tbody>"#,
        t(
            is_de,
            "Lock &amp; Mail/Benachrichtigungen",
            "Lock &amp; Mail/Notifications",
        ),
    );
    write_row(body, "lock.enabled", bool_label(cfg.lock.enabled));
    write_row(
        body,
        "lock.pow_base_bits",
        &cfg.lock.pow_base_bits.to_string(),
    );
    write_row(
        body,
        "lock.allow_pow_tickets",
        bool_label(cfg.lock.allow_pow_tickets),
    );
    write_row(
        body,
        "lock.ticket_pow_bits",
        &cfg.lock.ticket_pow_bits.to_string(),
    );
    write_row(
        body,
        "lock.free_tickets_per_day",
        &cfg.lock.free_tickets_per_day.to_string(),
    );
    write_row(body, "email.enabled", bool_label(cfg.email.enabled));
    write_row(body, "email.transport", &escape_html(&cfg.email.transport));
    write_row(
        body,
        "notifications.enabled",
        bool_label(cfg.notifications.enabled),
    );
    write_row(
        body,
        "notifications.report_schedule",
        &escape_html(&cfg.notifications.report_schedule),
    );
    write_row(
        body,
        "server.server_pepper_hex",
        if cfg.server.server_pepper_hex.trim().is_empty() {
            "auto (DB)"
        } else {
            t(is_de, "gesetzt", "set")
        },
    );
    write_row(
        body,
        "security.admin_token_hash",
        secret_state(&cfg.security.admin_token_hash),
    );
    write_row(
        body,
        "security.api_bearer_token_hash",
        secret_state(&cfg.security.api_bearer_token_hash),
    );
    write_row(
        body,
        "email.smtp_password",
        secret_state(&cfg.email.smtp_password),
    );
    write_row(
        body,
        "notifications.webhook_bearer_token",
        secret_state(&cfg.notifications.webhook_bearer_token),
    );
    body.push_str("</tbody></table></div></details></div>");
}
