mod common;

use common::{
    base_hybrid_config, build_single_server_manifest, fetch_admin_login_ticket, gen_keypair,
    sign_lock_entry_helper, TestServer,
};
use ed25519_dalek::{Signer, SigningKey};
use human_money_postbox::crypto::{
    format_admin_post_test_mail_message, format_admin_put_config_message,
    format_admin_status_message, hash_admin_token, random_hex, sha256_hex, unix_now,
};
use human_money_postbox::notifier::{run_notification_pass, send_webhook};
use std::net::SocketAddr;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sign_admin_headers(
    sk: &ed25519_dalek::SigningKey,
    msg: &str,
    ts: i64,
    nonce: &str,
) -> Vec<(&'static str, String)> {
    let pk = hex::encode(sk.verifying_key().as_bytes());
    let sig = hex::encode(sk.sign(msg.as_bytes()).to_bytes());
    vec![
        ("X-Drop-Pubkey", pk),
        ("X-Drop-Timestamp", ts.to_string()),
        ("X-Drop-Nonce", nonce.to_string()),
        ("X-Drop-Signature", sig),
    ]
}

async fn login_admin_ui(srv: &TestServer, token: &str) -> (String, String) {
    let ticket = fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
    let resp = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", token), ("ticket", ticket.as_str())])
        .send()
        .await
        .expect("login POST");
    assert_eq!(resp.status().as_u16(), 303);
    let headers = resp.headers().clone();
    let cookie = headers
        .get(reqwest::header::SET_COOKIE)
        .expect("session cookie")
        .to_str()
        .expect("utf8 cookie")
        .split(';')
        .next()
        .expect("cookie kv")
        .to_string();
    let dash = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("dashboard GET");
    assert_eq!(dash.status().as_u16(), 200);
    let html = dash.text().await.expect("dashboard body");
    let needle = "name=\"csrf\" value=\"";
    let start = html.find(needle).expect("csrf input missing") + needle.len();
    let end = html[start..].find('"').expect("csrf closing quote missing") + start;
    (cookie, html[start..end].to_string())
}

#[tokio::test]
async fn health_endpoint_returns_ok_with_no_store() {
    let (_sk, pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&pk)).await;
    let resp = srv
        .client
        .get(format!("{}/health", srv.base_url))
        .send()
        .await
        .expect("GET /health");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body, serde_json::json!({ "status": "ok" }));
}

#[tokio::test]
async fn status_vs_admin_stats_schema_and_audit_log_parity() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.api_bearer_token_hash = hash_admin_token("secret-bearer").expect("hash");
    let srv = TestServer::start(cfg).await;

    let now = unix_now() as i64;
    let nonce = random_hex(16);
    let msg = format_admin_status_message(now, &nonce);
    let mut req = srv.client.get(format!("{}/sync?status", srv.base_url));
    for (k, v) in sign_admin_headers(&admin_sk, &msg, now, &nonce) {
        req = req.header(k, v);
    }
    let st_json: serde_json::Value = req
        .send()
        .await
        .expect("GET ?status")
        .json()
        .await
        .expect("json");
    assert!(st_json.get("channel_bytes").is_some());
    assert!(st_json.get("lock_used_inodes").is_some());
    assert!(st_json.get("lock_max_inodes").is_some());
    assert!(st_json.get("lock_used_buckets").is_some());
    assert!(st_json.get("lock_max_buckets").is_some());
    assert_eq!(st_json["lock_frozen_buckets"], 0);
    assert_eq!(st_json["lock_selftest_passed"], true);
    assert!(
        st_json.get("ops").is_none(),
        "GET /sync?status must stay lean and omit host ops breakdown"
    );

    // PUT ?admin_config writes an admin_app audit entry
    let cfg_body = br#"{"max_total_storage_mb":1024,"max_members":50,"max_user_storage_mb":20}"#;
    let cfg_nonce = random_hex(16);
    let cfg_msg = format_admin_put_config_message(now, &cfg_nonce, &sha256_hex(cfg_body));
    let mut cfg_req = srv
        .client
        .put(format!("{}/sync?admin_config", srv.base_url))
        .header("Content-Type", "application/json")
        .body(cfg_body.to_vec());
    for (k, v) in sign_admin_headers(&admin_sk, &cfg_msg, now, &cfg_nonce) {
        cfg_req = cfg_req.header(k, v);
    }
    assert_eq!(
        cfg_req
            .send()
            .await
            .expect("PUT ?admin_config")
            .status()
            .as_u16(),
        200
    );

    let audit = srv.state.db.list_audit_log().expect("audit");
    assert!(
        audit
            .iter()
            .any(|e| e.actor == "admin_app" && e.action == "put_admin_config"),
        "expected admin_app put_admin_config audit entry, got {:?}",
        audit
    );

    // /api/v1/admin/stats includes Rust ops breakdown
    let api_stats: serde_json::Value = srv
        .client
        .get(format!("{}/api/v1/admin/stats", srv.base_url))
        .bearer_auth("secret-bearer")
        .send()
        .await
        .expect("GET /api/v1/admin/stats")
        .json()
        .await
        .expect("json");
    assert!(api_stats["ops"]["db_file_bytes"].as_u64().is_some());
    assert!(api_stats["ops"]["uptime_secs"].as_u64().is_some());
    assert_eq!(api_stats["ops"]["users"]["free_users_count"], 0);
    assert!(api_stats["ops"]["notifications"].is_object());
}

#[tokio::test]
async fn maintenance_zero_write_fast_path_and_api_trigger() {
    let (_sk, pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&pk);
    cfg.security.api_bearer_token_hash = hash_admin_token("maint-token").expect("hash");
    let srv = TestServer::start(cfg).await;

    let resp: serde_json::Value = srv
        .client
        .post(format!("{}/api/v1/admin/maintenance/run", srv.base_url))
        .bearer_auth("maint-token")
        .send()
        .await
        .expect("POST maintenance/run")
        .json()
        .await
        .expect("json");
    assert_eq!(resp["status"], "ok");
    assert_eq!(resp["changed"], false);
    assert_eq!(resp["summary"], "no changes");

    let snap = srv.state.metrics.last_maintenance().expect("recorded");
    assert!(snap.ok);
    assert!(!snap.changed);
    assert_eq!(snap.summary, "no changes");
}

#[tokio::test]
async fn admin_test_mail_signed_and_api() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    cfg.notifications.enabled = true;
    cfg.notifications.language = "de".to_string();
    cfg.notifications.admin_email = "ops@example.org".to_string();
    cfg.security.admin_token_hash = hash_admin_token("ui-secret").expect("hash");
    cfg.security.api_bearer_token_hash = hash_admin_token("api-secret").expect("hash");
    let srv = TestServer::start(cfg).await;

    // 1. Signed POST /sync?admin_test_mail
    let now = unix_now() as i64;
    let nonce = random_hex(16);
    let msg = format_admin_post_test_mail_message(now, &nonce, &sha256_hex(b""));
    let mut req = srv
        .client
        .post(format!("{}/sync?admin_test_mail", srv.base_url));
    for (k, v) in sign_admin_headers(&admin_sk, &msg, now, &nonce) {
        req = req.header(k, v);
    }
    let test_resp = req.send().await.expect("POST ?admin_test_mail");
    assert_eq!(test_resp.status().as_u16(), 200);
    let test_json: serde_json::Value = test_resp.json().await.expect("json");
    assert_eq!(test_json["status"], "ok");
    let mails = srv.state.mailer.take_recorded();
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].to, "ops@example.org");
    assert!(mails[0].subject.contains("[TEST]"));
    assert!(mails[0].body.contains("Zero-Knowledge"));

    // 2. Bearer API POST /api/v1/admin/notifications/test
    let api_resp = srv
        .client
        .post(format!("{}/api/v1/admin/notifications/test", srv.base_url))
        .bearer_auth("api-secret")
        .send()
        .await
        .expect("API notifications/test");
    assert_eq!(api_resp.status().as_u16(), 200);
    assert_eq!(srv.state.mailer.take_recorded().len(), 1);
}

#[tokio::test]
async fn self_freeze_triggers_emergency_banner_and_de_alert() {
    // Trigger a real Self-Freeze via DB snapshot rollback + HTTP POST /sync?lock
    let dir = TempDir::new().expect("temp dir");
    let db_path = dir.path().join("rollback.redb");
    let snap_path = dir.path().join("rollback.snap");
    let (rb_admin_sk, rb_admin_pk) = gen_keypair();
    let mut rb_cfg = base_hybrid_config(&rb_admin_pk);
    rb_cfg.email.enabled = true;
    rb_cfg.email.transport = "log".to_string();
    rb_cfg.notifications.enabled = true;
    rb_cfg.notifications.language = "de".to_string();
    rb_cfg.notifications.admin_email = "ops@example.org".to_string();
    rb_cfg.security.admin_token_hash = hash_admin_token("rb-ui-secret").expect("hash");
    rb_cfg.lock.allow_pow_tickets = true;
    rb_cfg.lock.ticket_pow_bits = 8;
    rb_cfg.server.db_path = db_path.clone();

    let (anchor_id, bucket, e0_wire, receipt_seq1) = {
        let db = human_money_postbox::db::SyncDb::open(&db_path, "").expect("open db");
        drop(db);
        std::fs::copy(&db_path, &snap_path).expect("snapshot empty db with lock_key");

        let db = human_money_postbox::db::SyncDb::open(&db_path, "").expect("reopen db");
        let lp = db.lock_pubkey_bytes().expect("lock pub");
        let creator_mig_sk = SigningKey::from_bytes(&[50u8; 32]);
        let quarter = humoco_proto::encode_quarter(2031, 2).expect("quarter");
        let man = build_single_server_manifest(
            &rb_admin_sk,
            lp,
            creator_mig_sk.verifying_key().to_bytes(),
            quarter,
        );
        let aid = man.anchor_id().expect("anchor_id");
        let bkt = humoco_proto::derive_bucket(&aid, &lp);
        let now_u = unix_now();
        let pn = humoco_proto::solve_ticket_pow(&aid, quarter, now_u, 8, 0, 100_000).expect("pow");
        let tkt = db
            .issue_genesis_ticket(
                &rb_cfg,
                human_money_postbox::locks::TicketCallerAuth::UnauthenticatedPow,
                human_money_postbox::locks::LockTicketRequest {
                    anchor_id: aid,
                    retain_until_quarter: quarter,
                    bound_root_slot: None,
                    pow_timestamp: Some(now_u),
                    pow_nonce: Some(pn),
                },
                now_u,
            )
            .expect("ticket");
        let g_sk = SigningKey::from_bytes(&[51u8; 32]);
        let r_sk = SigningKey::from_bytes(&[52u8; 32]);
        let r_hash = humoco_proto::hash_pubkey_sha3(&r_sk.verifying_key().to_bytes());
        let e0 = sign_lock_entry_helper(
            aid,
            [0x11; 32],
            [0u8; 32],
            0,
            0,
            [0x21; 32],
            &g_sk,
            r_hash,
            None,
            Some(&creator_mig_sk),
            8,
        );
        let e0_wire = e0.to_wire_hex().expect("wire");
        let (code, body) = db
            .process_lock_batch(
                &rb_cfg,
                human_money_postbox::locks::LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt,
                    recipient_nonce: [0xC1; 32],
                    entries: vec![e0_wire.clone()],
                    manifest: Some(man),
                    genesis_ticket: Some(tkt),
                    known_head_receipt: None,
                },
                now_u,
            )
            .expect("batch");
        assert_eq!(code, 200);
        let resp: human_money_postbox::locks::LockBatchResponse =
            serde_json::from_value(body).expect("resp");
        (aid, bkt, e0_wire, resp.receipts[0].clone())
    };

    // Restore pre-write snapshot and spin up HTTP server against it
    std::fs::copy(&snap_path, &db_path).expect("restore snap");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    rb_cfg.server.bind = addr.to_string();
    rb_cfg.server.public_base_url = format!("http://{}", addr);
    rb_cfg.normalize();
    rb_cfg.validate().expect("valid rb_cfg");
    let mut rb_state = human_money_postbox::state::AppState::from_config(rb_cfg).expect("rb_state");
    rb_state.admin_login_ticket_min_age_secs = 0;
    rb_state.admin_auth_fail_delay = std::time::Duration::ZERO;
    let rb_app = human_money_postbox::build_router(rb_state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            rb_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let rb_srv_url = format!("http://{}", addr);
    let rb_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");

    let freeze_resp = rb_client
        .post(format!("{}/sync?lock", rb_srv_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0xC2; 32]),
            "entries": [e0_wire],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": receipt_seq1,
        }))
        .send()
        .await
        .expect("POST rollback");
    assert_eq!(freeze_resp.status().as_u16(), 409);
    let freeze_json: serde_json::Value = freeze_resp.json().await.expect("json");
    assert_eq!(freeze_json["error"], "bucket_self_frozen");

    let rb_ticket = fetch_admin_login_ticket(&rb_client, &format!("{}/admin", rb_srv_url)).await;
    let rb_login = rb_client
        .post(format!("{}/admin/login", rb_srv_url))
        .form(&[("token", "rb-ui-secret"), ("ticket", rb_ticket.as_str())])
        .send()
        .await
        .expect("rb login");
    assert_eq!(rb_login.status().as_u16(), 303);
    let cookie = rb_login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("cookie")
        .to_str()
        .expect("utf8")
        .split(';')
        .next()
        .expect("kv")
        .to_string();
    let dash_html = rb_client
        .get(format!("{}/admin", rb_srv_url))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("GET /admin")
        .text()
        .await
        .expect("html");
    assert!(dash_html.contains("Lock Self-Freeze Detected"));
    assert!(dash_html.contains("Self-Frozen: 1"));
    assert!(dash_html.contains("Run Maintenance Now"));
    assert!(dash_html.contains("Send Test Notification"));
    assert!(dash_html.contains("Zero-PII Counters"));

    let needle = "name=\"csrf\" value=\"";
    let start = dash_html.find(needle).expect("csrf") + needle.len();
    let end = dash_html[start..].find('"').expect("quote") + start;
    let csrf = dash_html[start..end].to_string();

    // UI POST /admin/notifications/test & /admin/maintenance/run with CSRF
    let ui_test = rb_client
        .post(format!("{}/admin/notifications/test", rb_srv_url))
        .header(reqwest::header::COOKIE, &cookie)
        .form(&[("csrf", csrf.as_str())])
        .send()
        .await
        .expect("UI notifications/test");
    assert_eq!(ui_test.status().as_u16(), 303);
    assert_eq!(rb_state.mailer.take_recorded().len(), 1);

    let ui_maint = rb_client
        .post(format!("{}/admin/maintenance/run", rb_srv_url))
        .header(reqwest::header::COOKIE, &cookie)
        .form(&[("csrf", csrf.as_str())])
        .send()
        .await
        .expect("UI maintenance/run");
    assert_eq!(ui_maint.status().as_u16(), 303);

    // Notification pass fires critical DE alert on frozen bucket (and respects cooldown)
    let t_now = unix_now();
    run_notification_pass(&rb_state, t_now).await;
    let alerts = rb_state.mailer.take_recorded();
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].subject.contains("[KRITISCH]"));
    run_notification_pass(&rb_state, t_now + 60).await;
    assert!(rb_state.mailer.take_recorded().is_empty());
}

#[tokio::test]
async fn admin_test_mail_returns_400_when_notifications_disabled() {
    let (admin_sk, admin_pk) = gen_keypair();
    let cfg = base_hybrid_config(&admin_pk);
    let srv = TestServer::start(cfg).await;
    let now = unix_now() as i64;
    let nonce = random_hex(16);
    let msg = format_admin_post_test_mail_message(now, &nonce, &sha256_hex(b""));
    let mut req = srv
        .client
        .post(format!("{}/sync?admin_test_mail", srv.base_url));
    for (k, v) in sign_admin_headers(&admin_sk, &msg, now, &nonce) {
        req = req.header(k, v);
    }
    let resp = req.send().await.expect("POST ?admin_test_mail");
    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(body["error"], "Notifications are disabled in configuration");
}

#[tokio::test]
async fn admin_users_sort_and_friends_pagination() {
    let (_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.admin_token_hash = hash_admin_token("sort-secret").expect("hash");
    let srv = TestServer::start(cfg).await;

    // Seed 55 App Friends so page 2 exists (PAGE_SIZE = 50)
    let pks: Vec<String> = (1..=55u32).map(|i| format!("{:064x}", i)).collect();
    srv.state
        .db
        .put_admin_members(&srv.state.config, "card", &pks, unix_now())
        .expect("seed members");

    let (cookie, _csrf) = login_admin_ui(&srv, "sort-secret").await;
    let page1 = srv
        .client
        .get(format!(
            "{}/admin?tab=users&sort=bytes&dir=asc",
            srv.base_url
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("page1")
        .text()
        .await
        .expect("html");
    assert!(page1.contains("Next Friends"));
    assert!(page1.contains("of 55 App Friends (page 1 / 2)"));
    assert!(page1.contains("value=\"bytes\" selected"));
    assert!(
        page1.contains("sort=bytes&dir=asc&page=1&friends_page=2"),
        "friends pagination must preserve sort direction"
    );

    let page2 = srv
        .client
        .get(format!(
            "{}/admin?tab=users&sort=bytes&friends_page=2",
            srv.base_url
        ))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("page2")
        .text()
        .await
        .expect("html");
    assert!(page2.contains("Prev Friends"));
    assert!(page2.contains("Showing 51–55 of 55 App Friends (page 2 / 2)"));
}

fn extract_user_row_order(html: &str) -> Vec<String> {
    let marker = "data-user-row=\"";
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(idx) = rest.find(marker) {
        let after = &rest[idx + marker.len()..];
        let Some(end) = after.find('"') else {
            break;
        };
        out.push(after[..end].to_string());
        rest = &after[end..];
    }
    out
}

fn extract_user_row_html<'a>(html: &'a str, pubkey: &str) -> &'a str {
    let start_marker = format!("<tr data-user-row=\"{pubkey}\">");
    let start = html
        .find(&start_marker)
        .unwrap_or_else(|| panic!("row missing for {pubkey}"));
    let after = &html[start..];
    let end = after.find("</tr>").expect("row closing tag");
    &after[..end]
}

#[tokio::test]
async fn admin_users_inactive_free_expiry_display_and_exemptions() {
    let (_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.storage.inactive_free_account_days = 90;
    cfg.security.admin_token_hash = hash_admin_token("exp-secret").expect("hash");
    let srv = TestServer::start(cfg).await;
    let db = &srv.state.db;

    let pk_active_free = format!("{:064x}", 1);
    let pk_free_with_write = format!("{:064x}", 2);
    let pk_free_overdue = format!("{:064x}", 3);
    let pk_suspended_free = format!("{:064x}", 4);
    let pk_hybrid_free = format!("{:064x}", 5);
    let pk_perm_pro = format!("{:064x}", 6);

    // 2027-01-01 00:00 UTC (non-leap year: +90d = 2027-04-01 00:00 UTC)
    let t_base = 1_798_761_600u64;
    // 2027-01-11 00:00 UTC (+90d = 2027-04-11 00:00 UTC)
    let t_write = t_base + 10 * 86_400;
    // 2026-01-01 00:00 UTC (+90d = 2026-04-01 00:00 UTC, overdue relative to 2026-12+)
    let t_old = 1_767_225_600u64;

    db.register_or_upgrade_user(
        &srv.state.config,
        &pk_active_free,
        "free",
        None,
        None,
        "pow",
        t_base,
    )
    .expect("active free");
    db.register_or_upgrade_user(
        &srv.state.config,
        &pk_free_with_write,
        "free",
        None,
        None,
        "pow",
        t_base,
    )
    .expect("free with write");
    // Direct slot write extends latest_write_ts (and thus inactive_delete_at) by 10 days.
    db.put_slot(
        &srv.state.config,
        &pk_free_with_write,
        "wot",
        b"fresh-data",
        &human_money_postbox::db::ConditionalPrecondition::None,
        t_write,
    )
    .expect("put slot");
    // Media upload at t_base followed by a foreign read at t_base + 40d must NOT reset deletion date.
    let media_id = "ab".repeat(32);
    db.put_media(
        &srv.state.config,
        &pk_active_free,
        &media_id,
        b"img-bytes",
        &human_money_postbox::db::ConditionalPrecondition::None,
        t_base,
    )
    .expect("put media");
    db.touch_media_access(&media_id, t_base + 40 * 86_400)
        .expect("touch media");

    db.register_or_upgrade_user(
        &srv.state.config,
        &pk_free_overdue,
        "free",
        None,
        None,
        "pow",
        t_old,
    )
    .expect("overdue free");
    db.register_or_upgrade_user(
        &srv.state.config,
        &pk_suspended_free,
        "free",
        None,
        None,
        "pow",
        t_base,
    )
    .expect("suspended free");
    db.set_user_status(
        &pk_suspended_free,
        human_money_postbox::db::AccountStatus::Suspended,
        t_base,
    )
    .expect("suspend");
    db.register_or_upgrade_user(
        &srv.state.config,
        &pk_hybrid_free,
        "free",
        None,
        None,
        "pow",
        t_base,
    )
    .expect("hybrid free");
    db.put_admin_members(
        &srv.state.config,
        "card",
        std::slice::from_ref(&pk_hybrid_free),
        t_base,
    )
    .expect("add member");
    db.register_or_upgrade_user(
        &srv.state.config,
        &pk_perm_pro,
        "pro",
        None,
        None,
        "admin",
        t_base,
    )
    .expect("perm pro");

    let users = db
        .list_admin_users(&srv.state.config, t_base)
        .expect("list");
    let find_user = |pk: &str| users.iter().find(|u| u.pubkey == pk).expect("user present");
    assert_eq!(
        find_user(&pk_active_free).inactive_delete_at,
        Some(t_base + 90 * 86_400)
    );
    assert_eq!(
        find_user(&pk_free_with_write).inactive_delete_at,
        Some(t_write + 90 * 86_400)
    );
    assert_eq!(
        find_user(&pk_free_overdue).inactive_delete_at,
        Some(t_old + 90 * 86_400)
    );
    assert_eq!(find_user(&pk_suspended_free).inactive_delete_at, None);
    assert_eq!(find_user(&pk_hybrid_free).inactive_delete_at, None);
    assert_eq!(find_user(&pk_perm_pro).inactive_delete_at, None);

    let (cookie, _csrf) = login_admin_ui(&srv, "exp-secret").await;
    let html_de = srv
        .client
        .get(format!("{}/admin?tab=users&lang=de", srv.base_url))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("html de")
        .text()
        .await
        .expect("text de");

    let row_active = extract_user_row_html(&html_de, &pk_active_free);
    assert!(
        row_active.contains("Inaktiv-Löschung: 2027-04-01 00:00 UTC"),
        "expected inactivity deletion date, got: {row_active}"
    );
    assert!(!row_active.contains("Dauerhaft"));

    let row_write = extract_user_row_html(&html_de, &pk_free_with_write);
    assert!(
        row_write.contains("Inaktiv-Löschung: 2027-04-11 00:00 UTC"),
        "write activity must shift displayed deletion date, got: {row_write}"
    );

    let row_overdue = extract_user_row_html(&html_de, &pk_free_overdue);
    assert!(
        row_overdue.contains("Inaktiv-Löschung: 2026-04-01 00:00 UTC (überfällig)"),
        "overdue free account must be marked overdue, got: {row_overdue}"
    );

    for exempt_pk in [&pk_suspended_free, &pk_hybrid_free, &pk_perm_pro] {
        let row = extract_user_row_html(&html_de, exempt_pk);
        assert!(
            row.contains("Läuft ab: Dauerhaft"),
            "exempt {exempt_pk} must stay Permanent: {row}"
        );
    }

    // When inactive_free_account_days = 0, free accounts truly become Permanent.
    let mut cfg_zero = base_hybrid_config(&admin_pk);
    cfg_zero.storage.inactive_free_account_days = 0;
    cfg_zero.security.admin_token_hash = hash_admin_token("exp-zero").expect("hash");
    let srv_zero = TestServer::start(cfg_zero).await;
    srv_zero
        .state
        .db
        .register_or_upgrade_user(
            &srv_zero.state.config,
            &pk_active_free,
            "free",
            None,
            None,
            "pow",
            t_base,
        )
        .expect("free zero");
    let summary = srv_zero
        .state
        .db
        .get_admin_user_summary(&srv_zero.state.config, &pk_active_free, t_base)
        .expect("summary")
        .expect("some");
    assert_eq!(summary.inactive_delete_at, None);
}

#[tokio::test]
async fn admin_users_sort_asc_desc_and_link_preservation() {
    let (_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.storage.inactive_free_account_days = 90;
    cfg.security.admin_token_hash = hash_admin_token("dir-secret").expect("hash");
    let srv = TestServer::start(cfg).await;
    let db = &srv.state.db;

    let pk_a = format!("{:064x}", 0x10); // created earliest (t0), activity middle (t0+15d), smallest bytes (10), inactive_delete_at = t0+105d
    let pk_b = format!("{:064x}", 0x20); // created middle (t0+10d), activity earliest (t0+10d), largest bytes (500), fixed pro expiry = t0+30d
    let pk_c = format!("{:064x}", 0x30); // created latest (t0+20d), activity latest (t0+20d), medium bytes (100), permanent pro (None)

    let t0 = 1_798_761_600u64;
    db.register_or_upgrade_user(&srv.state.config, &pk_a, "free", None, None, "pow", t0)
        .expect("pk_a");
    // Write pk_a's slot at t0+15d so `activity` order (b < a < c) differs from `created` order (a < b < c).
    db.put_slot(
        &srv.state.config,
        &pk_a,
        "wot",
        &[b'a'; 10],
        &human_money_postbox::db::ConditionalPrecondition::None,
        t0 + 15 * 86_400,
    )
    .expect("slot a");

    db.register_or_upgrade_user(
        &srv.state.config,
        &pk_b,
        "pro",
        None,
        Some(20),
        "admin",
        t0 + 10 * 86_400,
    )
    .expect("pk_b");
    db.put_slot(
        &srv.state.config,
        &pk_b,
        "wot",
        &vec![b'b'; 500],
        &human_money_postbox::db::ConditionalPrecondition::None,
        t0 + 10 * 86_400,
    )
    .expect("slot b");

    db.register_or_upgrade_user(
        &srv.state.config,
        &pk_c,
        "pro",
        None,
        None,
        "admin",
        t0 + 20 * 86_400,
    )
    .expect("pk_c");
    db.put_slot(
        &srv.state.config,
        &pk_c,
        "wot",
        &[b'c'; 100],
        &human_money_postbox::db::ConditionalPrecondition::None,
        t0 + 20 * 86_400,
    )
    .expect("slot c");

    let (cookie, _csrf) = login_admin_ui(&srv, "dir-secret").await;
    let fetch = |qs: &str| {
        let client = srv.client.clone();
        let url = format!("{}/admin?tab=users&{qs}", srv.base_url);
        let cookie = cookie.clone();
        async move {
            client
                .get(url)
                .header(reqwest::header::COOKIE, cookie)
                .send()
                .await
                .expect("get users")
                .text()
                .await
                .expect("html")
        }
    };

    // created default = desc (newest first), asc = oldest first
    assert_eq!(
        extract_user_row_order(&fetch("sort=created").await),
        vec![pk_c.clone(), pk_b.clone(), pk_a.clone()]
    );
    assert_eq!(
        extract_user_row_order(&fetch("sort=created&dir=asc").await),
        vec![pk_a.clone(), pk_b.clone(), pk_c.clone()]
    );

    // bytes default = desc (largest first), asc = smallest first
    assert_eq!(
        extract_user_row_order(&fetch("sort=bytes").await),
        vec![pk_b.clone(), pk_c.clone(), pk_a.clone()]
    );
    let bytes_asc_html = fetch("sort=bytes&dir=asc").await;
    assert_eq!(
        extract_user_row_order(&bytes_asc_html),
        vec![pk_a.clone(), pk_c.clone(), pk_b.clone()]
    );
    assert!(bytes_asc_html.contains("option value=\"asc\" selected"));
    assert!(bytes_asc_html.contains("dir=asc&amp;lang=de"));

    // activity desc vs asc (distinct from created order: b=t0+10d < a=t0+15d < c=t0+20d)
    assert_eq!(
        extract_user_row_order(&fetch("sort=activity&dir=desc").await),
        vec![pk_c.clone(), pk_a.clone(), pk_b.clone()]
    );
    assert_eq!(
        extract_user_row_order(&fetch("sort=activity&dir=asc").await),
        vec![pk_b.clone(), pk_a.clone(), pk_c.clone()]
    );

    // expiry default = asc (pro t0+30d < free inactive t0+105d < permanent None)
    assert_eq!(
        extract_user_row_order(&fetch("sort=expiry").await),
        vec![pk_b.clone(), pk_a.clone(), pk_c.clone()]
    );
    assert_eq!(
        extract_user_row_order(&fetch("sort=expiry&dir=desc").await),
        vec![pk_c.clone(), pk_a.clone(), pk_b.clone()]
    );
}

#[tokio::test]
async fn admin_users_stale_raw_admin_tooltip_does_not_blame_zero_config() {
    let (_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.storage.inactive_free_account_days = 90;
    cfg.lock.enabled = false;
    cfg.security.admin_token_hash = hash_admin_token("tip-secret").expect("hash");
    let srv = TestServer::start(cfg).await;

    let pk = format!("{:064x}", 0x42);
    let t0 = 1_798_761_600u64;
    srv.state
        .db
        .register_or_upgrade_user(&srv.state.config, &pk, "free", None, None, "pow", t0)
        .expect("register");
    // Raw ADMIN_MEMBERS entry on disabled "lock" channel: protects from deletion while is_admin_member is false.
    srv.state
        .db
        .put_admin_members(&srv.state.config, "lock", std::slice::from_ref(&pk), t0)
        .expect("add lock member");

    let (cookie, _csrf) = login_admin_ui(&srv, "tip-secret").await;
    let html = srv
        .client
        .get(format!("{}/admin?tab=users&lang=de", srv.base_url))
        .header(reqwest::header::COOKIE, &cookie)
        .send()
        .await
        .expect("get users")
        .text()
        .await
        .expect("html");
    let row = extract_user_row_html(&html, &pk);
    assert!(row.contains("Läuft ab: Dauerhaft"), "row: {row}");
    assert!(
        !row.contains("inactive_free_account_days = 0"),
        "must not falsely blame disabled config when value is 90: {row}"
    );
    assert!(row.contains("ausgenommen"), "row: {row}");
}

#[tokio::test]
async fn send_webhook_posts_payload_and_rejects_redirect_and_500() {
    // 1. 200 OK with Bearer header
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.expect("read");
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write");
        req
    });
    let url = format!("http://{}/alert", addr);
    send_webhook(&url, "ntfy", "tok123", "Svc", "MyTitle", "MyBody", 42)
        .await
        .expect("200 webhook");
    let captured = server.await.expect("join");
    assert!(captured.starts_with("POST /alert HTTP/1.1\r\n"));
    assert!(captured.contains("Authorization: Bearer tok123\r\n"));
    assert!(captured.contains("Title: MyTitle\r\n"));
    assert!(captured.ends_with("\r\n\r\nMyBody"));

    // 2. 302 redirect rejected
    let listener302 = TcpListener::bind("127.0.0.1:0").await.expect("bind 302");
    let addr302 = listener302.local_addr().expect("addr 302");
    tokio::spawn(async move {
        let (mut sock, _) = listener302.accept().await.expect("accept");
        let mut buf = vec![0u8; 1024];
        let n = sock.read(&mut buf).await.expect("read");
        assert!(n > 0);
        sock.write_all(
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .expect("write");
    });
    let err302 = send_webhook(
        &format!("http://{}/redir", addr302),
        "json",
        "",
        "Svc",
        "T",
        "B",
        42,
    )
    .await
    .expect_err("302 must fail");
    assert_eq!(
        err302,
        "Webhook returned redirect HTTP 302 (redirects are rejected)"
    );

    // 3. 500 rejected
    let listener500 = TcpListener::bind("127.0.0.1:0").await.expect("bind 500");
    let addr500 = listener500.local_addr().expect("addr 500");
    tokio::spawn(async move {
        let (mut sock, _) = listener500.accept().await.expect("accept");
        let mut buf = vec![0u8; 1024];
        let n = sock.read(&mut buf).await.expect("read");
        assert!(n > 0);
        sock.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("write");
    });
    let err500 = send_webhook(
        &format!("http://{}/fail", addr500),
        "json",
        "",
        "Svc",
        "T",
        "B",
        42,
    )
    .await
    .expect_err("500 must fail");
    assert_eq!(err500, "Webhook returned HTTP 500");

    // 4. IPv6 literal webhook emits single-bracketed Host header & RFC-2047 UTF-8 Title
    let v6_listener = match TcpListener::bind("[::1]:0").await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Skipping IPv6 webhook loopback check (no IPv6 loopback): {e}");
            return;
        }
    };
    let v6_addr = v6_listener.local_addr().expect("v6 addr");
    let v6_srv = tokio::spawn(async move {
        let (mut sock, _) = v6_listener.accept().await.expect("v6 accept");
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.expect("v6 read");
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("v6 write");
        req
    });
    let v6_url = format!("http://[::1]:{}/hook", v6_addr.port());
    send_webhook(&v6_url, "ntfy", "", "Svc", "Übersicht — Test", "ok", 42)
        .await
        .expect("ipv6 webhook");
    let v6_req = v6_srv.await.expect("v6 join");
    let expected_host = format!("Host: [::1]:{}\r\n", v6_addr.port());
    assert!(
        v6_req.contains(&expected_host),
        "expected single-bracketed Host header {:?}, got:\n{}",
        expected_host,
        v6_req
    );
    assert!(
        v6_req.contains("Title: =?UTF-8?B?"),
        "expected RFC-2047 encoded Title header, got:\n{}",
        v6_req
    );
}

#[tokio::test]
async fn admin_test_mail_returns_400_when_enabled_without_target_and_health_exempt_on_loopback() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.notifications.enabled = true;
    cfg.notifications.admin_email.clear();
    cfg.notifications.webhook_url.clear();
    cfg.security.ip_requests_per_minute = 1;
    let srv = TestServer::start(cfg).await;

    // 1. POST ?admin_test_mail with enabled=true but no target -> 400 (SPEC §2.2.7)
    let now = unix_now() as i64;
    let nonce = random_hex(16);
    let msg = format_admin_post_test_mail_message(now, &nonce, &sha256_hex(b""));
    let mut req = srv
        .client
        .post(format!("{}/sync?admin_test_mail", srv.base_url));
    for (k, v) in sign_admin_headers(&admin_sk, &msg, now, &nonce) {
        req = req.header(k, v);
    }
    let resp = req.send().await.expect("admin_test_mail");
    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = resp.json().await.expect("json");
    assert_eq!(
        body["error"].as_str(),
        Some("No notification target configured (set notifications.admin_email and/or notifications.webhook_url)")
    );

    // 2. Loopback GET /health remains 200 even after IP bucket is exhausted (ip_requests_per_minute=1)
    let health = srv
        .client
        .get(format!("{}/health", srv.base_url))
        .send()
        .await
        .expect("GET /health");
    assert_eq!(health.status().as_u16(), 200);
}

#[tokio::test]
async fn partial_dual_channel_failure_advances_alert_cooldown() {
    let (_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.notifications.enabled = true;
    cfg.notifications.admin_email = "ops@example.org".to_string();
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    // Broken webhook listener returns 500
    let listener500 = TcpListener::bind("127.0.0.1:0").await.expect("bind 500");
    let addr500 = listener500.local_addr().expect("addr 500");
    tokio::spawn(async move {
        let (mut sock, _) = listener500.accept().await.expect("accept");
        let mut buf = vec![0u8; 2048];
        let n = sock.read(&mut buf).await.expect("read webhook request");
        assert!(n > 0);
        sock.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("write 500");
    });
    cfg.notifications.webhook_url = format!("http://{}/hook", addr500);
    cfg.notifications.storage_warn_percent = 1;
    // Set storage cap small so storage_high triggers via db_file_bytes
    cfg.storage.max_total_storage_mb = 1;
    cfg.storage.max_free_pool_mb = 1;
    let srv = TestServer::start(cfg).await;
    // Trigger storage_high via an actual stored slot exceeding 1% of 1 MiB (~32 KiB).
    let now = unix_now();
    let (u_sk, u_pk) = gen_keypair();
    let m_body = serde_json::to_vec(&serde_json::json!({ "pubkeys": [u_pk] })).unwrap();
    let m_nonce = random_hex(16);
    let m_sig = hex::encode(
        _sk.sign(
            human_money_postbox::crypto::format_admin_put_members_message(
                "card",
                now as i64,
                &m_nonce,
                &sha256_hex(&m_body),
            )
            .as_bytes(),
        )
        .to_bytes(),
    );
    assert_eq!(
        srv.client
            .put(format!("{}/sync.php?members&channel=card", srv.base_url))
            .header("X-Drop-Pubkey", &admin_pk)
            .header("X-Drop-Timestamp", now.to_string())
            .header("X-Drop-Nonce", &m_nonce)
            .header("X-Drop-Signature", &m_sig)
            .body(m_body)
            .send()
            .await
            .expect("put members")
            .status()
            .as_u16(),
        200
    );
    let big_slot = vec![0x42u8; 32 * 1024];
    srv.state
        .db
        .put_slot(
            &srv.state.config,
            &u_pk,
            "card",
            &big_slot,
            &human_money_postbox::db::ConditionalPrecondition::None,
            now,
        )
        .expect("put slot");
    let _ = u_sk;
    let snap = srv
        .state
        .collect_ops_snapshot_async(now)
        .await
        .expect("snap");
    assert!(
        snap.used_bytes >= 32 * 1024,
        "used_bytes={}",
        snap.used_bytes
    );
    run_notification_pass(&srv.state, now).await;
    let nstate = srv.state.db.load_notification_state().expect("load nstate");
    assert_eq!(
        nstate.last_alert_sent.get("storage_high"),
        Some(&now),
        "nstate={:?} max_bytes={} used_bytes={}",
        nstate,
        snap.max_bytes,
        snap.used_bytes
    );
    assert!(!nstate.last_alert_failed.contains_key("storage_high"));
    assert!(nstate
        .last_error
        .as_deref()
        .is_some_and(|e| e.contains("Webhook returned HTTP 500")));
}
