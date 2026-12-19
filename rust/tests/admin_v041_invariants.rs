mod common;
use common::*;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::Signer as _;
use human_money_postbox::crypto::{
    format_delete_account_message, hash_admin_token, random_hex, unix_now,
};
use human_money_postbox::db::{AccountStatus, DbError, ExpiryUpdate, LabelUpdate};
use tower::ServiceExt;

async fn admin_ui_login(srv: &TestServer, secret: &str) -> (String, String) {
    let ticket = fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
    let login_resp = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", secret), ("ticket", ticket.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status().as_u16(), 303);
    let sc = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    let sess_cookie = sc.split(';').next().unwrap().to_string();
    let dash = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf = dash
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("CSRF token in dashboard")
        .to_string();
    (sess_cookie, csrf)
}

#[tokio::test]
async fn suspended_self_delete_wipes_data_and_blocks_reregistration() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.registration_gates = vec!["email".to_string(), "open".to_string()];
    let srv = TestServer::start(cfg).await;
    let now = unix_now();

    let valid_label = format!("v1:{}", URL_SAFE_NO_PAD.encode([7u8; 32]));
    srv.state
        .db
        .register_or_upgrade_user_admin(
            &srv.state.config,
            &user_pk,
            "pro",
            Some("ban-test@example.org"),
            ExpiryUpdate::ExtendOrSetDays(30),
            LabelUpdate::Set(valid_label),
            now,
        )
        .unwrap();

    // Put slot + media while active
    let mut put_req = srv.client.put(format!("{}/sync.php", srv.base_url));
    for (k, v) in sign_member_headers(&user_sk, "PUT", "card", "", now as i64, b"card-blob") {
        put_req = put_req.header(k, v);
    }
    assert_eq!(
        put_req
            .body(b"card-blob".to_vec())
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Suspend user
    srv.state
        .db
        .set_user_status(&user_pk, AccountStatus::Suspended, now)
        .unwrap();

    // Suspended user attempts self-deletion via DELETE ?account
    let del_nonce = random_hex(16);
    let del_sig = hex::encode(
        user_sk
            .sign(format_delete_account_message(now as i64, &del_nonce).as_bytes())
            .to_bytes(),
    );
    let del_resp = srv
        .client
        .delete(format!("{}/sync.php?account", srv.base_url))
        .header("X-Drop-Pubkey", &user_pk)
        .header("X-Drop-Timestamp", (now as i64).to_string())
        .header("X-Drop-Nonce", del_nonce)
        .header("X-Drop-Signature", del_sig)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status().as_u16(), 200);

    // Data & PII wiped, but empty Suspended marker retained
    let rec = srv.state.db.get_registered_user(&user_pk).unwrap().unwrap();
    assert_eq!(rec.status, AccountStatus::Suspended);
    assert!(rec.encrypted_contact_email.is_none());
    assert!(rec.encrypted_admin_label.is_none());
    assert_eq!(
        srv.state
            .db
            .admin_status(&srv.state.config, now)
            .unwrap()
            .slot_count,
        0
    );

    // Re-registration with same pubkey OR same email on new key is blocked 403
    let err_same_pk = srv
        .state
        .db
        .register_or_upgrade_user(&srv.state.config, &user_pk, "free", None, None, "open", now)
        .unwrap_err();
    assert!(matches!(err_same_pk, DbError::Http { status: 403, .. }));

    let (_other_sk, other_pk) = gen_keypair();
    let err_same_email = srv
        .state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &other_pk,
            "free",
            Some("ban-test@example.org"),
            None,
            "email",
            now,
        )
        .unwrap_err();
    assert!(matches!(err_same_email, DbError::Http { status: 403, .. }));
}

#[tokio::test]
async fn suspended_user_public_slot_and_media_reads_return_404_and_recover() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    let now = unix_now();

    srv.state
        .db
        .register_or_upgrade_user(&srv.state.config, &user_pk, "free", None, None, "open", now)
        .unwrap();

    let mut put_req = srv.client.put(format!("{}/sync.php", srv.base_url));
    for (k, v) in sign_member_headers(&user_sk, "PUT", "card", "", now as i64, b"public-card") {
        put_req = put_req.header(k, v);
    }
    assert_eq!(
        put_req
            .body(b"public-card".to_vec())
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let media_id = "aa".repeat(32);
    let mut media_req = srv.client.put(format!("{}/sync.php", srv.base_url));
    for (k, v) in sign_member_headers(
        &user_sk,
        "PUT",
        "media",
        &media_id,
        now as i64,
        b"img-bytes",
    ) {
        media_req = media_req.header(k, v);
    }
    assert_eq!(
        media_req
            .body(b"img-bytes".to_vec())
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let data_dir = &srv.state.config.server.data_dir;
    let read_url = format!("{}/{}/{}.card.bin", srv.base_url, data_dir, user_pk);
    let media_url = format!("{}/{}/{}.media.bin", srv.base_url, data_dir, media_id);
    for url in [&read_url, &media_url] {
        assert_eq!(
            srv.client.get(url).send().await.unwrap().status().as_u16(),
            200
        );
    }

    srv.state
        .db
        .set_user_status(&user_pk, AccountStatus::Suspended, now)
        .unwrap();
    for url in [&read_url, &media_url] {
        assert_eq!(
            srv.client.get(url).send().await.unwrap().status().as_u16(),
            404
        );
    }

    srv.state
        .db
        .set_user_status(&user_pk, AccountStatus::Active, now)
        .unwrap();
    for url in [&read_url, &media_url] {
        assert_eq!(
            srv.client.get(url).send().await.unwrap().status().as_u16(),
            200
        );
    }
}

#[tokio::test]
async fn hybrid_suspension_blocks_sync_and_locks_and_admin_delete_clears_members() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (hybrid_sk, hybrid_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.enabled = true;
    let srv = TestServer::start(cfg).await;
    let now = unix_now();

    srv.state
        .db
        .put_admin_members(
            &srv.state.config,
            "card",
            std::slice::from_ref(&hybrid_pk),
            now,
        )
        .unwrap();
    srv.state
        .db
        .put_admin_members(
            &srv.state.config,
            "lock",
            std::slice::from_ref(&hybrid_pk),
            now,
        )
        .unwrap();
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &hybrid_pk,
            "free",
            None,
            None,
            "open",
            now,
        )
        .unwrap();

    // Hybrid effective_profile reflects higher friends profile (25 MiB)
    let summary = srv
        .state
        .db
        .get_admin_user_summary(&srv.state.config, &hybrid_pk, now)
        .unwrap()
        .unwrap();
    assert_eq!(summary.effective_profile, "friends");
    assert!(summary.is_admin_member);

    // Suspend -> both PUT card and lock_ticket MUST fail 403 despite ADMIN_MEMBERS
    srv.state
        .db
        .set_user_status(&hybrid_pk, AccountStatus::Suspended, now)
        .unwrap();

    let mut put_req = srv.client.put(format!("{}/sync.php", srv.base_url));
    for (k, v) in sign_member_headers(&hybrid_sk, "PUT", "card", "", now as i64, b"blocked") {
        put_req = put_req.header(k, v);
    }
    assert_eq!(
        put_req
            .body(b"blocked".to_vec())
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    let q_ok = humoco_proto::encode_quarter(2030, 4).unwrap();
    let (tkt_code, _) = fetch_ticket_signed(&srv, &hybrid_sk, [0x11; 32], q_ok).await;
    assert_eq!(tkt_code, 403);

    // Admin delete clears REGISTERED_USERS AND ADMIN_MEMBERS
    let del_outcome = srv.state.db.delete_account_as_admin(&hybrid_pk).unwrap();
    assert!(del_outcome.deleted_account);
    assert_eq!(del_outcome.deleted_admin_members, 2);
    assert!(srv
        .state
        .db
        .list_admin_members_summary()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn profile_update_respects_expiry_mode_preserves_suspended_and_label_keep() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (_user_sk, user_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    let now = unix_now();
    let label = format!("v1:{}", URL_SAFE_NO_PAD.encode([9u8; 32]));

    srv.state
        .db
        .register_or_upgrade_user_admin(
            &srv.state.config,
            &user_pk,
            "friends",
            None,
            ExpiryUpdate::ExtendOrSetDays(300),
            LabelUpdate::Set(label.clone()),
            now,
        )
        .unwrap();
    srv.state
        .db
        .set_user_status(&user_pk, AccountStatus::Suspended, now)
        .unwrap();

    // Switching profile to "pro" with ExtendOrSetDays(7) must NOT stack 300+7=307,
    // must NOT unsuspend the user, and LabelUpdate::Keep must preserve encrypted_admin_label!
    let updated = srv
        .state
        .db
        .register_or_upgrade_user_admin(
            &srv.state.config,
            &user_pk,
            "pro",
            None,
            ExpiryUpdate::ExtendOrSetDays(7),
            LabelUpdate::Keep,
            now,
        )
        .unwrap();
    assert_eq!(updated.status, AccountStatus::Suspended);
    assert_eq!(updated.valid_until, Some(now + 7 * 86_400));
    assert_eq!(updated.encrypted_admin_label, Some(label));
    assert_eq!(updated.registration_gate, "admin");
}

#[tokio::test]
async fn admin_login_failure_throttle_and_audit_omits_failed_logins() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let admin_secret = "correct-admin-secret";
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.ip_requests_per_minute = 100;
    cfg.security.admin_token_hash = hash_admin_token(admin_secret).unwrap();
    let srv = TestServer::start(cfg).await;

    for i in 0..5 {
        let ticket =
            fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
        let r = srv
            .client
            .post(format!("{}/admin/login", srv.base_url))
            .form(&[("token", format!("wrong-{}", i)), ("ticket", ticket)])
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.headers().get("location").unwrap().to_str().unwrap(),
            "/admin?e=invalid"
        );
    }

    // 6th attempt (even with correct token) is locked out for 5m via ?e=rate!
    let blocked_ticket =
        fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
    let blocked = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", admin_secret), ("ticket", blocked_ticket.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(
        blocked.headers().get("location").unwrap().to_str().unwrap(),
        "/admin?e=rate"
    );

    // Failed unauthenticated logins must NOT write to redb AUDIT_LOG
    assert!(srv.state.db.list_audit_log().unwrap().is_empty());
}

#[tokio::test]
async fn admin_label_validation_zero_pii_never_on_register_and_deleted_with_account() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (_user_sk, user_pk) = gen_keypair();
    let admin_secret = "label-admin-secret";
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.registration_gates = vec!["open".to_string()];
    cfg.security.admin_token_hash = hash_admin_token(admin_secret).unwrap();
    let srv = TestServer::start(cfg).await;
    let now = unix_now();

    // Reject invalid label formats
    let bad_err = srv
        .state
        .db
        .register_or_upgrade_user_admin(
            &srv.state.config,
            &user_pk,
            "free",
            None,
            ExpiryUpdate::SetPermanent,
            LabelUpdate::Set("plaintext-not-allowed".to_string()),
            now,
        )
        .unwrap_err();
    assert!(matches!(bad_err, DbError::Http { status: 400, .. }));

    let valid_ct = format!("v1:{}", URL_SAFE_NO_PAD.encode([0xABu8; 32]));
    srv.state
        .db
        .register_or_upgrade_user_admin(
            &srv.state.config,
            &user_pk,
            "free",
            None,
            ExpiryUpdate::SetPermanent,
            LabelUpdate::Set(valid_ct.clone()),
            now,
        )
        .unwrap();

    // Public /register?key=... must NEVER render encrypted_admin_label
    let reg_html = srv
        .client
        .get(format!("{}/register?key={}", srv.base_url, user_pk))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!reg_html.contains(&valid_ct));

    // Inactivity maintenance prunes free account along with encrypted_admin_label
    srv.state
        .db
        .run_maintenance(&srv.state.config, now + 91 * 86_400)
        .unwrap();
    assert!(srv
        .state
        .db
        .get_registered_user(&user_pk)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn redeem_code_revocation_blocks_redemption_and_uses_session_flash() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (_user_sk, user_pk) = gen_keypair();
    let admin_secret = "code-admin-secret";
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.registration_gates = vec!["code".to_string()];
    cfg.security.admin_token_hash = hash_admin_token(admin_secret).unwrap();
    let srv = TestServer::start(cfg).await;
    let (sess_cookie, csrf) = admin_ui_login(&srv, admin_secret).await;

    let create_resp = srv
        .client
        .post(format!("{}/admin/codes", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("profile", "pro"),
            ("count", "2"),
            ("prefix", "TESTBATCH"),
        ])
        .send()
        .await
        .unwrap();
    let loc = create_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(loc, "/admin?tab=codes");

    let codes = srv.state.db.list_redeem_codes().unwrap();
    assert_eq!(codes.len(), 2);
    let target_code = codes[0].code.clone();

    // Revoke via POST /admin/codes/delete
    let del_resp = srv
        .client
        .post(format!("{}/admin/codes/delete", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[("csrf", csrf.as_str()), ("code", target_code.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status().as_u16(), 303);

    let err = srv
        .state
        .db
        .redeem_code_for_pubkey(&srv.state.config, &user_pk, &target_code, unix_now())
        .unwrap_err();
    assert!(matches!(err, DbError::Http { status: 404, .. }));
}

#[tokio::test]
async fn subpath_public_base_url_prefixes_forms_redirects_and_cookies() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.server.public_base_url = "https://sync.example.org/humoco".to_string();
    cfg.security.admin_token_hash = hash_admin_token("subpath-secret").unwrap();
    let srv = TestServer::start(cfg).await;

    let ticket = fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
    let login_resp = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", "subpath-secret"), ("ticket", ticket.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(
        login_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        "/humoco/admin"
    );
    let sc = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(sc.contains("Path=/humoco/admin"));
    assert!(sc.contains("; Secure"));

    let reg_html = srv
        .client
        .get(format!("{}/register", srv.base_url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(reg_html.contains("action=\"/humoco/register/redeem\""));
}

#[tokio::test]
async fn admin_lock_selftest_and_gc_live_and_audit_log() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let admin_secret = "lock-ops-secret";
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.enabled = true;
    cfg.security.admin_token_hash = hash_admin_token(admin_secret).unwrap();
    let srv = TestServer::start(cfg).await;
    let (sess_cookie, csrf) = admin_ui_login(&srv, admin_secret).await;

    let st_resp = srv
        .client
        .post(format!("{}/admin/lock/selftest", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[("csrf", csrf.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(st_resp.status().as_u16(), 303);

    let gc_resp = srv
        .client
        .post(format!("{}/admin/lock/gc", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[("csrf", csrf.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(gc_resp.status().as_u16(), 303);

    let audit = srv.state.db.list_audit_log().unwrap();
    assert!(audit.iter().any(|e| e.action == "lock_selftest"));
    assert!(audit.iter().any(|e| e.action == "lock_gc"));
}

#[tokio::test]
async fn enable_admin_ui_decoupled_from_enable_builtin_ui() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.enable_builtin_ui = false;
    cfg.mode.enable_admin_ui = true;
    cfg.security.admin_token_hash = hash_admin_token("decoupled-secret").unwrap();
    let srv = TestServer::start(cfg).await;

    assert_eq!(
        srv.client
            .get(format!("{}/register", srv.base_url))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    assert_eq!(
        srv.client
            .get(format!("{}/admin", srv.base_url))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Also verify X-Forwarded-Proto: https sets ; Secure when trusted_proxy_hops > 0
    let mut proxy_cfg = base_hybrid_config(&admin_pk);
    proxy_cfg.server.public_base_url = "http://127.0.0.1:8080".to_string();
    proxy_cfg.server.trusted_proxy_hops = 1;
    proxy_cfg.security.admin_token_hash = hash_admin_token("proxy-secret").unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    proxy_cfg.server.db_path = dir.path().join("proxy.redb");
    let mut state = human_money_postbox::state::AppState::from_config(proxy_cfg).unwrap();
    state.admin_login_ticket_min_age_secs = 0;
    state.admin_auth_fail_delay = std::time::Duration::ZERO;
    let ticket =
        human_money_postbox::crypto::create_admin_login_ticket(state.db.pepper(), unix_now());
    let app = human_money_postbox::build_router(state.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("x-forwarded-proto", "https")
                .body(Body::from(format!("token=proxy-secret&ticket={}", ticket)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let sc = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(sc.contains("; Secure"));
}

#[tokio::test]
async fn reencrypt_route_ignores_empty_ciphertext_and_updates_valid_label() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (_sk1, pk1) = gen_keypair();
    let (_sk2, pk2) = gen_keypair();
    let admin_secret = "reencrypt-secret";
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.admin_token_hash = hash_admin_token(admin_secret).unwrap();
    let srv = TestServer::start(cfg).await;
    let now = unix_now();

    let orig_ct1 = format!("v1:{}", URL_SAFE_NO_PAD.encode([0x11u8; 32]));
    let orig_ct2 = format!("v1:{}", URL_SAFE_NO_PAD.encode([0x22u8; 32]));
    let next_ct2 = format!("v1:{}", URL_SAFE_NO_PAD.encode([0x33u8; 32]));
    for (pk, ct) in [(&pk1, &orig_ct1), (&pk2, &orig_ct2)] {
        srv.state
            .db
            .register_or_upgrade_user_admin(
                &srv.state.config,
                pk,
                "free",
                None,
                ExpiryUpdate::SetPermanent,
                LabelUpdate::Set(ct.clone()),
                now,
            )
            .unwrap();
    }

    let (sess_cookie, csrf) = admin_ui_login(&srv, admin_secret).await;
    let payload = serde_json::json!([
        {"pubkey": pk1, "encrypted_admin_label": ""},
        {"pubkey": pk2, "encrypted_admin_label": next_ct2}
    ])
    .to_string();
    let resp = srv
        .client
        .post(format!("{}/admin/users/reencrypt", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[("csrf", csrf.as_str()), ("items_json", payload.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 303);

    let rec1 = srv.state.db.get_registered_user(&pk1).unwrap().unwrap();
    assert_eq!(
        rec1.encrypted_admin_label.as_deref(),
        Some(orig_ct1.as_str()),
        "empty ciphertext must never clear existing encrypted_admin_label"
    );
    let rec2 = srv.state.db.get_registered_user(&pk2).unwrap().unwrap();
    assert_eq!(
        rec2.encrypted_admin_label.as_deref(),
        Some(next_ct2.as_str()),
        "valid re-encrypted ciphertext must be persisted"
    );
}
