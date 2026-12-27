mod common;
use common::*;

use ed25519_dalek::SigningKey;
use human_money_postbox::config::Config;
use human_money_postbox::crypto::{
    create_pow_challenge, hash_admin_token, hmac_email, leading_zero_bits, random_hex, sha256_hex,
    sign_stateless_token, unix_now, SignedActionToken,
};
use human_money_postbox::db::{AccountStatus, AdminUserSummary, DbError};

#[tokio::test]
async fn test_s05_registration_prechecks_pow_replay_and_delete_binding() {
    use human_money_postbox::crypto::{
        create_pow_challenge, hmac_email, leading_zero_bits, sign_stateless_token,
        SignedActionToken,
    };
    use human_money_postbox::db::AccountStatus;
    use sha2::{Digest, Sha256};

    let (_, admin_pk) = gen_keypair();
    let (_, active_pk) = gen_keypair();
    let (_, suspended_pk) = gen_keypair();
    let (_, fresh_pk) = gen_keypair();
    let (_, pow_pk) = gen_keypair();

    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.registration_gates = vec!["email".to_string(), "pow".to_string(), "open".to_string()];
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    cfg.security.pow_difficulty_bits = 4;
    cfg.security.max_registrations_per_ipv4_24_per_day = 1;
    let srv = TestServer::start(cfg).await;
    let now = unix_now();

    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &active_pk,
            "free",
            None,
            None,
            "open",
            now,
        )
        .unwrap();
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &suspended_pk,
            "free",
            None,
            None,
            "open",
            now,
        )
        .unwrap();
    srv.state
        .db
        .set_user_status(&suspended_pk, AccountStatus::Suspended, now)
        .unwrap();

    // 1. Pre-check in /register/email: must NOT dispatch emails or burn the 1/day subnet slot
    for (pk, mail) in [
        (&active_pk, "victim1@example.org"),
        (&suspended_pk, "victim2@example.org"),
    ] {
        let resp = srv
            .client
            .post(format!("{}/register/email", srv.base_url))
            .form(&[("pubkey", pk.as_str()), ("email", mail)])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 303);
        let loc = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(
            loc.contains("err="),
            "Expected immediate rejection for existing key, got location: {loc}"
        );
    }
    assert!(
        srv.state.mailer.take_recorded().is_empty(),
        "Existing/suspended pubkeys must NEVER trigger confirmation emails"
    );

    // 2. Pre-check in /register/open and /register/pow: must NOT burn the 1/day subnet slot
    let open_dup = srv
        .client
        .post(format!("{}/register/open", srv.base_url))
        .form(&[("pubkey", active_pk.as_str())])
        .send()
        .await
        .unwrap();
    assert!(open_dup
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("err="));

    let solve_pow = |pk: &str| -> (String, String) {
        let chal = create_pow_challenge(srv.state.db.pepper(), pk, 4, unix_now());
        for n in 0u64..100_000 {
            let mut h = Sha256::new();
            h.update(chal.as_bytes());
            h.update(b":");
            h.update(n.to_string().as_bytes());
            if leading_zero_bits(&h.finalize()) >= 4 {
                return (chal, n.to_string());
            }
        }
        panic!("failed to solve 4-bit PoW");
    };

    let (act_chal, act_nonce) = solve_pow(&active_pk);
    let pow_dup = srv
        .client
        .post(format!("{}/register/pow", srv.base_url))
        .form(&[
            ("pubkey", active_pk.as_str()),
            ("challenge", act_chal.as_str()),
            ("nonce", act_nonce.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert!(pow_dup
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("err="));

    // Fresh user MUST still succeed using the untouched 1/day subnet slot
    let fresh_resp = srv
        .client
        .post(format!("{}/register/open", srv.base_url))
        .form(&[("pubkey", fresh_pk.as_str())])
        .send()
        .await
        .unwrap();
    assert!(
        fresh_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("msg="),
        "Subnet quota must NOT have been burned by already-registered keys"
    );

    // 3. PoW challenge must be strictly single-use across DELETE ?account + re-register
    let mut cfg_pow = base_hybrid_config(&admin_pk);
    cfg_pow.mode.registration_gates = vec!["pow".to_string()];
    cfg_pow.security.pow_difficulty_bits = 4;
    let srv_pow = TestServer::start(cfg_pow).await;

    let chal = create_pow_challenge(srv_pow.state.db.pepper(), &pow_pk, 4, unix_now());
    let mut pow_nonce = String::new();
    for n in 0u64..100_000 {
        let mut h = Sha256::new();
        h.update(chal.as_bytes());
        h.update(b":");
        h.update(n.to_string().as_bytes());
        if leading_zero_bits(&h.finalize()) >= 4 {
            pow_nonce = n.to_string();
            break;
        }
    }
    let p1 = srv_pow
        .client
        .post(format!("{}/register/pow", srv_pow.base_url))
        .form(&[
            ("pubkey", pow_pk.as_str()),
            ("challenge", chal.as_str()),
            ("nonce", pow_nonce.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert!(p1
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("msg="));

    srv_pow.state.db.delete_account_as_admin(&pow_pk).unwrap();
    let p_replay = srv_pow
        .client
        .post(format!("{}/register/pow", srv_pow.base_url))
        .form(&[
            ("pubkey", pow_pk.as_str()),
            ("challenge", chal.as_str()),
            ("nonce", pow_nonce.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert!(
        p_replay
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("err="),
        "Replayed PoW challenge must be rejected after account deletion"
    );

    // 4. /register/confirm must reject tokens when 'email' gate is disabled
    let mut cfg_no_email = base_hybrid_config(&admin_pk);
    cfg_no_email.mode.registration_gates = vec!["code".to_string()];
    let srv_no_email = TestServer::start(cfg_no_email).await;
    let (_, gate_pk) = gen_keypair();
    let tok = sign_stateless_token(
        srv_no_email.state.db.pepper(),
        &SignedActionToken {
            action: "confirm_register".to_string(),
            pubkey: gate_pk.clone(),
            email_hmac: hmac_email(srv_no_email.state.db.pepper(), "a@example.org"),
            contact_email: None,
            profile: "free".to_string(),
            exp: unix_now() + 600,
            jti: random_hex(16),
        },
    );
    let gate_res = srv_no_email
        .client
        .get(format!(
            "{}/register/confirm?token={}",
            srv_no_email.base_url, tok
        ))
        .send()
        .await
        .unwrap();
    assert!(gate_res.status().is_redirection() || gate_res.status().as_u16() == 403);
    assert!(
        srv_no_email
            .state
            .db
            .get_registered_user(&gate_pk)
            .unwrap()
            .is_none(),
        "/register/confirm must NOT activate users when email gate is disabled"
    );

    // 5. /register/delete-confirm must bind to current account email_hmac (block stale token after email update)
    let (_, del_pk) = gen_keypair();
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &del_pk,
            "free",
            Some("alice@example.org"),
            None,
            "email",
            unix_now(),
        )
        .unwrap();
    srv.client
        .post(format!("{}/register/delete-request", srv.base_url))
        .form(&[("pubkey", del_pk.as_str()), ("email", "alice@example.org")])
        .send()
        .await
        .unwrap();
    let del_mails = srv.state.mailer.take_recorded();
    assert_eq!(del_mails.len(), 1);
    let del_url = del_mails[0]
        .body
        .lines()
        .find(|l| l.starts_with("http://"))
        .unwrap()
        .trim()
        .to_string();

    // Admin updates contact email to bob@example.org -> old deletion token must NOT delete!
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &del_pk,
            "pro",
            Some("bob@example.org"),
            Some(30),
            "admin",
            unix_now(),
        )
        .unwrap();
    let stale_del = srv.client.get(&del_url).send().await.unwrap();
    assert!(stale_del
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("err="));
    let stale_del_token = del_url.split("token=").nth(1).unwrap();
    let stale_del_post = srv
        .client
        .post(format!("{}/register/delete-confirm", srv.base_url))
        .form(&[("token", stale_del_token)])
        .send()
        .await
        .unwrap();
    assert!(stale_del_post
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("err="));
    assert!(
        srv.state.db.get_registered_user(&del_pk).unwrap().is_some(),
        "Stale deletion token for old email must NOT delete account bound to new email"
    );

    // 6. Confirmation endpoints must enforce IP rate limiting
    let mut rl_cfg = base_hybrid_config(&admin_pk);
    rl_cfg.mode.registration_gates = vec!["email".to_string()];
    rl_cfg.email.enabled = true;
    rl_cfg.security.ip_requests_per_minute = 2;
    let rl_srv = TestServer::start(rl_cfg).await;
    for _ in 0..2 {
        let _ = rl_srv
            .client
            .get(format!(
                "{}/register/confirm?token=invalid",
                rl_srv.base_url
            ))
            .send()
            .await
            .unwrap();
    }
    let rl_hit = rl_srv
        .client
        .get(format!(
            "{}/register/delete-confirm?token=invalid",
            rl_srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(rl_hit.status().as_u16(), 429);
}

#[tokio::test]
async fn test_s05_admin_ui_duration_validation_cookie_and_panic_safety() {
    use human_money_postbox::crypto::hash_admin_token;

    let (_, admin_pk) = gen_keypair();
    let (_, target_pk) = gen_keypair();
    let raw_token = "super-admin-ui-secret-token";

    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.admin_token_hash = hash_admin_token(raw_token).unwrap();
    let srv = TestServer::start(cfg).await;

    // 1. Login to /admin
    let ticket = fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
    let login_resp = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", raw_token), ("ticket", ticket.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status().as_u16(), 303);
    let set_cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let sess_cookie = set_cookie.split(';').next().unwrap().to_string();

    // 2. Multiple Cookie headers (HTTP/2 style) must authenticate GET /admin
    let dash = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, "other_cookie=ignored")
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(dash.status().as_u16(), 200);
    let html = dash.text().await.unwrap();
    let csrf_marker = "name=\"csrf\" value=\"";
    let csrf = html
        .split(csrf_marker)
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("Authenticated /admin must render CSRF token")
        .to_string();

    // 3. Invalid non-empty duration_days must FAIL and NEVER grant permanent profile/code
    for bad_dur in ["0", "-5", "30d", "999999999999"] {
        let prof_resp = srv
            .client
            .post(format!("{}/admin/users/profile", srv.base_url))
            .header(reqwest::header::COOKIE, &sess_cookie)
            .form(&[
                ("csrf", csrf.as_str()),
                ("pubkey", target_pk.as_str()),
                ("profile", "pro"),
                ("duration_days", bad_dur),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(prof_resp.status().as_u16(), 303);
        let follow = srv
            .client
            .get(format!("{}/admin?tab=users", srv.base_url))
            .header(reqwest::header::COOKIE, &sess_cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            follow.contains("alert err"),
            "Invalid duration_days '{bad_dur}' must show an error flash alert"
        );
        assert!(
            srv.state
                .db
                .get_registered_user(&target_pk)
                .unwrap()
                .is_none(),
            "Invalid duration_days '{bad_dur}' must NOT register a permanent user"
        );

        let code_resp = srv
            .client
            .post(format!("{}/admin/codes", srv.base_url))
            .header(reqwest::header::COOKIE, &sess_cookie)
            .form(&[
                ("csrf", csrf.as_str()),
                ("profile", "pro"),
                ("count", "1"),
                ("duration_days", bad_dur),
                ("note", "bad"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(code_resp.status().as_u16(), 303);
        let code_follow = srv
            .client
            .get(format!("{}/admin?tab=codes", srv.base_url))
            .header(reqwest::header::COOKIE, &sess_cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            code_follow.contains("alert err"),
            "Invalid code duration_days '{bad_dur}' must show an error flash alert"
        );
        assert!(srv.state.db.list_redeem_codes().unwrap().is_empty());
    }

    // 4. Empty duration_days explicitly means permanent, positive integer means timed
    let ok_perm = srv
        .client
        .post(format!("{}/admin/users/profile", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("pubkey", target_pk.as_str()),
            ("profile", "pro"),
            ("duration_days", ""),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_perm.status().as_u16(), 303);
    let ok_follow = srv
        .client
        .get(format!("{}/admin?tab=users", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ok_follow.contains("alert ok"));
    assert!(srv
        .state
        .db
        .get_registered_user(&target_pk)
        .unwrap()
        .unwrap()
        .valid_until
        .is_none());
}

#[tokio::test]
async fn test_s05_admin_api_rate_limit_preauth_and_cache_control() {
    use human_money_postbox::crypto::hash_admin_token;

    let (_, admin_pk) = gen_keypair();
    let (_, target_pk) = gen_keypair();
    let bearer_secret = "argon2-admin-api-secret";

    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.api_bearer_token_hash = hash_admin_token(bearer_secret).unwrap();
    cfg.security.ip_requests_per_minute = 4;
    let srv = TestServer::start(cfg).await;

    // 1. Unauthenticated POST with invalid JSON / missing fields must return 401 BEFORE JSON parsing (never 400/422 schema leak)
    let no_auth_bad_json = srv
        .client
        .post(format!("{}/api/v1/admin/codes", srv.base_url))
        .header("Content-Type", "application/json")
        .body("{\"not_valid_schema\": true}")
        .send()
        .await
        .unwrap();
    assert_eq!(
        no_auth_bad_json.status().as_u16(),
        401,
        "Missing Authorization must fail 401 before JSON deserialization"
    );

    // 2. Wrong Bearer token with malformed JSON must return 403 BEFORE JSON parsing
    let bad_auth_bad_json = srv
        .client
        .post(format!(
            "{}/api/v1/admin/users/{}/profile",
            srv.base_url, target_pk
        ))
        .header("Authorization", "Bearer wrong-token")
        .header("Content-Type", "application/json")
        .body("{not-json")
        .send()
        .await
        .unwrap();
    assert_eq!(
        bad_auth_bad_json.status().as_u16(),
        403,
        "Invalid Bearer token must fail 403 before JSON deserialization"
    );

    // 3. Valid Bearer request succeeds and emits Cache-Control: no-store
    let ok_stats = srv
        .client
        .get(format!("{}/api/v1/admin/stats", srv.base_url))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_stats.status().as_u16(), 200);
    assert_eq!(
        ok_stats
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // 4. Oversized authenticated admin JSON payload (> 64 KiB) rejected cleanly with 413
    let huge_note = "A".repeat(80_000);
    let huge_resp = srv
        .client
        .post(format!("{}/api/v1/admin/codes", srv.base_url))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .json(&serde_json::json!({
            "profile": "pro",
            "note": huge_note
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(huge_resp.status().as_u16(), 413);

    // 5. Next request hits IP rate limit (4/min) -> 429 Too Many Requests (protects Argon2id from CPU DoS)
    let throttled = srv
        .client
        .get(format!("{}/api/v1/admin/stats", srv.base_url))
        .header("Authorization", "Bearer invalid-flood")
        .send()
        .await
        .unwrap();
    assert_eq!(
        throttled.status().as_u16(),
        429,
        "Admin API must enforce IP rate limiting before Argon2id verification"
    );
}

#[tokio::test]
async fn test_s05_recheck_admin_api_bounds_and_ui_session_hardening() {
    use human_money_postbox::crypto::hash_admin_token;

    let (_, admin_pk) = gen_keypair();
    let (_, target_pk) = gen_keypair();
    let api_secret = "recheck-admin-api-secret";
    let ui_secret = "recheck-admin-ui-secret";

    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.admin_token_hash = hash_admin_token(ui_secret).unwrap();
    cfg.security.api_bearer_token_hash = hash_admin_token(api_secret).unwrap();
    cfg.security.ip_requests_per_minute = 120;
    let srv = TestServer::start(cfg).await;

    // 1. POST /api/v1/admin/codes must reject count=0, count=501, duration_days=0, expires_in_days=0 with 400
    for bad_codes_payload in [
        serde_json::json!({ "profile": "pro", "count": 0 }),
        serde_json::json!({ "profile": "pro", "count": 501 }),
        serde_json::json!({ "profile": "pro", "count": 1, "duration_days": 0 }),
        serde_json::json!({ "profile": "pro", "count": 1, "expires_in_days": 0 }),
    ] {
        let resp = srv
            .client
            .post(format!("{}/api/v1/admin/codes", srv.base_url))
            .header("Authorization", format!("Bearer {}", api_secret))
            .json(&bad_codes_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            400,
            "POST /api/v1/admin/codes must reject {bad_codes_payload} with 400"
        );
    }
    assert!(
        srv.state.db.list_redeem_codes().unwrap().is_empty(),
        "Rejected /api/v1/admin/codes calls must NOT create any redeem codes"
    );

    // 2. POST /api/v1/admin/users/:pk/profile must reject duration_days=0 with 400
    let zero_dur_prof = srv
        .client
        .post(format!(
            "{}/api/v1/admin/users/{}/profile",
            srv.base_url, target_pk
        ))
        .header("Authorization", format!("Bearer {}", api_secret))
        .json(&serde_json::json!({ "profile": "pro", "duration_days": 0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        zero_dur_prof.status().as_u16(),
        400,
        "POST /api/v1/admin/users/:pk/profile must reject duration_days=0 with 400"
    );
    assert!(srv
        .state
        .db
        .get_registered_user(&target_pk)
        .unwrap()
        .is_none());

    // 3. /admin/login must emit Cache-Control: no-store on redirect carrying Set-Cookie
    let ticket = fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
    let login_resp = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", ui_secret), ("ticket", ticket.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status().as_u16(), 303);
    assert_eq!(
        login_resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "/admin/login redirect with Set-Cookie must emit Cache-Control: no-store"
    );
    let sess_cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let dash = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap();
    let html = dash.text().await.unwrap();
    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .to_string();

    // 4. POST /admin/codes with count=101 must fail with err= instead of silently clamping to 100
    let over_count = srv
        .client
        .post(format!("{}/admin/codes", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("profile", "pro"),
            ("count", "101"),
            ("duration_days", "30"),
            ("note", "over-limit"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(over_count.status().as_u16(), 303);
    assert_eq!(
        over_count
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let over_loc = over_count
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(
        over_loc, "/admin?tab=codes",
        "POST /admin/codes count=101 must redirect to /admin?tab=codes without URL error leakage"
    );
    let over_flash = srv
        .client
        .get(format!("{}/admin?tab=codes", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(over_flash.contains("alert err"));
    assert!(srv.state.db.list_redeem_codes().unwrap().is_empty());

    // 5. POST /admin/logout with wrong CSRF must NOT emit Set-Cookie clearing the admin session
    let bad_logout = srv
        .client
        .post(format!("{}/admin/logout", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[("csrf", "forged-csrf-token")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_logout.status().as_u16(), 303);
    assert!(
        bad_logout
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .is_none(),
        "Failed-CSRF /admin/logout must NOT emit Set-Cookie to clear session"
    );
    let dash_still_valid = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash_still_valid.contains("Authenticated Operator"));
}

#[tokio::test]
async fn test_s08_router_caps_form_body_and_preserves_large_slot_uploads() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (friend_sk, friend_pk) = gen_keypair();

    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.register_path = "/join".to_string();
    let srv = TestServer::start(cfg).await;
    let now_u = unix_now();
    let now = now_u as i64;
    srv.state
        .db
        .put_admin_members(
            &srv.state.config,
            "backup",
            std::slice::from_ref(&friend_pk),
            now_u,
        )
        .unwrap();

    // 1. Oversized form POST (> 64 KiB) to public web form must reject with 413 Payload Too Large
    let big_form = format!("pubkey={}", "a".repeat(256 * 1024));
    let form_resp = srv
        .client
        .post(format!("{}/join/open", srv.base_url))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(big_form)
        .send()
        .await
        .unwrap();
    assert_eq!(
        form_resp.status().as_u16(),
        413,
        "Oversized web form POST must be rejected at 64 KiB DefaultBodyLimit"
    );

    // 2. Large binary PUT /sync.php (> 64 KiB) still works up to channel quota
    let big_backup = vec![0x5Au8; 200_000];
    let mut put_req = srv.client.put(format!("{}/sync.php", srv.base_url));
    for (k, v) in sign_member_headers(&friend_sk, "PUT", "backup", "", now, &big_backup) {
        put_req = put_req.header(k, v);
    }
    let put_resp = put_req.body(big_backup).send().await.unwrap();
    assert_eq!(
        put_resp.status().as_u16(),
        200,
        "PUT /sync.php slot > 64 KiB must still succeed via streaming Body limit"
    );
}

#[test]
fn test_s08_deployment_hardening_invariants() {
    let dockerfile = include_str!("../../Dockerfile");
    assert!(dockerfile.contains("USER humoco"));
    assert!(
        dockerfile.contains("/var/lib/human-money-postbox/data"),
        "Dockerfile must pre-create /var/lib/human-money-postbox/data for non-root Docker volume ownership"
    );
    assert!(
        dockerfile.contains("chmod 0700 /var/lib/human-money-postbox/data"),
        "Dockerfile must restrict /var/lib/human-money-postbox/data permissions to 0700"
    );
    assert!(
        !dockerfile.contains(
            "chown -R humoco:humoco /var/lib/human-money-postbox /etc/human-money-postbox"
        ),
        "Dockerfile must not grant humoco user write ownership over /etc/human-money-postbox"
    );
    assert!(
        dockerfile.contains("humoco-proto"),
        "Dockerfile must copy humoco-proto via named BuildKit context"
    );
    assert!(
        dockerfile.contains("RUN cargo build --release --locked"),
        "Dockerfile must enforce cargo build --release --locked"
    );
    assert!(
        !dockerfile.contains("2>/dev/null || cargo build --release"),
        "Dockerfile must not fall back past --locked build failures"
    );
    let builder_rust_ver = dockerfile
        .lines()
        .find_map(|line| line.trim().strip_prefix("FROM rust:"))
        .and_then(|rest| rest.split(['-', ' ']).next())
        .and_then(|ver| {
            let mut parts = ver.split('.');
            let major: u32 = parts.next()?.parse().ok()?;
            let minor: u32 = parts.next()?.parse().ok()?;
            Some((major, minor))
        })
        .expect("Dockerfile must specify a FROM rust:<major>.<minor> builder tag");
    assert!(
        builder_rust_ver >= (1, 88),
        "Dockerfile builder Rust toolchain {:?} is older than required MSRV (1, 88) for Cargo.lock (icu_* 2.4.0) and usize::is_multiple_of",
        builder_rust_ver
    );

    let compose = include_str!("../../docker/docker-compose.yml");
    assert!(compose.contains("ghcr.io/human-money-project/human-money-postbox:latest"));
    assert!(compose.contains("./config.toml:/etc/human-money-postbox/config.toml:ro"));
    assert!(compose.contains("./Caddyfile:/etc/caddy/Caddyfile:ro"));
    assert!(compose.contains("caddy:2-alpine"));
    assert!(compose.contains("cap_drop:"));
    assert!(compose.contains("ALL"));
    assert!(compose.contains("no-new-privileges:true"));

    let systemd = include_str!("../../docker/human-money-postbox.service");
    for required in [
        "User=humoco-postbox",
        "Group=humoco-postbox",
        "UMask=0077",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "PrivateDevices=true",
        "ProtectKernelLogs=true",
        "ProtectClock=true",
        "ProtectHostname=true",
        "RestrictNamespaces=true",
        "RestrictRealtime=true",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "SystemCallArchitectures=native",
        "MemoryDenyWriteExecute=true",
    ] {
        assert!(
            systemd.contains(required),
            "systemd unit missing hardening directive: {required}"
        );
    }

    let install_sh = include_str!("../../scripts/install.sh");
    assert!(
        !install_sh.contains("\"$BIN_DEST\" generate-config --mode hybrid > \"$CONF_FILE\""),
        "install.sh must not blindly generate unbootable hybrid config without admin_pubkey"
    );
    assert!(
        install_sh.contains("--mode public"),
        "install.sh must default to --mode public when no admin_pubkey is supplied"
    );
    assert!(
        install_sh.contains("trusted_proxy_hops"),
        "install.sh must set trusted_proxy_hops when configuring Caddy"
    );
    for required in [
        "ProtectSystem=strict",
        "PrivateDevices=true",
        "RestrictNamespaces=true",
        "MemoryDenyWriteExecute=true",
    ] {
        assert!(
            install_sh.contains(required),
            "install.sh fallback systemd unit missing hardening directive: {required}"
        );
    }
}

#[tokio::test]
async fn test_s09_f4_disabled_registration_and_unconfigured_admin_fail_closed() {
    let (_admin_sk, admin_pk) = gen_keypair();

    // 1. Disabled public registration & unconfigured admin tokens -> fail closed (403 / 503)
    let mut cfg_closed = base_hybrid_config(&admin_pk);
    cfg_closed.mode.enable_public_registration = false;
    let srv_closed = TestServer::start(cfg_closed).await;
    assert_eq!(
        srv_closed
            .client
            .get(format!("{}/register", srv_closed.base_url))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );
    let r_confirm_closed = srv_closed
        .client
        .get(format!(
            "{}/register/confirm?token=abc",
            srv_closed.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_confirm_closed.status().as_u16(), 303);
    assert_eq!(
        r_confirm_closed
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some("/")
    );
    assert_eq!(
        srv_closed
            .client
            .get(format!("{}/admin", srv_closed.base_url))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );
    assert_eq!(
        srv_closed
            .client
            .get(format!("{}/api/v1/admin/stats", srv_closed.base_url))
            .header("Authorization", "Bearer anything")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        503
    );
}

#[tokio::test]
async fn test_s09_f4_web_registration_email_pow_and_ip_caps() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let admin_secret = "f4-admin-ui-secret";
    let bearer_secret = "f4-api-bearer-secret";

    // 2. Active server with separate admin UI + API bearer tokens, PoW, email log transport, trusted proxy
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.registration_gates = vec![
        "email".to_string(),
        "code".to_string(),
        "pow".to_string(),
        "open".to_string(),
    ];
    cfg.security.pow_difficulty_bits = 8;
    cfg.security.max_registrations_per_ipv6_48_per_day = 1;
    cfg.security.max_registrations_per_ipv4_24_per_day = 2;
    cfg.security.admin_token_hash = hash_admin_token(admin_secret).unwrap();
    cfg.security.api_bearer_token_hash = hash_admin_token(bearer_secret).unwrap();
    cfg.server.trusted_proxy_hops = 1;
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    let srv = TestServer::start(cfg).await;
    let now = unix_now();

    // 2a. Zero-PII confirm_register ignores embedded contact_email on store_contact_email=false,
    //     rejects delete_account token on /register/confirm and confirm_register on /register/delete-confirm.
    let (_e_sk, e_pk) = gen_keypair();
    let e_hmac = hmac_email(srv.state.db.pepper(), "zero.pii@example.org");
    let del_tok = sign_stateless_token(
        srv.state.db.pepper(),
        &SignedActionToken {
            action: "delete_account".to_string(),
            pubkey: e_pk.clone(),
            email_hmac: e_hmac.clone(),
            contact_email: None,
            profile: "free".to_string(),
            exp: now + 600,
            jti: random_hex(16),
        },
    );
    let wrong_confirm = srv
        .client
        .get(format!(
            "{}/register/confirm?token={}",
            srv.base_url, del_tok
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_confirm.status().as_u16(), 303);
    assert!(srv.state.db.get_registered_user(&e_pk).unwrap().is_none());

    let reg_tok = sign_stateless_token(
        srv.state.db.pepper(),
        &SignedActionToken {
            action: "confirm_register".to_string(),
            pubkey: e_pk.clone(),
            email_hmac: e_hmac.clone(),
            contact_email: None,
            profile: "free".to_string(),
            exp: now + 600,
            jti: random_hex(16),
        },
    );
    let wrong_del = srv
        .client
        .get(format!(
            "{}/register/delete-confirm?token={}",
            srv.base_url, reg_tok
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_del.status().as_u16(), 303);

    // 2-step GET -> POST email confirmation & deletion (GET renders confirmation form without mutating/consuming JTI)
    let ok_confirm_get = srv
        .client
        .get(format!(
            "{}/register/confirm?token={}",
            srv.base_url, reg_tok
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_confirm_get.status().as_u16(), 200);
    let ok_confirm_html = ok_confirm_get.text().await.unwrap();
    assert!(ok_confirm_html.contains("method=\"POST\""));
    assert!(
        srv.state.db.get_registered_user(&e_pk).unwrap().is_none(),
        "GET /register/confirm must NOT activate account before POST confirmation"
    );

    let ok_confirm = srv
        .client
        .post(format!("{}/register/confirm", srv.base_url))
        .form(&[("token", reg_tok.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_confirm.status().as_u16(), 303);
    assert!(ok_confirm
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("msg="));
    let e_rec = srv.state.db.get_registered_user(&e_pk).unwrap().unwrap();
    assert_eq!(e_rec.email_hmac.as_deref(), Some(e_hmac.as_str()));
    assert!(e_rec.encrypted_contact_email.is_none());

    // Valid delete-confirm GET renders confirmation form; POST permanently removes account via verified token
    let ok_del_get = srv
        .client
        .get(format!(
            "{}/register/delete-confirm?token={}",
            srv.base_url, del_tok
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_del_get.status().as_u16(), 200);
    assert!(
        srv.state.db.get_registered_user(&e_pk).unwrap().is_some(),
        "GET /register/delete-confirm must NOT delete account before POST"
    );
    let ok_del = srv
        .client
        .post(format!("{}/register/delete-confirm", srv.base_url))
        .form(&[("token", del_tok.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_del.status().as_u16(), 303);
    assert!(srv.state.db.get_registered_user(&e_pk).unwrap().is_none());

    // 2b. store_contact_email=true profile ("pro") persists encrypted email visible only in admin summary
    let (_pro_mail_sk, pro_mail_pk) = gen_keypair();
    let pro_hmac = hmac_email(srv.state.db.pepper(), "supporter@example.org");
    let pro_tok = sign_stateless_token(
        srv.state.db.pepper(),
        &SignedActionToken {
            action: "confirm_register".to_string(),
            pubkey: pro_mail_pk.clone(),
            email_hmac: pro_hmac,
            contact_email: Some("supporter@example.org".to_string()),
            profile: "pro".to_string(),
            exp: now + 600,
            jti: random_hex(16),
        },
    );
    assert_eq!(
        srv.client
            .post(format!("{}/register/confirm", srv.base_url))
            .form(&[("token", pro_tok.as_str())])
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        303
    );
    let pro_rec = srv
        .state
        .db
        .get_registered_user(&pro_mail_pk)
        .unwrap()
        .unwrap();
    assert!(pro_rec.encrypted_contact_email.is_some());

    // 2c. PoW registration (/register/pow): bad nonce rejected, wrong pubkey rejected, valid solved nonce accepted
    let (_pow_sk, pow_pk) = gen_keypair();
    let (_other_pow_sk, other_pow_pk) = gen_keypair();
    let chal = create_pow_challenge(srv.state.db.pepper(), &pow_pk, 8, now);
    let mut solved_nonce = 0u64;
    loop {
        let digest =
            hex::decode(sha256_hex(format!("{}:{}", chal, solved_nonce).as_bytes())).unwrap();
        if leading_zero_bits(&digest) >= 8 {
            break;
        }
        solved_nonce += 1;
    }
    let _ = srv
        .client
        .post(format!("{}/register/pow", srv.base_url))
        .form(&[
            ("pubkey", pow_pk.as_str()),
            ("challenge", chal.as_str()),
            ("nonce", "999999999"),
        ])
        .send()
        .await
        .unwrap();
    let _ = srv
        .client
        .post(format!("{}/register/pow", srv.base_url))
        .form(&[
            ("pubkey", other_pow_pk.as_str()),
            ("challenge", chal.as_str()),
            ("nonce", &solved_nonce.to_string()),
        ])
        .send()
        .await
        .unwrap();
    assert!(srv.state.db.get_registered_user(&pow_pk).unwrap().is_none());
    assert!(srv
        .state
        .db
        .get_registered_user(&other_pow_pk)
        .unwrap()
        .is_none());

    let ok_pow = srv
        .client
        .post(format!("{}/register/pow", srv.base_url))
        .form(&[
            ("pubkey", pow_pk.as_str()),
            ("challenge", chal.as_str()),
            ("nonce", &solved_nonce.to_string()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_pow.status().as_u16(), 303);
    assert!(srv.state.db.get_registered_user(&pow_pk).unwrap().is_some());

    // 2d. IPv6 /48 & IPv4-mapped /24 open registration caps via X-Forwarded-For
    let (_v6_a_sk, v6_a_pk) = gen_keypair();
    let (_v6_b_sk, v6_b_pk) = gen_keypair();
    let (_v6_c_sk, v6_c_pk) = gen_keypair();
    srv.client
        .post(format!("{}/register/open", srv.base_url))
        .header("X-Forwarded-For", "2001:db8:1234:1::10")
        .form(&[("pubkey", v6_a_pk.as_str())])
        .send()
        .await
        .unwrap();
    srv.client
        .post(format!("{}/register/open", srv.base_url))
        .header("X-Forwarded-For", "2001:db8:1234:ffff::99")
        .form(&[("pubkey", v6_b_pk.as_str())])
        .send()
        .await
        .unwrap();
    srv.client
        .post(format!("{}/register/open", srv.base_url))
        .header("X-Forwarded-For", "2001:db8:5678:1::1")
        .form(&[("pubkey", v6_c_pk.as_str())])
        .send()
        .await
        .unwrap();
    assert!(srv
        .state
        .db
        .get_registered_user(&v6_a_pk)
        .unwrap()
        .is_some());
    assert!(
        srv.state
            .db
            .get_registered_user(&v6_b_pk)
            .unwrap()
            .is_none(),
        "Second IPv6 registration inside same /48 must be blocked"
    );
    assert!(srv
        .state
        .db
        .get_registered_user(&v6_c_pk)
        .unwrap()
        .is_some());

    let (_v4m_1_sk, v4m_1_pk) = gen_keypair();
    let (_v4m_2_sk, v4m_2_pk) = gen_keypair();
    let (_v4m_3_sk, v4m_3_pk) = gen_keypair();
    for (pk, xff) in [
        (&v4m_1_pk, "::ffff:198.51.100.10"),
        (&v4m_2_pk, "::ffff:198.51.100.20"),
        (&v4m_3_pk, "198.51.100.30"),
    ] {
        srv.client
            .post(format!("{}/register/open", srv.base_url))
            .header("X-Forwarded-For", xff)
            .form(&[("pubkey", pk.as_str())])
            .send()
            .await
            .unwrap();
    }
    assert!(srv
        .state
        .db
        .get_registered_user(&v4m_1_pk)
        .unwrap()
        .is_some());
    assert!(srv
        .state
        .db
        .get_registered_user(&v4m_2_pk)
        .unwrap()
        .is_some());
    assert!(
        srv.state
            .db
            .get_registered_user(&v4m_3_pk)
            .unwrap()
            .is_none(),
        "IPv4-mapped ::ffff: and raw IPv4 must share /24 daily cap"
    );
}

#[tokio::test]
async fn test_s09_f4_admin_ui_xss_csrf_and_logout_hardening() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let admin_secret = "f4-admin-ui-secret";
    let bearer_secret = "f4-api-bearer-secret";
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.admin_token_hash = hash_admin_token(admin_secret).unwrap();
    cfg.security.api_bearer_token_hash = hash_admin_token(bearer_secret).unwrap();
    let srv = TestServer::start(cfg).await;
    let now = unix_now();
    let (_v6_a_sk, v6_a_pk) = gen_keypair();
    let (_pow_sk, pow_pk) = gen_keypair();
    srv.state
        .db
        .register_or_upgrade_user(&srv.state.config, &v6_a_pk, "free", None, None, "open", now)
        .unwrap();
    srv.state
        .db
        .register_or_upgrade_user(&srv.state.config, &pow_pk, "free", None, None, "pow", now)
        .unwrap();

    // 3. /admin UI headers, XSS escaping, CSRF enforcement on all 4 POST forms, logout, rate limit
    let unauth_admin = srv
        .client
        .get(format!(
            "{}/admin?err=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_admin.status().as_u16(), 200);
    assert_eq!(
        unauth_admin
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        unauth_admin
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        unauth_admin
            .headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    assert_eq!(
        unauth_admin
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(unauth_admin
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("form-action 'self'")));
    let unauth_html = unauth_admin.text().await.unwrap();
    assert!(
        !unauth_html.contains("alert(1)"),
        "Arbitrary ?err= query text must NOT be reflected on /admin login page"
    );
    assert!(!unauth_html.contains("<script>alert(1)</script>"));

    // Wrong admin token must NOT set cookie
    let bad_ticket = extract_hidden_ticket(&unauth_html).expect("hidden ticket on /admin");
    let bad_login = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", "wrong-secret"), ("ticket", bad_ticket.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_login.status().as_u16(), 303);
    assert!(bad_login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .is_none());

    // Valid login sets HttpOnly; SameSite=Strict cookie (and omits Secure over http://)
    let ok_ticket = fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
    let ok_login = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", admin_secret), ("ticket", ok_ticket.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_login.status().as_u16(), 303);
    let set_cookie = ok_login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    assert!(!set_cookie.contains("; Secure"));
    let sess_cookie = set_cookie.split(';').next().unwrap().to_string();

    // Seed XSS-payload code note via API and confirm escaped in /admin HTML
    let xss_code_resp = srv
        .client
        .post(format!("{}/api/v1/admin/codes", srv.base_url))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .json(&serde_json::json!({
            "count": 1,
            "profile": "pro",
            "duration_days": 30,
            "note": "<img src=x onerror=alert(2)>"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(xss_code_resp.status().as_u16(), 201);

    let dash_html = srv
        .client
        .get(format!("{}/admin?tab=codes", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash_html.contains("&lt;img src=x onerror=alert(2)&gt;"));
    assert!(!dash_html.contains("<img src=x onerror=alert(2)>"));
    let csrf = dash_html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .to_string();

    // Forged CSRF across ALL 4 mutating /admin routes MUST fail without altering state
    for (path, body_vec) in [
        (
            "/admin/users/profile",
            vec![
                ("csrf", "forged-csrf"),
                ("pubkey", v6_a_pk.as_str()),
                ("profile", "pro"),
                ("duration_days", "30"),
            ],
        ),
        (
            "/admin/users/status",
            vec![
                ("csrf", "forged-csrf"),
                ("pubkey", v6_a_pk.as_str()),
                ("status", "suspended"),
            ],
        ),
        (
            "/admin/users/delete",
            vec![("csrf", "forged-csrf"), ("pubkey", v6_a_pk.as_str())],
        ),
        (
            "/admin/codes",
            vec![("csrf", "forged-csrf"), ("profile", "pro"), ("count", "1")],
        ),
    ] {
        let r = srv
            .client
            .post(format!("{}{}", srv.base_url, path))
            .header(reqwest::header::COOKIE, &sess_cookie)
            .form(&body_vec)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 303);
        assert!(r
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("e=expired"));
    }
    assert_eq!(
        srv.state
            .db
            .get_registered_user(&v6_a_pk)
            .unwrap()
            .unwrap()
            .status,
        AccountStatus::Active
    );

    // Valid CSRF mutations on status & delete & create codes
    let r_stat = srv
        .client
        .post(format!("{}/admin/users/status", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("pubkey", v6_a_pk.as_str()),
            ("status", "suspended"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r_stat.status().as_u16(), 303);
    let stat_follow = srv
        .client
        .get(format!("{}/admin?tab=users", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(stat_follow.contains("alert ok"));
    assert_eq!(
        srv.state
            .db
            .get_registered_user(&v6_a_pk)
            .unwrap()
            .unwrap()
            .status,
        AccountStatus::Suspended
    );

    let r_code = srv
        .client
        .post(format!("{}/admin/codes", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("profile", "pro"),
            ("count", "1"),
            ("duration_days", "30"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r_code.status().as_u16(), 303);
    assert!(
        !r_code
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("PRO-"),
        "Created redeem codes must NEVER appear in redirect Location URL"
    );
    let code_follow = srv
        .client
        .get(format!("{}/admin?tab=codes", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(code_follow.contains("newCodesBox"));

    let r_del = srv
        .client
        .post(format!("{}/admin/users/delete", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[("csrf", csrf.as_str()), ("pubkey", pow_pk.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(r_del.status().as_u16(), 303);
    assert!(srv.state.db.get_registered_user(&pow_pk).unwrap().is_none());

    // Logout revokes session so reusing cookie falls back to login page
    let r_logout = srv
        .client
        .post(format!("{}/admin/logout", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[("csrf", csrf.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(r_logout.status().as_u16(), 303);
    let reused_dash = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(reused_dash.contains("Operator Admin Token"));
    assert!(!reused_dash.contains("name=\"csrf\""));
}

#[tokio::test]
async fn test_s09_f4_admin_api_bearer_isolation_downgrade_and_lock_immunity() {
    let (admin_sk, admin_pk) = gen_keypair();
    let admin_secret = "f4-admin-ui-secret";
    let bearer_secret = "f4-api-bearer-secret";
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.admin_token_hash = hash_admin_token(admin_secret).unwrap();
    cfg.security.api_bearer_token_hash = hash_admin_token(bearer_secret).unwrap();
    let srv = TestServer::start(cfg).await;
    let now = unix_now();
    let (_pro_mail_sk, pro_mail_pk) = gen_keypair();
    let (_v6_c_sk, v6_c_pk) = gen_keypair();
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &pro_mail_pk,
            "pro",
            Some("supporter@example.org"),
            Some(30),
            "email",
            now,
        )
        .unwrap();
    srv.state
        .db
        .register_or_upgrade_user(&srv.state.config, &v6_c_pk, "free", None, None, "open", now)
        .unwrap();
    srv.state
        .db
        .create_redeem_codes(
            &srv.state.config,
            2,
            "pro",
            Some(30),
            1,
            None,
            None,
            None,
            now,
        )
        .unwrap();

    // 4. /api/v1/admin/* token isolation, user management, pro->free email wipe, lock immunity, codes
    // Distinct api_bearer_token_hash must REJECT admin_secret as Bearer token
    let reject_admin_tok = srv
        .client
        .get(format!("{}/api/v1/admin/stats", srv.base_url))
        .header("Authorization", format!("Bearer {}", admin_secret))
        .send()
        .await
        .unwrap();
    assert_eq!(reject_admin_tok.status().as_u16(), 403);

    let ok_stats = srv
        .client
        .get(format!("{}/api/v1/admin/stats", srv.base_url))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_stats.status().as_u16(), 200);
    assert_eq!(
        ok_stats
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    assert_eq!(
        srv.client
            .get(format!("{}/api/v1/admin/users/bad-hex", srv.base_url))
            .header("Authorization", format!("Bearer {}", bearer_secret))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    let (_unknown_sk, unknown_pk) = gen_keypair();
    assert_eq!(
        srv.client
            .get(format!(
                "{}/api/v1/admin/users/{}",
                srv.base_url, unknown_pk
            ))
            .header("Authorization", format!("Bearer {}", bearer_secret))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );

    let users_list: serde_json::Value = srv
        .client
        .get(format!("{}/api/v1/admin/users", srv.base_url))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(users_list["users"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["pubkey"].as_str() == Some(pro_mail_pk.as_str())));

    let pro_detail: AdminUserSummary = srv
        .client
        .get(format!(
            "{}/api/v1/admin/users/{}",
            srv.base_url, pro_mail_pk
        ))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        pro_detail.contact_email.as_deref(),
        Some("supporter@example.org")
    );

    // Downgrading pro -> free (store_contact_email=false) via API must wipe encrypted_contact_email
    let downgrade_resp: AdminUserSummary = srv
        .client
        .post(format!(
            "{}/api/v1/admin/users/{}/profile",
            srv.base_url, pro_mail_pk
        ))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .json(&serde_json::json!({ "profile": "free" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(downgrade_resp.profile, "free");
    assert!(downgrade_resp.contact_email.is_none());
    assert!(srv
        .state
        .db
        .get_registered_user(&pro_mail_pk)
        .unwrap()
        .unwrap()
        .encrypted_contact_email
        .is_none());

    let api_status_resp: AdminUserSummary = srv
        .client
        .post(format!(
            "{}/api/v1/admin/users/{}/status",
            srv.base_url, v6_c_pk
        ))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .json(&serde_json::json!({ "status": "suspended" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(api_status_resp.status, AccountStatus::Suspended);

    let codes_json: serde_json::Value = srv
        .client
        .get(format!("{}/api/v1/admin/codes", srv.base_url))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(codes_json["codes"].as_array().unwrap().len() >= 2);

    // Admin DELETE /api/v1/admin/users/:pk wipes user + blobs while preserving existing lock buckets
    let (lock_owner_sk, lock_owner_pk) = gen_keypair();
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &lock_owner_pk,
            "free",
            None,
            None,
            "open",
            now,
        )
        .unwrap();
    let lock_pub = srv.state.db.lock_pubkey_bytes().unwrap();
    let mig_sk = SigningKey::from_bytes(&[77u8; 32]);
    let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();
    let manifest = build_single_server_manifest(
        &admin_sk,
        lock_pub,
        mig_sk.verifying_key().to_bytes(),
        quarter,
    );
    let anchor_id = manifest.anchor_id().unwrap();
    let bucket = humoco_proto::derive_bucket(&anchor_id, &lock_pub);
    let (t_code, t_json) = fetch_ticket_signed(&srv, &lock_owner_sk, anchor_id, quarter).await;
    assert_eq!(t_code, 200);
    let ticket: humoco_proto::GenesisTicket =
        serde_json::from_value(t_json["ticket"].clone()).unwrap();
    let g_sk = SigningKey::from_bytes(&[78u8; 32]);
    let entry0 = sign_lock_entry_helper(
        anchor_id,
        [0x09; 32],
        [0u8; 32],
        0,
        0,
        [0x19; 32],
        &g_sk,
        [0x29; 32],
        None,
        Some(&mig_sk),
        8,
    );
    let lock_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0xBBu8; 32]),
            "entries": [entry0.to_wire_hex().unwrap()],
            "manifest": manifest,
            "genesis_ticket": ticket,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(lock_resp.status().as_u16(), 200);
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (1, 1));

    let del_user_resp: serde_json::Value = srv
        .client
        .delete(format!(
            "{}/api/v1/admin/users/{}",
            srv.base_url, lock_owner_pk
        ))
        .header("Authorization", format!("Bearer {}", bearer_secret))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_user_resp["deleted_account"], true);
    assert!(srv
        .state
        .db
        .get_registered_user(&lock_owner_pk)
        .unwrap()
        .is_none());
    assert_eq!(
        srv.state.db.lock_bucket_count_and_inodes().unwrap(),
        (1, 1),
        "Admin user deletion MUST NOT delete lock buckets/inodes"
    );
}

#[tokio::test]
async fn test_s09_f4_admin_login_rate_limit_and_bearer_fallback() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let admin_secret = "f4-admin-ui-secret";

    // 5. Tight-rate-limit server for /admin/login rate-limiting + admin_token_hash Bearer fallback
    let mut cfg_rl = base_hybrid_config(&admin_pk);
    cfg_rl.security.ip_requests_per_minute = 2;
    cfg_rl.security.admin_token_hash = hash_admin_token(admin_secret).unwrap();
    let srv_rl = TestServer::start(cfg_rl).await;
    assert_eq!(
        srv_rl
            .client
            .get(format!("{}/api/v1/admin/stats", srv_rl.base_url))
            .header("Authorization", format!("Bearer {}", admin_secret))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200,
        "When api_bearer_token_hash is unset, API falls back to admin_token_hash"
    );
    let t1 = human_money_postbox::crypto::create_admin_login_ticket(
        srv_rl.state.db.pepper(),
        unix_now(),
    );
    let first_login = srv_rl
        .client
        .post(format!("{}/admin/login", srv_rl.base_url))
        .form(&[("token", admin_secret), ("ticket", t1.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(first_login.status().as_u16(), 303);
    let t2 = human_money_postbox::crypto::create_admin_login_ticket(
        srv_rl.state.db.pepper(),
        unix_now(),
    );
    let rl_login = srv_rl
        .client
        .post(format!("{}/admin/login", srv_rl.base_url))
        .form(&[("token", admin_secret), ("ticket", t2.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(rl_login.status().as_u16(), 303);
    let rl_loc = rl_login
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(rl_loc, "/admin?e=rate");
    let rl_resp = srv_rl
        .client
        .get(format!("{}{}", srv_rl.base_url, rl_loc))
        .send()
        .await
        .unwrap();
    assert_eq!(rl_resp.status().as_u16(), 429);
    let rl_html = rl_resp.text().await.unwrap();
    assert!(rl_html.contains("Too many requests"));
}

#[tokio::test]
async fn test_landing_and_register_pages_enforce_ip_rate_limit() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.ip_requests_per_minute = 2;
    let srv = TestServer::start(cfg).await;

    let first_landing = srv
        .client
        .get(format!("{}/", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(first_landing.status().as_u16(), 200);

    let second_register = srv
        .client
        .get(format!("{}/register", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(second_register.status().as_u16(), 200);

    let third_register = srv
        .client
        .get(format!("{}/register", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(
        third_register.status().as_u16(),
        429,
        "GET /register must enforce IP rate limiting"
    );

    let fourth_landing = srv
        .client
        .get(format!("{}/", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(
        fourth_landing.status().as_u16(),
        429,
        "GET / landing page must enforce IP rate limiting"
    );
}

fn extract_confirm_token(mail_body: &str) -> String {
    let url = mail_body
        .lines()
        .find(|l| l.starts_with("http://"))
        .expect("confirmation mail must include http link")
        .trim();
    url.split("token=")
        .nth(1)
        .expect("confirmation link must include token query param")
        .split('&')
        .next()
        .unwrap_or("")
        .to_string()
}

fn email_test_config(admin_pk: &str, max_per_email: u32, inactive_days: u32) -> Config {
    let mut cfg = base_hybrid_config(admin_pk);
    cfg.mode.enable_public_registration = true;
    cfg.mode.registration_gates = vec!["email".to_string()];
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    cfg.email.max_accounts_per_email = max_per_email;
    cfg.storage.inactive_free_account_days = inactive_days;
    cfg.security.max_registrations_per_ipv4_24_per_day = 20;
    cfg.security.max_registrations_per_ipv6_48_per_day = 20;
    cfg
}

#[tokio::test]
async fn email_limit_one_blocks_second_key_and_aliases_without_mail() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let cfg = email_test_config(&admin_pk, 1, 90);
    let srv = TestServer::start(cfg).await;
    let (_, pk1) = gen_keypair();
    let (_, pk2) = gen_keypair();

    let reg_html = srv
        .client
        .get(format!("{}/register", srv.base_url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        reg_html.contains("Limit: 1 account per email."),
        "GET /register must advertise single-account limit"
    );
    assert!(
        reg_html.contains("Unused free accounts are auto-deleted after 90 days."),
        "GET /register must advertise auto-delete days when active"
    );

    let sub1 = srv
        .client
        .post(format!("{}/register/email", srv.base_url))
        .form(&[("pubkey", pk1.as_str()), ("email", "alice.test@gmail.com")])
        .send()
        .await
        .unwrap();
    assert_eq!(sub1.status().as_u16(), 303);
    let mails = srv.state.mailer.take_recorded();
    assert_eq!(mails.len(), 1);
    assert!(mails[0]
        .body
        .contains("Accounts with this email: 0 / 1 (after activation: 1 / 1, 0 free)"));
    assert!(mails[0]
        .body
        .contains("Unused free accounts are auto-deleted after 90 days"));

    // Mint a competing token for pk2 before pk1 activates, then activate pk1 first.
    let tok1 = extract_confirm_token(&mails[0].body);
    let sub2_early = srv
        .client
        .post(format!("{}/register/email", srv.base_url))
        .form(&[
            ("pubkey", pk2.as_str()),
            ("email", "alicetest+alt@googlemail.com"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(sub2_early.status().as_u16(), 303);
    let early_mails = srv.state.mailer.take_recorded();
    assert_eq!(early_mails.len(), 1);
    let tok2_early = extract_confirm_token(&early_mails[0].body);

    let conf1 = srv
        .client
        .post(format!("{}/register/confirm", srv.base_url))
        .form(&[("token", tok1.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(conf1.status().as_u16(), 303);
    let loc1 = conf1.headers().get("location").unwrap().to_str().unwrap();
    assert!(
        loc1.contains("msg=key_activated&count=1&max=1"),
        "loc={loc1}"
    );

    // Late confirm for pk2 must fail atomically with 409 limit message.
    let conf2 = srv
        .client
        .post(format!("{}/register/confirm", srv.base_url))
        .form(&[("token", tok2_early.as_str())])
        .send()
        .await
        .unwrap();
    let loc2 = conf2.headers().get("location").unwrap().to_str().unwrap();
    assert!(
        loc2.contains("already+linked+to+another+registered+key"),
        "loc={loc2}"
    );
    assert!(srv.state.db.get_registered_user(&pk2).unwrap().is_none());

    // Subsequent POST /register/email with Gmail alias must be rejected without sending mail.
    let sub2_blocked = srv
        .client
        .post(format!("{}/register/email", srv.base_url))
        .form(&[
            ("pubkey", pk2.as_str()),
            ("email", "a.l.i.c.e.test+2@gmail.com"),
        ])
        .send()
        .await
        .unwrap();
    let loc_blocked = sub2_blocked
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        loc_blocked.contains("already+linked+to+another+registered+key"),
        "loc={loc_blocked}"
    );
    assert!(
        srv.state.mailer.take_recorded().is_empty(),
        "blocked duplicate email must NOT dispatch mail"
    );
}

#[tokio::test]
async fn email_default_limit_two_flows_and_parallel_confirm_race() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.enable_public_registration = true;
    cfg.mode.registration_gates = vec!["email".to_string()];
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    assert_eq!(cfg.email.max_accounts_per_email, 2, "default must be 2");
    cfg.security.max_registrations_per_ipv4_24_per_day = 20;
    let srv = TestServer::start(cfg).await;
    let (_, pk1) = gen_keypair();
    let (_, pk2) = gen_keypair();
    let (_, pk3) = gen_keypair();

    let reg_html = srv
        .client
        .get(format!("{}/register", srv.base_url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(reg_html.contains("Limit: up to 2 accounts per email."));

    // 1st key (test account)
    srv.client
        .post(format!("{}/register/email", srv.base_url))
        .form(&[("pubkey", pk1.as_str()), ("email", "alice@example.org")])
        .send()
        .await
        .unwrap();
    let m1 = srv.state.mailer.take_recorded();
    assert_eq!(m1.len(), 1);
    assert!(m1[0]
        .body
        .contains("Accounts with this email: 0 / 2 (after activation: 1 / 2, 1 free)"));
    let tok1 = extract_confirm_token(&m1[0].body);
    let c1 = srv
        .client
        .post(format!("{}/register/confirm", srv.base_url))
        .form(&[("token", tok1.as_str())])
        .send()
        .await
        .unwrap();
    assert!(c1
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("msg=key_activated&count=1&max=2"));

    // Mint tokens for pk2 and pk3 while active_count == 1 (race scenario).
    srv.client
        .post(format!("{}/register/email", srv.base_url))
        .form(&[("pubkey", pk2.as_str()), ("email", "alice@example.org")])
        .send()
        .await
        .unwrap();
    srv.client
        .post(format!("{}/register/email", srv.base_url))
        .form(&[("pubkey", pk3.as_str()), ("email", "alice@example.org")])
        .send()
        .await
        .unwrap();
    let race_mails = srv.state.mailer.take_recorded();
    assert_eq!(race_mails.len(), 2);
    assert!(race_mails[0]
        .body
        .contains("Accounts with this email: 1 / 2 (after activation: 2 / 2, 0 free)"));
    let tok2 = extract_confirm_token(&race_mails[0].body);
    let tok3 = extract_confirm_token(&race_mails[1].body);

    let c2 = srv
        .client
        .post(format!("{}/register/confirm", srv.base_url))
        .form(&[("token", tok2.as_str())])
        .send()
        .await
        .unwrap();
    assert!(c2
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("msg=key_activated&count=2&max=2"));

    // 3rd confirm MUST fail atomically at max=2.
    let c3 = srv
        .client
        .post(format!("{}/register/confirm", srv.base_url))
        .form(&[("token", tok3.as_str())])
        .send()
        .await
        .unwrap();
    let loc3 = c3.headers().get("location").unwrap().to_str().unwrap();
    assert!(
        loc3.contains("maximum+of+2+registered+keys"),
        "expected max-2 rejection on race token, got {loc3}"
    );
    assert!(srv.state.db.get_registered_user(&pk3).unwrap().is_none());

    // Pre-flight submit for pk3 must also fail without sending mail.
    let sub3 = srv
        .client
        .post(format!("{}/register/email", srv.base_url))
        .form(&[
            ("pubkey", pk3.as_str()),
            ("email", "alice+extra@example.org"),
        ])
        .send()
        .await
        .unwrap();
    assert!(sub3
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("maximum+of+2+registered+keys"));
    assert!(srv.state.mailer.take_recorded().is_empty());
}

#[tokio::test]
async fn email_suspended_account_blocks_remaining_slots_even_after_self_delete() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let srv = TestServer::start(email_test_config(&admin_pk, 3, 90)).await;
    let (_, pk1) = gen_keypair();
    let (_, pk2) = gen_keypair();
    let now = unix_now();

    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &pk1,
            "free",
            Some("banned@example.org"),
            None,
            "email",
            now,
        )
        .unwrap();
    srv.state
        .db
        .set_user_status(&pk1, AccountStatus::Suspended, now)
        .unwrap();

    // Even with 2 free slots remaining (1 of 3 used), suspended email must block pk2.
    let err_preflight = srv
        .state
        .db
        .check_email_registration_allowed(&srv.state.config, "banned@example.org", &pk2)
        .unwrap_err();
    assert!(
        matches!(err_preflight, DbError::Http { status: 403, ref message } if message == "Account is suspended"),
        "expected 403 Account is suspended, got {err_preflight:?}"
    );

    let sub2 = srv
        .client
        .post(format!("{}/register/email", srv.base_url))
        .form(&[("pubkey", pk2.as_str()), ("email", "banned@example.org")])
        .send()
        .await
        .unwrap();
    assert!(sub2
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Account+is+suspended"));
    assert!(srv.state.mailer.take_recorded().is_empty());

    // Self-deleting the suspended account retains ban marker and email index.
    let outcome = srv.state.db.delete_account_as_self(&pk1, now + 1).unwrap();
    assert!(outcome.retained_suspension);
    let err_after = srv
        .state
        .db
        .check_email_registration_allowed(&srv.state.config, "banned@example.org", &pk2)
        .unwrap_err();
    assert!(
        matches!(err_after, DbError::Http { status: 403, ref message } if message == "Account is suspended"),
        "expected 403 after self-delete of suspended account, got {err_after:?}"
    );
}

#[tokio::test]
async fn email_selective_delete_frees_one_slot_and_preserves_sibling() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let srv = TestServer::start(email_test_config(&admin_pk, 2, 90)).await;
    let (_, pk1) = gen_keypair();
    let (_, pk2) = gen_keypair();
    let (_, pk3) = gen_keypair();
    let now = unix_now();

    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &pk1,
            "free",
            Some("two@example.org"),
            None,
            "email",
            now,
        )
        .unwrap();
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &pk2,
            "free",
            Some("two@example.org"),
            None,
            "email",
            now,
        )
        .unwrap();

    // Delete pk1 via web delete-confirm flow -> pk2 stays active, exactly 1 slot frees up.
    let del_tok = sign_stateless_token(
        srv.state.db.pepper(),
        &SignedActionToken {
            action: "delete_account".to_string(),
            pubkey: pk1.clone(),
            email_hmac: hmac_email(srv.state.db.pepper(), "two@example.org"),
            contact_email: None,
            profile: "free".to_string(),
            exp: now + 30 * 60,
            jti: random_hex(16),
        },
    );
    let del_res = srv
        .client
        .post(format!("{}/register/delete-confirm", srv.base_url))
        .form(&[("token", del_tok.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(del_res.status().as_u16(), 303);

    assert!(srv.state.db.get_registered_user(&pk1).unwrap().is_none());
    assert!(srv.state.db.get_registered_user(&pk2).unwrap().is_some());
    let status = srv
        .state
        .db
        .check_email_registration_allowed(&srv.state.config, "two@example.org", &pk3)
        .unwrap();
    assert_eq!(status.active_count, 1);
    assert_eq!(status.max_accounts, 2);

    // pk3 can now take the freed slot.
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &pk3,
            "free",
            Some("two@example.org"),
            None,
            "email",
            now + 1,
        )
        .unwrap();
}

#[tokio::test]
async fn email_lowering_limit_keeps_existing_admin_update_and_zero_auto_delete_hides_notice() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let srv = TestServer::start(email_test_config(&admin_pk, 3, 0)).await;
    let (_, pk1) = gen_keypair();
    let (_, pk2) = gen_keypair();
    let (_, pk3) = gen_keypair();
    let now = unix_now();

    // inactive_free_account_days = 0 must omit auto-delete claim on UI and mail.
    let reg_html = srv
        .client
        .get(format!("{}/register", srv.base_url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !reg_html.contains("auto-deleted after"),
        "GET /register must omit auto-delete text when inactive_free_account_days == 0"
    );
    srv.client
        .post(format!("{}/register/email", srv.base_url))
        .form(&[("pubkey", pk1.as_str()), ("email", "keep@example.org")])
        .send()
        .await
        .unwrap();
    let mails = srv.state.mailer.take_recorded();
    assert_eq!(mails.len(), 1);
    assert!(
        !mails[0].body.contains("auto-deleted after"),
        "confirmation email must omit auto-delete text when inactive_free_account_days == 0"
    );

    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &pk1,
            "free",
            Some("keep@example.org"),
            None,
            "email",
            now,
        )
        .unwrap();
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &pk2,
            "free",
            Some("keep@example.org"),
            None,
            "email",
            now,
        )
        .unwrap();

    // Lower max_accounts_per_email from 3 to 1: new pk3 fails with 409, existing pk1 admin update succeeds.
    let mut lowered_cfg = (*srv.state.config).clone();
    lowered_cfg.email.max_accounts_per_email = 1;
    let err_new = srv
        .state
        .db
        .check_email_registration_allowed(&lowered_cfg, "keep@example.org", &pk3)
        .unwrap_err();
    assert!(
        matches!(err_new, DbError::Http { status: 409, ref message } if message == "This email address is already linked to another registered key"),
        "expected 409 after lowering limit, got {err_new:?}"
    );
    let updated = srv
        .state
        .db
        .register_or_upgrade_user_admin(
            &lowered_cfg,
            &pk1,
            "pro",
            Some("keep@example.org"),
            human_money_postbox::db::ExpiryUpdate::ExtendOrSetDays(30),
            human_money_postbox::db::LabelUpdate::Keep,
            now + 1,
        )
        .unwrap();
    assert_eq!(updated.profile, "pro");
}

#[tokio::test]
async fn admin_login_hardening_enforces_ticket_min_age_delay_and_replay() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.admin_token_hash = hash_admin_token("strict-admin-secret").unwrap();
    let srv = TestServer::start_strict(cfg).await;

    // 1. Blind POST without ticket is rejected immediately without recording a failure.
    let t_blind = std::time::Instant::now();
    let blind = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", "strict-admin-secret")])
        .send()
        .await
        .unwrap();
    assert_eq!(blind.status().as_u16(), 303);
    assert_eq!(
        blind.headers().get("location").unwrap().to_str().unwrap(),
        "/admin?e=ticket"
    );
    assert!(t_blind.elapsed() < std::time::Duration::from_millis(500));
    assert_eq!(
        srv.state.metrics.counters(unix_now()).admin_auth_failures,
        0
    );

    // 2. Submitting a fresh ticket immediately (< 2s) yields ?e=too_fast without a failure strike.
    let ticket = fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
    let too_fast = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", "wrong-pass"), ("ticket", ticket.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(too_fast.status().as_u16(), 303);
    assert_eq!(
        too_fast
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        "/admin?e=too_fast"
    );
    assert_eq!(
        srv.state.metrics.counters(unix_now()).admin_auth_failures,
        0
    );

    // 3. After waiting past min_age (2s), wrong password hits Argon2, records failure, and waits ~2s.
    let aged_ticket = human_money_postbox::crypto::create_admin_login_ticket(
        srv.state.db.pepper(),
        unix_now().saturating_sub(3),
    );
    let t_wrong = std::time::Instant::now();
    let wrong = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", "wrong-pass"), ("ticket", aged_ticket.as_str())])
        .send()
        .await
        .unwrap();
    let elapsed_wrong = t_wrong.elapsed();
    assert_eq!(wrong.status().as_u16(), 303);
    assert_eq!(
        wrong.headers().get("location").unwrap().to_str().unwrap(),
        "/admin?e=invalid"
    );
    assert!(
        elapsed_wrong >= std::time::Duration::from_millis(1900),
        "expected >=1.9s post-semaphore failure delay, got {elapsed_wrong:?}"
    );
    assert_eq!(
        srv.state.metrics.counters(unix_now()).admin_auth_failures,
        1
    );

    // 4. Replaying the exact same ticket must fail immediately as ?e=ticket without a second strike.
    let t_replay = std::time::Instant::now();
    let replay = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[
            ("token", "strict-admin-secret"),
            ("ticket", aged_ticket.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status().as_u16(), 303);
    assert_eq!(
        replay.headers().get("location").unwrap().to_str().unwrap(),
        "/admin?e=ticket"
    );
    assert!(t_replay.elapsed() < std::time::Duration::from_millis(500));
    assert_eq!(
        srv.state.metrics.counters(unix_now()).admin_auth_failures,
        1
    );
}

#[tokio::test]
async fn register_page_de_en_and_always_visible_pow_card_keep_strict_csp() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.registration_gates = vec!["email".to_string(), "pow".to_string()];
    cfg.mode.operator_contact = "ops@example.org".to_string();
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    cfg.security.pow_difficulty_bits = 24;
    let srv = TestServer::start(cfg).await;

    // 1. Without ?key= and with Accept-Language: de-DE -> cohesive German UI + visible PoW GET form
    let de_resp = srv
        .client
        .get(format!("{}/register", srv.base_url))
        .header("Accept-Language", "de-DE,de;q=0.9,en;q=0.5")
        .send()
        .await
        .unwrap();
    assert_eq!(de_resp.status().as_u16(), 200);
    let csp = de_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        csp,
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    );
    let de_html = de_resp.text().await.unwrap();
    assert!(de_html.contains("<html lang=\"de\">"));
    assert!(!de_html.contains("#111827"));
    assert!(!de_html.contains("#6b7280"));
    assert!(de_html.contains(
        "lang=de\" style=\"color:var(--text);font-weight:700;text-decoration:none;\">DE</a>"
    ));
    assert!(de_html.contains(
        "lang=en\" style=\"color:var(--muted);font-weight:400;text-decoration:none;\">EN</a>"
    ));
    assert!(de_html.contains("Verschlüsseltes Zero-Knowledge-Postfach"));
    assert!(de_html.contains("Kontakt:"));
    assert!(de_html.contains("Reiner Spam-Schutz gegen Bots"));
    assert!(de_html.contains("Schnell per E-Mail-Bestätigung aktivieren"));
    assert!(de_html.contains("Ohne E-Mail aktivieren (Rechenaufgabe / Proof-of-Work)"));
    assert!(de_html.contains("Aufgabe laden"));
    assert!(de_html.contains("DSGVO-Selbstlöschung"));
    assert!(de_html.contains("30&ndash;120 Sekunden"));

    // 2. With ?key=<64-hex> and explicit ?lang=en -> English UI + chunked JS-SHA-256 + cancel button
    let (_, pk) = gen_keypair();
    let en_resp = srv
        .client
        .get(format!("{}/register?key={}&lang=en", srv.base_url, pk))
        .header("Accept-Language", "de-DE")
        .send()
        .await
        .unwrap();
    assert_eq!(en_resp.status().as_u16(), 200);
    let en_html = en_resp.text().await.unwrap();
    assert!(en_html.contains("<html lang=\"en\">"));
    assert!(!en_html.contains("#111827"));
    assert!(!en_html.contains("#6b7280"));
    assert!(en_html.contains(
        "lang=de\" style=\"color:var(--muted);font-weight:400;text-decoration:none;\">DE</a>"
    ));
    assert!(en_html.contains(
        "lang=en\" style=\"color:var(--text);font-weight:700;text-decoration:none;\">EN</a>"
    ));
    assert!(en_html.contains("Encrypted Zero-Knowledge Relay"));
    assert!(en_html.contains("Contact:"));
    assert!(en_html.contains("Spam protection only:"));
    assert!(en_html.contains("Activate via Browser Proof-of-Work (24 bits)"));
    assert!(en_html.contains("id=\"powCancelBtn\""));
    assert!(en_html.contains("setTimeout(step,0)"));
    assert!(!en_html.contains("new Worker"));
    assert!(!en_html.contains("fetch("));
}

async fn login_admin_session_cookie(srv: &TestServer, secret: &str) -> String {
    let ticket = fetch_admin_login_ticket(&srv.client, &format!("{}/admin", srv.base_url)).await;
    let login_resp = srv
        .client
        .post(format!("{}/admin/login", srv.base_url))
        .form(&[("token", secret), ("ticket", ticket.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status().as_u16(), 303);
    login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn test_admin_ui_default_en_auto_de_and_csp_clean_tooltips() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.admin_token_hash = hash_admin_token("pw-admin-help").unwrap();
    let srv = TestServer::start(cfg).await;
    let sess_cookie = login_admin_session_cookie(&srv, "pw-admin-help").await;

    // Default GET /admin (no Accept-Language, no ?lang=) -> EN, no lang cookie, CSP-clean tooltips
    let en_resp = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(en_resp.status().as_u16(), 200);
    assert!(
        en_resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .all(|v| !v.to_str().unwrap_or("").contains("humoco_admin_lang")),
        "Default /admin without ?lang= must not emit humoco_admin_lang Set-Cookie"
    );
    let en_html = en_resp.text().await.unwrap();
    assert!(en_html.contains("<html lang=\"en\">"));
    assert!(en_html.contains("Storage &amp; Server Overview"));
    assert!(en_html.contains("System, Maintenance &amp; Security Counters"));
    assert!(en_html.contains("class=\"help-btn\""));
    assert!(en_html.contains("data-tip="));
    assert!(en_html.contains("id='admTip'"));
    assert!(en_html.contains("<span class=\"tip-wrap\" data-tip="));
    assert!(en_html.contains("<th>Channel <button type=\"button\" class=\"help-btn\""));
    assert!(!en_html.contains("?</button> <button type=\"button\" class=\"help-btn\""));
    assert!(!en_html.contains("onclick="));
    assert!(!en_html.contains("onmouseover="));

    // Accept-Language: de-DE -> German overview automatically
    let de_auto_html = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .header("Accept-Language", "de-DE,de;q=0.9,en;q=0.5")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(de_auto_html.contains("<html lang=\"de\">"));
    assert!(de_auto_html.contains("Speicher &amp; Server-Übersicht"));
    assert!(de_auto_html.contains("System, Wartung &amp; Sicherheitszähler"));
    assert!(de_auto_html.contains("Übersicht &amp; Sperren"));
    assert!(de_auto_html.contains("Wartung jetzt starten"));
    assert!(de_auto_html.contains("Einlösecodes"));
    assert!(de_auto_html.contains("Prüfprotokoll"));
}

#[tokio::test]
async fn test_admin_ui_lang_cookie_suspend_confirm_and_edit_banner() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (_user_sk, user_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.security.admin_token_hash = hash_admin_token("pw-admin-help").unwrap();
    cfg.mode.enable_public_registration = true;
    cfg.mode.registration_gates = vec!["open".to_string()];
    let srv = TestServer::start(cfg).await;
    srv.state
        .db
        .register_or_upgrade_user(
            &srv.state.config,
            &user_pk,
            "free",
            None,
            None,
            "open",
            unix_now(),
        )
        .unwrap();
    let sess_cookie = login_admin_session_cookie(&srv, "pw-admin-help").await;

    // Explicit ?tab=users&lang=de sets HttpOnly SameSite=Strict cookie & renders Suspend confirm + Edit banner
    let users_de_resp = srv
        .client
        .get(format!("{}/admin?tab=users&lang=de", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(users_de_resp.status().as_u16(), 200);
    let lang_cookie_header = users_de_resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .find_map(|v| {
            let s = v.to_str().ok()?;
            s.starts_with("humoco_admin_lang=de").then(|| s.to_string())
        })
        .expect("?lang=de must emit humoco_admin_lang=de cookie");
    assert!(lang_cookie_header.contains("HttpOnly"));
    assert!(lang_cookie_header.contains("SameSite=Strict"));
    assert!(lang_cookie_header.contains("Path=/admin"));
    let lang_cookie_kv = lang_cookie_header.split(';').next().unwrap().to_string();
    let users_de_html = users_de_resp.text().await.unwrap();
    assert!(users_de_html.contains("<html lang=\"de\">"));
    assert!(users_de_html.contains("id=\"editUserBanner\""));
    assert!(users_de_html.contains("id=\"cancelEditUserBtn\""));
    assert!(users_de_html.contains("Sperren</button>"));
    assert!(users_de_html.contains("data-confirm=\"Nutzer "));
    assert!(users_de_html.contains("gespeicherte Daten bleiben erhalten"));

    // Subsequent tab navigation with only the lang cookie stays DE
    let codes_cookie_html = srv
        .client
        .get(format!("{}/admin?tab=codes", srv.base_url))
        .header(
            reqwest::header::COOKIE,
            format!("{sess_cookie}; {lang_cookie_kv}"),
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(codes_cookie_html.contains("<html lang=\"de\">"));
    assert!(codes_cookie_html.contains("Konto-Laufzeit nach Einlösung"));
    assert!(codes_cookie_html.contains("Code einlösbar für"));

    // Explicit ?lang=en overrides cookie and switches back to English
    let back_en_resp = srv
        .client
        .get(format!("{}/admin?tab=codes&lang=en", srv.base_url))
        .header(
            reqwest::header::COOKIE,
            format!("{sess_cookie}; {lang_cookie_kv}"),
        )
        .send()
        .await
        .unwrap();
    assert!(back_en_resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .any(|v| v.to_str().unwrap_or("").starts_with("humoco_admin_lang=en")));
    let back_en_html = back_en_resp.text().await.unwrap();
    assert!(back_en_html.contains("<html lang=\"en\">"));
    assert!(back_en_html.contains("Account Duration After Redemption"));
    assert!(back_en_html.contains("Code Redeemable For"));
}

fn sign_test_lock_delegation(
    admin_sk: &SigningKey,
    lock_pub: [u8; 32],
    write_url: &str,
    read_url: &str,
    issued_at: u64,
) -> human_money_postbox::locks::LockDelegation {
    use ed25519_dalek::Signer as _;
    let admin_pub = admin_sk.verifying_key().to_bytes();
    let msg = human_money_postbox::crypto::format_lock_delegate_signature_message(
        &hex::encode(admin_pub),
        &hex::encode(lock_pub),
        write_url,
        read_url,
        issued_at,
    );
    let sig = admin_sk.sign(msg.as_bytes()).to_bytes();
    human_money_postbox::locks::LockDelegation {
        admin_pub,
        lock_pub,
        write_url: write_url.to_string(),
        read_url: read_url.to_string(),
        issued_at,
        sig,
    }
}

fn extract_admin_csrf(html: &str) -> String {
    let marker = r#"name="csrf" value=""#;
    html.split(marker)
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("csrf hidden input in /admin HTML")
        .to_string()
}

fn base_bootstrap_test_config(admin_pw: &str) -> Config {
    let mut cfg = Config::default();
    cfg.server.admin_pubkey = String::new();
    cfg.mode.enable_admin_app = false;
    cfg.mode.enable_public_registration = true;
    cfg.mode.registration_gates = vec!["code".to_string()];
    cfg.lock.enabled = true;
    cfg.security.admin_token_hash = hash_admin_token(admin_pw).unwrap();
    cfg.security.ip_requests_per_minute = 5000;
    cfg.security.pubkey_requests_per_minute = 5000;
    cfg
}

#[tokio::test]
async fn admin_lock_bootstrap_renders_ui_and_activates_once() {
    let srv = TestServer::start(base_bootstrap_test_config("pw-bs-ui")).await;
    let sess_cookie = login_admin_session_cookie(&srv, "pw-bs-ui").await;
    let (admin_sk, admin_pk) = gen_keypair();

    // Positive baseline: before bootstrap, ?info returns fallback drop_pub and null delegation
    let info_before: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(info_before["drop_pub"].as_str(), Some(admin_pk.as_str()));
    assert!(info_before["lock"]["delegation"].is_null());
    let lock_pub_bytes = srv.state.db.lock_pubkey_bytes().unwrap();
    let write_url = format!("{}/sync.php", srv.base_url);
    let read_url = srv.state.config.read_url();

    // /admin renders EN & DE 2-step bootstrap card with strict CSP intact
    let en_resp = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(en_resp.status().as_u16(), 200);
    let csp = en_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(csp.contains("default-src 'none'") && csp.contains("form-action 'self'"));
    let en_html = en_resp.text().await.unwrap();
    assert!(en_html.contains("input[type=\"checkbox\"]"));
    assert!(en_html.contains("id=\"lockBootstrapBox\""));
    assert!(en_html.contains("Why is this needed?"));
    assert!(en_html.contains("removes it once and adds it again"));
    assert!(!en_html.contains("fallback_drop_pub"));
    assert!(en_html.contains("1. Generate Key &amp; Download Backup"));
    assert!(en_html.contains("2. Activate Online Voucher Protection Now"));
    assert!(en_html.contains(&format!("activate-lock --url {}", write_url)));
    let csrf = extract_admin_csrf(&en_html);

    let de_html = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .header("Accept-Language", "de-DE,de;q=0.9")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(de_html.contains("Online-Gutscheinschutz einmalig aktivieren"));
    assert!(de_html.contains("Warum ist das nötig?"));
    assert!(de_html.contains("entfernt ihn dort einmal und fügt ihn neu hinzu"));
    assert!(!de_html.contains("fallback_drop_pub"));
    assert!(de_html.contains("1. Schlüssel erzeugen &amp; Backup herunterladen"));
    assert!(de_html.contains("2. Online-Gutscheinschutz jetzt aktivieren"));

    // Submit valid first bootstrap delegation via CSRF-protected POST form
    let now = unix_now();
    let del1 = sign_test_lock_delegation(&admin_sk, lock_pub_bytes, &write_url, &read_url, now);
    let del1_json = serde_json::to_string(&del1).unwrap();
    let post1 = srv
        .client
        .post(format!("{}/admin/lock/bootstrap", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("delegation_json", del1_json.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(post1.status().as_u16(), 303);

    let after_html = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(after_html.contains(r#"<span class="badge ok">Delegated</span>"#));
    assert!(!after_html.contains("id=\"lockBootstrapBox\""));
    assert!(after_html.contains("Operator Pubkey (stored in DB)"));
    assert!(after_html.contains(&admin_pk));

    let info_after: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_after["drop_pub"].as_str(), Some(admin_pk.as_str()));
    assert_eq!(
        info_after["lock"]["delegation"]["admin_pub"].as_str(),
        Some(admin_pk.as_str())
    );
    assert_eq!(
        info_after["lock"]["delegation"]["write_url"].as_str(),
        Some(write_url.as_str())
    );
    assert_eq!(
        info_after["lock"]["delegation"]["read_url"].as_str(),
        Some(read_url.as_str())
    );
}

#[tokio::test]
async fn admin_lock_bootstrap_blocks_overwrite_and_honors_config_precedence() {
    let srv = TestServer::start(base_bootstrap_test_config("pw-bs-once")).await;
    let sess_cookie = login_admin_session_cookie(&srv, "pw-bs-once").await;
    let dash_html = srv
        .client
        .get(format!("{}/admin", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf = extract_admin_csrf(&dash_html);
    let (admin_sk, admin_pk) = gen_keypair();
    let (other_sk, other_pk) = gen_keypair();
    let lock_pub_bytes = srv.state.db.lock_pubkey_bytes().unwrap();
    let write_url = format!("{}/sync.php", srv.base_url);
    let read_url = srv.state.config.read_url();
    let now = unix_now();

    let del1 = sign_test_lock_delegation(&admin_sk, lock_pub_bytes, &write_url, &read_url, now);
    srv.state
        .db
        .bootstrap_admin_pubkey_and_delegation(&srv.state.config, del1, now)
        .expect("initial bootstrap must succeed");

    // Second bootstrap attempt with another key MUST fail closed with 409 (both DB and HTTP)
    let del2 = sign_test_lock_delegation(&other_sk, lock_pub_bytes, &write_url, &read_url, now + 1);
    match srv
        .state
        .db
        .bootstrap_admin_pubkey_and_delegation(&srv.state.config, del2.clone(), now + 1)
        .expect_err("second bootstrap must fail closed with 409")
    {
        DbError::Http { status, .. } => assert_eq!(status, 409),
        other => panic!("expected Http 409 on second bootstrap, got {other:?}"),
    }
    let del2_json = serde_json::to_string(&del2).unwrap();
    let post2 = srv
        .client
        .post(format!("{}/admin/lock/bootstrap", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[
            ("csrf", csrf.as_str()),
            ("delegation_json", del2_json.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(post2.status().as_u16(), 303);
    assert_eq!(
        srv.state
            .db
            .effective_admin_pubkey(&srv.state.config)
            .as_deref(),
        Some(admin_pk.as_str())
    );
    assert_eq!(
        hex::encode(
            srv.state
                .db
                .get_lock_delegation()
                .unwrap()
                .unwrap()
                .admin_pub
        ),
        admin_pk
    );

    // Restart persistence + config.toml precedence (using RAII TempDir so redb unlocks cleanly)
    let persist_dir = tempfile::TempDir::new().expect("create persist temp dir");
    let persist_db_path = persist_dir.path().join("persist.redb");
    let mut persist_cfg = base_bootstrap_test_config("pw-bs-persist");
    persist_cfg.server.db_path = persist_db_path.clone();
    persist_cfg.server.public_base_url = "https://persist.example.org".to_string();
    let persist_db = human_money_postbox::db::SyncDb::open(&persist_db_path, "").unwrap();
    let p_lock_pub = persist_db.lock_pubkey_bytes().unwrap();
    let p_del = sign_test_lock_delegation(
        &admin_sk,
        p_lock_pub,
        "https://persist.example.org/sync.php",
        &persist_cfg.read_url(),
        now,
    );
    persist_db
        .bootstrap_admin_pubkey_and_delegation(&persist_cfg, p_del, now)
        .expect("bootstrap on persist DB must succeed");
    drop(persist_db);

    let reopened = human_money_postbox::db::SyncDb::open(&persist_db_path, "").unwrap();
    assert_eq!(
        reopened.effective_admin_pubkey(&persist_cfg).as_deref(),
        Some(admin_pk.as_str())
    );
    let mut override_cfg = persist_cfg;
    override_cfg.server.admin_pubkey = other_pk.clone();
    assert_eq!(
        reopened.effective_admin_pubkey(&override_cfg).as_deref(),
        Some(other_pk.as_str())
    );
    match reopened
        .bootstrap_admin_pubkey_and_delegation(&override_cfg, del2, now + 10)
        .expect_err("bootstrap must fail with 409 when config.toml sets admin_pubkey")
    {
        DbError::Http { status, .. } => assert_eq!(status, 409),
        other => panic!("expected Http 409, got {other:?}"),
    }
    drop(reopened);
    drop(persist_dir);
}

#[tokio::test]
async fn admin_lock_bootstrap_key_authorizes_redelegation_and_revocation() {
    use ed25519_dalek::Signer as _;

    let srv = TestServer::start(base_bootstrap_test_config("pw-bs-auth")).await;
    let (admin_sk, admin_pk) = gen_keypair();
    let (other_sk, other_pk) = gen_keypair();
    let lock_pub_bytes = srv.state.db.lock_pubkey_bytes().unwrap();
    let write_url = format!("{}/sync.php", srv.base_url);
    let read_url = srv.state.config.read_url();
    let now = unix_now();

    let del1 = sign_test_lock_delegation(&admin_sk, lock_pub_bytes, &write_url, &read_url, now);
    srv.state
        .db
        .bootstrap_admin_pubkey_and_delegation(&srv.state.config, del1, now)
        .expect("initial bootstrap must succeed");

    // Re-delegation signed by bootstrapped key -> 200; other key -> 403
    let del_renew =
        sign_test_lock_delegation(&admin_sk, lock_pub_bytes, &write_url, &read_url, now + 5);
    let renew_body = serde_json::to_vec(&del_renew).unwrap();
    let renew_ts = (now + 5) as i64;
    let renew_nonce = random_hex(16);
    let renew_msg = human_money_postbox::crypto::format_admin_put_lock_delegate_message(
        renew_ts,
        &renew_nonce,
        &sha256_hex(&renew_body),
    );
    let renew_sig = hex::encode(admin_sk.sign(renew_msg.as_bytes()).to_bytes());
    let r_renew = srv
        .client
        .put(format!("{}/sync.php?lock_delegate", srv.base_url))
        .header("X-Drop-Pubkey", &admin_pk)
        .header("X-Drop-Timestamp", renew_ts.to_string())
        .header("X-Drop-Nonce", &renew_nonce)
        .header("X-Drop-Signature", &renew_sig)
        .body(renew_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_renew.status().as_u16(), 200);

    let other_nonce = random_hex(16);
    let other_msg = human_money_postbox::crypto::format_admin_put_lock_delegate_message(
        renew_ts,
        &other_nonce,
        &sha256_hex(&renew_body),
    );
    let other_sig = hex::encode(other_sk.sign(other_msg.as_bytes()).to_bytes());
    let r_other = srv
        .client
        .put(format!("{}/sync.php?lock_delegate", srv.base_url))
        .header("X-Drop-Pubkey", &other_pk)
        .header("X-Drop-Timestamp", renew_ts.to_string())
        .header("X-Drop-Nonce", &other_nonce)
        .header("X-Drop-Signature", &other_sig)
        .body(renew_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_other.status().as_u16(), 403);

    // PUT ?revoke signed by bootstrapped key -> 200
    let mut notice = human_money_postbox::crypto::RevocationNotice {
        drop_pub: admin_pk.clone(),
        write_url,
        issued_at: now + 6,
        effective_at: now + 86_400,
        replacement: None,
        reason: Some("Planned sunset test".to_string()),
        signature: String::new(),
    };
    let rev_msg = human_money_postbox::crypto::canonical_revocation_message(&notice);
    notice.signature = hex::encode(admin_sk.sign(rev_msg.as_bytes()).to_bytes());
    let rev_body = serde_json::to_vec(&notice).unwrap();
    let rev_nonce = random_hex(16);
    let rev_ts = (now + 6) as i64;
    let rev_req_msg = human_money_postbox::crypto::format_admin_put_revoke_message(
        rev_ts,
        &rev_nonce,
        &sha256_hex(&rev_body),
    );
    let rev_req_sig = hex::encode(admin_sk.sign(rev_req_msg.as_bytes()).to_bytes());
    let r_rev = srv
        .client
        .put(format!("{}/sync.php?revoke", srv.base_url))
        .header("X-Drop-Pubkey", &admin_pk)
        .header("X-Drop-Timestamp", rev_ts.to_string())
        .header("X-Drop-Nonce", &rev_nonce)
        .header("X-Drop-Signature", &rev_req_sig)
        .body(rev_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_rev.status().as_u16(), 200);
}

#[tokio::test]
async fn admin_lock_bootstrap_rejects_bad_sig_wrong_url_and_placeholder_config() {
    let mut cfg = Config::default();
    cfg.server.admin_pubkey = String::new();
    cfg.mode.enable_admin_app = false;
    cfg.mode.enable_public_registration = true;
    cfg.mode.registration_gates = vec!["code".to_string()];
    cfg.lock.enabled = true;
    cfg.security.admin_token_hash = hash_admin_token("pw-bootstrap-neg").unwrap();
    let srv = TestServer::start(cfg).await;
    let now = unix_now();
    let (admin_sk, _admin_pk) = gen_keypair();
    let lock_pub_bytes = srv.state.db.lock_pubkey_bytes().unwrap();
    let write_url = format!("{}/sync.php", srv.base_url);
    let read_url = srv.state.config.read_url();

    // 1. Tampered signature -> 401
    let mut bad_sig =
        sign_test_lock_delegation(&admin_sk, lock_pub_bytes, &write_url, &read_url, now);
    bad_sig.sig[0] ^= 0xff;
    match srv
        .state
        .db
        .bootstrap_admin_pubkey_and_delegation(&srv.state.config, bad_sig, now)
        .expect_err("tampered signature must fail with 401")
    {
        DbError::Http { status, .. } => assert_eq!(status, 401),
        other => panic!("expected Http 401, got {other:?}"),
    }

    // 2. Wrong write_url -> 400
    let bad_url = sign_test_lock_delegation(
        &admin_sk,
        lock_pub_bytes,
        "https://wrong.example.org/sync.php",
        &read_url,
        now,
    );
    match srv
        .state
        .db
        .bootstrap_admin_pubkey_and_delegation(&srv.state.config, bad_url, now)
        .expect_err("wrong write_url must fail with 400")
    {
        DbError::Http { status, .. } => assert_eq!(status, 400),
        other => panic!("expected Http 400, got {other:?}"),
    }

    // 3. Wrong lock_pub -> 400
    let mut wrong_lock_pub = lock_pub_bytes;
    wrong_lock_pub[0] ^= 0xaa;
    let bad_lock = sign_test_lock_delegation(&admin_sk, wrong_lock_pub, &write_url, &read_url, now);
    match srv
        .state
        .db
        .bootstrap_admin_pubkey_and_delegation(&srv.state.config, bad_lock, now)
        .expect_err("wrong lock_pub must fail with 400")
    {
        DbError::Http { status, .. } => assert_eq!(status, 400),
        other => panic!("expected Http 400, got {other:?}"),
    }

    // DB must remain completely untouched after rejected attempts
    assert!(srv
        .state
        .db
        .effective_admin_pubkey(&srv.state.config)
        .is_none());
    assert!(srv.state.db.get_lock_delegation().unwrap().is_none());

    // 4. Placeholder domain sync.example.org -> 400 and UI hides interactive bootstrap box
    let mut placeholder_cfg = Config::default();
    placeholder_cfg.server.admin_pubkey = String::new();
    placeholder_cfg.server.public_base_url = "https://sync.example.org".to_string();
    placeholder_cfg.mode.enable_admin_app = false;
    placeholder_cfg.mode.enable_public_registration = true;
    placeholder_cfg.mode.registration_gates = vec!["code".to_string()];
    placeholder_cfg.lock.enabled = true;
    placeholder_cfg.security.admin_token_hash = hash_admin_token("pw-placeholder").unwrap();
    let placeholder_srv = TestServer::start(placeholder_cfg).await;
    let ph_del = sign_test_lock_delegation(
        &admin_sk,
        placeholder_srv.state.db.lock_pubkey_bytes().unwrap(),
        "https://sync.example.org/sync.php",
        &placeholder_srv.state.config.read_url(),
        now,
    );
    match placeholder_srv
        .state
        .db
        .bootstrap_admin_pubkey_and_delegation(&placeholder_srv.state.config, ph_del, now)
        .expect_err("placeholder sync.example.org must fail with 400")
    {
        DbError::Http { status, .. } => assert_eq!(status, 400),
        other => panic!("expected Http 400, got {other:?}"),
    }
    let ph_cookie = login_admin_session_cookie(&placeholder_srv, "pw-placeholder").await;
    let ph_html = placeholder_srv
        .client
        .get(format!("{}/admin", placeholder_srv.base_url))
        .header(reqwest::header::COOKIE, &ph_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!ph_html.contains("id=\"lockBootstrapBox\""));
    assert!(ph_html.contains("sync.example.org"));
}

#[tokio::test]
async fn activity_tracking_counts_valid_200_and_304_excluding_404() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let cfg = base_hybrid_config(&admin_pk);
    let srv = TestServer::start(cfg).await;

    let (_user_sk, user_pk) = gen_keypair();
    let now = unix_now();
    srv.state
        .db
        .register_or_upgrade_user(&srv.state.config, &user_pk, "free", None, None, "pow", now)
        .unwrap();
    let slot_id = user_pk.clone();
    let put_res = srv
        .state
        .db
        .put_slot(
            &srv.state.config,
            &user_pk,
            "card",
            b"encrypted-card-payload",
            &human_money_postbox::db::ConditionalPrecondition::None,
            now,
        )
        .unwrap();

    let data_dir = srv.state.config.server.data_dir.trim_matches('/');
    // 404 bot noise must NOT count as Card activity
    let miss_resp = srv
        .client
        .get(format!(
            "{}/{}/{}.card.bin",
            srv.base_url,
            data_dir,
            "d".repeat(64)
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(miss_resp.status().as_u16(), 404);
    let act_after_404 = srv.state.metrics.activity_snapshot(now);
    let card_404 = act_after_404
        .categories
        .iter()
        .find(|r| r.key == "card")
        .unwrap();
    assert_eq!(card_404.total, 0);

    // Valid 200 GET counts as 1
    let hit_resp = srv
        .client
        .get(format!(
            "{}/{}/{}.card.bin",
            srv.base_url, data_dir, slot_id
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(hit_resp.status().as_u16(), 200);
    // Valid 304 GET counts as 2
    let not_mod_resp = srv
        .client
        .get(format!(
            "{}/{}/{}.card.bin",
            srv.base_url, data_dir, slot_id
        ))
        .header(
            reqwest::header::IF_NONE_MATCH,
            format!("\"{}\"", put_res.etag),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(not_mod_resp.status().as_u16(), 304);
    let act_after_hits = srv.state.metrics.activity_snapshot(now);
    let card_hits = act_after_hits
        .categories
        .iter()
        .find(|r| r.key == "card")
        .unwrap();
    assert_eq!(card_hits.total, 2);
}

#[tokio::test]
async fn daily_registration_limit_code_admin_reset_and_zero_pii_event_log() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.registration_gates = vec!["pow".to_string()];
    cfg.security.max_registrations_per_ipv4_24_per_day = 1;
    cfg.security.max_registrations_per_ipv6_48_per_day = 1;
    cfg.security.pow_difficulty_bits = 8;
    cfg.security.admin_token_hash = hash_admin_token("pw-reg-reset").unwrap();
    let srv = TestServer::start(cfg).await;
    let now = unix_now();

    let blocked_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    assert!(srv
        .state
        .rate_limiter
        .check_and_record_registration_subnet(blocked_ip));
    assert_eq!(
        srv.state.rate_limiter.blocked_registration_subnets_today(),
        1
    );

    let (_new_sk, new_pk) = gen_keypair();
    let lim_resp = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": new_pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(lim_resp.status().as_u16(), 429);
    let retry_after: u64 = lim_resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("Retry-After header must be present");
    assert!(retry_after >= 60);
    let body: serde_json::Value = lim_resp.json().await.unwrap();
    assert_eq!(body["code"], "daily_registration_limit");
    assert_eq!(body["error"], "Daily subnet registration limit reached");

    let ops = srv.state.collect_ops_snapshot(now).unwrap().ops.unwrap();
    assert_eq!(ops.registration_limit_hits, 1);
    assert_eq!(ops.blocked_registration_subnets_today, 1);
    assert_eq!(ops.security_events.len(), 1);
    assert_eq!(
        ops.security_events[0].kind,
        human_money_postbox::metrics::SecurityEventKind::RegSubnetLimit
    );
    assert_eq!(ops.security_events[0].detail.as_deref(), Some("pow"));
    let serialized_events = serde_json::to_string(&ops.security_events).unwrap();
    assert!(!serialized_events.contains("127.0.0.1"));
    assert!(!serialized_events.contains(&new_pk));

    let sess_cookie = login_admin_session_cookie(&srv, "pw-reg-reset").await;
    let html = srv
        .client
        .get(format!("{}/admin?lang=de", srv.base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains("/admin/ratelimit/reset-registrations"));
    assert!(html.contains("Tages-Registrierungslimit zurücksetzen"));
    assert!(html.contains("Serverweite Aktivität (RAM, Zero-PII)"));
    assert!(html.contains("Registrierungs-Tageslimit (Rechenaufgabe)"));

    let bad_csrf = srv
        .client
        .post(format!(
            "{}/admin/ratelimit/reset-registrations",
            srv.base_url
        ))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[("csrf", "invalid-csrf")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status().as_u16(), 303);
    assert!(bad_csrf
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("e=expired"));
    assert_eq!(
        srv.state.rate_limiter.blocked_registration_subnets_today(),
        1
    );

    let csrf = html
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("csrf input present")
        .to_string();
    let ok_reset = srv
        .client
        .post(format!(
            "{}/admin/ratelimit/reset-registrations",
            srv.base_url
        ))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .form(&[("csrf", csrf.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(ok_reset.status().as_u16(), 303);
    assert_eq!(
        srv.state.rate_limiter.blocked_registration_subnets_today(),
        0
    );

    let after_reset = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": new_pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(after_reset.status().as_u16(), 200);
}

#[tokio::test]
async fn admin_overview_active_config_renders_allowlist_and_redacts_secrets() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    let pepper_secret = "ab".repeat(32);
    let admin_hash = hash_admin_token("pw-active-cfg").unwrap();
    let api_hash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let smtp_secret = "SUPER-SECRET-SMTP-PASS-999";
    let webhook_secret = "SUPER-SECRET-WEBHOOK-TOKEN-888";

    cfg.server.server_pepper_hex = pepper_secret.clone();
    cfg.security.admin_token_hash = admin_hash.clone();
    cfg.security.api_bearer_token_hash = api_hash.to_string();
    cfg.email.smtp_password = smtp_secret.to_string();
    cfg.notifications.webhook_bearer_token = webhook_secret.to_string();

    cfg.mode.register_path = "/join-humoco".to_string();
    cfg.mode.registration_gates = vec!["pow".to_string(), "code".to_string()];
    cfg.mode.default_public_profile = "free".to_string();
    cfg.security.pow_difficulty_bits = 23;
    cfg.security.max_registrations_per_ipv4_24_per_day = 17;
    cfg.security.max_registrations_per_ipv6_48_per_day = 19;
    cfg.storage.max_free_users = 4321;
    cfg.lock.free_tickets_per_day = 12;
    cfg.email.max_accounts_per_email = 4;
    cfg.notifications.report_schedule = "weekly".to_string();

    let srv = TestServer::start(cfg).await;
    let sess_cookie = login_admin_session_cookie(&srv, "pw-active-cfg").await;

    for (lang, heading, note_frag, set_word) in [
        (
            "de",
            "Aktive Konfiguration (schreibgeschützt)",
            "Änderungen erfolgen in <code>config.toml</code>",
            "gesetzt",
        ),
        (
            "en",
            "Active Configuration (read-only)",
            "changes are made in <code>config.toml</code>",
            "set",
        ),
    ] {
        let html = srv
            .client
            .get(format!("{}/admin?lang={}", srv.base_url, lang))
            .header(reqwest::header::COOKIE, &sess_cookie)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();

        assert!(html.contains(r#"<details id="activeConfigDetails">"#));
        assert!(html.contains(heading));
        assert!(html.contains(note_frag));
        for expected in [
            "security.pow_difficulty_bits",
            "<td>23</td>",
            "security.max_registrations_per_ipv4_24_per_day",
            "<td>17</td>",
            "security.max_registrations_per_ipv6_48_per_day",
            "<td>19</td>",
            "storage.max_free_users",
            "<td>4321</td>",
            "lock.free_tickets_per_day",
            "<td>12</td>",
            "email.max_accounts_per_email",
            "<td>4</td>",
            "<td>/join-humoco</td>",
            "<td>weekly</td>",
            set_word,
        ] {
            assert!(
                html.contains(expected),
                "missing expected allowlisted token {expected:?} in lang={lang}"
            );
        }
        // Strict secret/hash redaction check
        for forbidden in [
            pepper_secret.as_str(),
            admin_hash.as_str(),
            api_hash,
            smtp_secret,
            webhook_secret,
        ] {
            assert!(
                !html.contains(forbidden),
                "secret/hash leaked into /admin HTML (lang={lang})"
            );
        }
        // Read-only card must not render any config-edit form action
        let details_slice = html
            .split(r#"<details id="activeConfigDetails">"#)
            .nth(1)
            .and_then(|s| s.split("</details>").next())
            .expect("activeConfigDetails block present");
        assert!(!details_slice.contains("<form"));
        assert!(!details_slice.contains("style="));
    }
}

#[tokio::test]
async fn email_registration_flow_is_bilingual_matches_app_labels_and_rejects_spoofed_msg() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.registration_gates = vec!["email".to_string()];
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    cfg.email.max_accounts_per_email = 2;
    let srv = TestServer::start(cfg).await;

    // 1. German email registration flow even when Accept-Language is English (explicit lang=de)
    let (_, de_pk) = gen_keypair();
    let de_reg_resp = srv
        .client
        .get(format!("{}/register?key={}&lang=de", srv.base_url, de_pk))
        .header("Accept-Language", "en-US")
        .send()
        .await
        .unwrap();
    assert_eq!(de_reg_resp.status().as_u16(), 200);
    let de_reg_html = de_reg_resp.text().await.unwrap();
    assert!(de_reg_html.contains(r#"<input type="hidden" name="lang" value="de">"#));

    let de_submit = srv
        .client
        .post(format!("{}/register/email", srv.base_url))
        .header("Accept-Language", "en-US")
        .form(&[
            ("pubkey", de_pk.as_str()),
            ("email", "nutzer@example.de"),
            ("lang", "de"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(de_submit.status().as_u16(), 303);
    let de_submit_loc = de_submit
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        de_submit_loc.contains("msg=email_sent&lang=de"),
        "loc={de_submit_loc}"
    );
    let de_sent_html = srv
        .client
        .get(format!("{}{}", srv.base_url, de_submit_loc))
        .header("Accept-Language", "en-US")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(de_sent_html.contains("Bestätigungslink versendet."));

    let de_mails = srv.state.mailer.take_recorded();
    assert_eq!(de_mails.len(), 1);
    assert!(de_mails[0]
        .subject
        .contains("Freischaltung des Postfach-Schlüssels bestätigen"));
    assert!(de_mails[0]
        .body
        .contains("Konten mit dieser E-Mail: 0 / 2 (nach Freischaltung: 1 / 2, 1 frei)"));
    let de_confirm_url = de_mails[0]
        .body
        .lines()
        .find(|l| l.starts_with("http://"))
        .expect("confirm link in email")
        .trim()
        .to_string();
    assert!(de_confirm_url.ends_with("&lang=de"), "url={de_confirm_url}");

    let de_confirm_get = srv
        .client
        .get(&de_confirm_url)
        .header("Accept-Language", "en-US")
        .send()
        .await
        .unwrap();
    assert_eq!(de_confirm_get.status().as_u16(), 200);
    let de_confirm_html = de_confirm_get.text().await.unwrap();
    assert!(de_confirm_html.contains("<html lang=\"de\">"));
    assert!(de_confirm_html.contains("Schlüssel jetzt freischalten"));
    assert!(de_confirm_html.contains(r#"<input type="hidden" name="lang" value="de">"#));

    let de_tok = extract_confirm_token(&de_mails[0].body);
    let de_confirm_post = srv
        .client
        .post(format!("{}/register/confirm", srv.base_url))
        .header("Accept-Language", "en-US")
        .form(&[("token", de_tok.as_str()), ("lang", "de")])
        .send()
        .await
        .unwrap();
    assert_eq!(de_confirm_post.status().as_u16(), 303);
    let de_done_loc = de_confirm_post
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        de_done_loc.contains("msg=key_activated&count=1&max=2&lang=de"),
        "loc={de_done_loc}"
    );
    let de_done_html = srv
        .client
        .get(format!("{}{}", srv.base_url, de_done_loc))
        .header("Accept-Language", "en-US")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let de_banner = de_done_html
        .split(r#"<div class="alert ok">"#)
        .nth(1)
        .and_then(|s| s.split("</div>").next())
        .expect("green banner rendered after German activation");
    assert!(de_banner.contains("(1/2 Konten für diese E-Mail.)"));
    assert!(de_banner.contains("Freischaltung prüfen"));
    assert!(de_banner.contains("Abgleich &amp; Sichtbarkeit"));
    assert!(de_done_html.contains("Freischaltung ausstehend"));
    assert!(de_done_html.contains("<strong>Freischaltung prüfen</strong>"));
    assert!(!de_done_html.contains("Re-check Activation"));
    assert!(!de_done_html.contains("Aktivierung erneut prüfen"));

    // 2. English email registration flow even when Accept-Language is German (explicit lang=en)
    let (_, en_pk) = gen_keypair();
    let en_submit = srv
        .client
        .post(format!("{}/register/email", srv.base_url))
        .header("Accept-Language", "de-DE")
        .form(&[
            ("pubkey", en_pk.as_str()),
            ("email", "nutzer@example.de"),
            ("lang", "en"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(en_submit.status().as_u16(), 303);
    let en_mails = srv.state.mailer.take_recorded();
    assert_eq!(en_mails.len(), 1);
    assert!(en_mails[0].subject.contains("Confirm Sync Key Activation"));
    assert!(en_mails[0].body.contains("&lang=en"));

    let en_tok = extract_confirm_token(&en_mails[0].body);
    let en_confirm_post = srv
        .client
        .post(format!("{}/register/confirm", srv.base_url))
        .header("Accept-Language", "de-DE")
        .form(&[("token", en_tok.as_str()), ("lang", "en")])
        .send()
        .await
        .unwrap();
    assert_eq!(en_confirm_post.status().as_u16(), 303);
    let en_done_loc = en_confirm_post
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        en_done_loc.contains("msg=key_activated&count=2&max=2&lang=en"),
        "loc={en_done_loc}"
    );
    let en_done_html = srv
        .client
        .get(format!("{}{}", srv.base_url, en_done_loc))
        .header("Accept-Language", "de-DE")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let en_banner = en_done_html
        .split(r#"<div class="alert ok">"#)
        .nth(1)
        .and_then(|s| s.split("</div>").next())
        .expect("green banner rendered after English activation");
    assert!(en_banner.contains("(2/2 accounts for this email.)"));
    assert!(en_banner.contains("Check activation"));
    assert!(en_banner.contains("Sync &amp; Visibility"));
    assert!(en_done_html.contains("Key verification pending"));
    assert!(en_done_html.contains("<strong>Check activation</strong>"));
    assert!(!en_done_html.contains("Re-check Activation"));
}

#[tokio::test]
async fn register_msg_allowlist_and_legacy_confirm_lang_edges() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.registration_gates = vec!["email".to_string()];
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    let srv = TestServer::start(cfg).await;
    let (_, de_pk) = gen_keypair();

    // Closed ?msg= allowlist ignores spoofed arbitrary green banners; malformed numeric params stay HTTP 200
    let spoof_resp = srv
        .client
        .get(format!(
            "{}/register?key={}&msg=Free+Money+Claim+Here&count=abc&max=xyz&lang=de",
            srv.base_url, de_pk
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(spoof_resp.status().as_u16(), 200);
    let spoof_html = spoof_resp.text().await.unwrap();
    assert!(!spoof_html.contains(r#"<div class="alert ok">"#));
    assert!(!spoof_html.contains("Free Money Claim Here"));

    // Malformed or inconsistent count/max on a valid key_activated code must stay HTTP 200 and omit bogus counts
    let bad_count_resp = srv
        .client
        .get(format!(
            "{}/register?key={}&msg=key_activated&count=abc&max=xyz&lang=de",
            srv.base_url, de_pk
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_count_resp.status().as_u16(), 200);
    let bad_count_html = bad_count_resp.text().await.unwrap();
    assert!(bad_count_html.contains("Schlüssel aktiviert! Zurück in der Human-Money-App"));

    let bogus_range_html = srv
        .client
        .get(format!(
            "{}/register?key={}&msg=key_activated&count=9999&max=1&lang=de",
            srv.base_url, de_pk
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(bogus_range_html.contains("Schlüssel aktiviert! Zurück in der Human-Money-App"));
    assert!(!bogus_range_html.contains("9999/1"));

    // Early validation errors on POST /register/email must preserve explicit lang=de
    let bad_email_resp = srv
        .client
        .post(format!("{}/register/email", srv.base_url))
        .header("Accept-Language", "en-US")
        .form(&[
            ("pubkey", de_pk.as_str()),
            ("email", "not-an-email"),
            ("lang", "de"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_email_resp.status().as_u16(), 303);
    let bad_email_loc = bad_email_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(bad_email_loc.ends_with("&lang=de"), "loc={bad_email_loc}");

    // Legacy confirm link without &lang= must still follow Accept-Language: de-DE
    let legacy_confirm_html = srv
        .client
        .get(format!(
            "{}/register/confirm?token={}",
            srv.base_url,
            sign_stateless_token(
                srv.state.db.pepper(),
                &SignedActionToken {
                    action: "confirm_register".to_string(),
                    pubkey: gen_keypair().1,
                    email_hmac: "00".repeat(32),
                    contact_email: None,
                    profile: "free".to_string(),
                    exp: unix_now().saturating_add(600),
                    jti: "legacy-lang-test-jti".to_string(),
                },
            )
        ))
        .header("Accept-Language", "de-DE")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(legacy_confirm_html.contains("<html lang=\"de\">"));
    assert!(legacy_confirm_html.contains("Schlüssel jetzt freischalten"));

    // Spoofed profile on code_redeemed must NOT reflect arbitrary text
    let spoof_prof_resp = srv
        .client
        .get(format!(
            "{}/register?key={}&msg=code_redeemed&profile=FAKE_VIP_TIER&lang=en",
            srv.base_url, de_pk
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(spoof_prof_resp.status().as_u16(), 200);
    let spoof_prof_html = spoof_prof_resp.text().await.unwrap();
    assert!(spoof_prof_html.contains("Code redeemed!"));
    assert!(!spoof_prof_html.contains("FAKE_VIP_TIER"));
}
