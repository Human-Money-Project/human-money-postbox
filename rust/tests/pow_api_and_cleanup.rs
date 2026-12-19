mod common;
use common::*;

use ed25519_dalek::{Signer, SigningKey};
use human_money_postbox::config::Config;
use human_money_postbox::crypto::{
    create_pow_challenge, format_pow_registration_message, leading_zero_bits, sha256_hex, unix_now,
};
use human_money_postbox::db::{AccountStatus, ConditionalPrecondition};
use sha2::{Digest, Sha256};

fn solve_pow_nonce(challenge: &str, difficulty_bits: u8) -> String {
    for n in 0u64..10_000_000 {
        let nonce_str = n.to_string();
        let mut hasher = Sha256::new();
        hasher.update(challenge.as_bytes());
        hasher.update(b":");
        hasher.update(nonce_str.as_bytes());
        if leading_zero_bits(&hasher.finalize()) >= difficulty_bits {
            return nonce_str;
        }
    }
    panic!("Failed to solve test PoW nonce within bound");
}

fn pow_api_config(admin_pk: &str, difficulty_bits: u8) -> Config {
    let mut cfg = base_hybrid_config(admin_pk);
    cfg.mode.enable_builtin_ui = false;
    cfg.mode.enable_public_registration = true;
    cfg.mode.registration_gates = vec!["pow".to_string(), "email".to_string()];
    cfg.security.pow_difficulty_bits = difficulty_bits;
    cfg
}

#[tokio::test]
async fn pow_api_challenge_and_submit_succeeds_without_builtin_ui_and_info_exposes_registration() {
    let (_, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let srv = TestServer::start(pow_api_config(&admin_pk, 8)).await;

    let info: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["registration"]["pow_difficulty_bits"], 8);
    assert_eq!(info["registration"]["gates"], serde_json::json!(["pow"]));

    let chal_resp = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": user_pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(chal_resp.status().as_u16(), 200);
    let chal_json: serde_json::Value = chal_resp.json().await.unwrap();
    let challenge = chal_json["challenge"].as_str().unwrap().to_string();
    assert_eq!(chal_json["difficulty_bits"], 8);
    assert!(chal_json["expires_at"].as_u64().unwrap() > unix_now());

    let nonce = solve_pow_nonce(&challenge, 8);
    let msg = format_pow_registration_message(&admin_pk, &user_pk, &challenge, &nonce);
    let sig = hex::encode(user_sk.sign(msg.as_bytes()).to_bytes());

    let sub_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": challenge,
            "nonce": nonce,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_resp.status().as_u16(), 200);
    let sub_json: serde_json::Value = sub_resp.json().await.unwrap();
    assert_eq!(sub_json["registered"], true);
    assert_eq!(sub_json["profile"], "free");

    let rec = srv.state.db.get_registered_user(&user_pk).unwrap().unwrap();
    assert_eq!(rec.status, AccountStatus::Active);
    assert_eq!(rec.registration_gate, "pow");
}

#[tokio::test]
async fn pow_api_rejects_cross_server_replay_signature() {
    let (_, admin_pk) = gen_keypair();
    let (_, other_server_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let srv = TestServer::start(pow_api_config(&admin_pk, 6)).await;

    let chal_json: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": user_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let challenge = chal_json["challenge"].as_str().unwrap();
    let nonce = solve_pow_nonce(challenge, 6);

    // Signed for a different server's drop_pub
    let wrong_msg = format_pow_registration_message(&other_server_pk, &user_pk, challenge, &nonce);
    let sig = hex::encode(user_sk.sign(wrong_msg.as_bytes()).to_bytes());

    let resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": challenge,
            "nonce": nonce,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "Invalid PoW registration signature");
    assert!(srv
        .state
        .db
        .get_registered_user(&user_pk)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn pow_api_rejects_whitespace_padded_challenge_and_jti_replay() {
    let (_, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let srv = TestServer::start(pow_api_config(&admin_pk, 6)).await;

    let chal_json: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": user_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let challenge = chal_json["challenge"].as_str().unwrap();
    let nonce = solve_pow_nonce(challenge, 6);

    let padded = format!(" {} ", challenge);
    let padded_msg = format_pow_registration_message(&admin_pk, &user_pk, &padded, &nonce);
    let padded_sig = hex::encode(user_sk.sign(padded_msg.as_bytes()).to_bytes());
    let padded_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": padded,
            "nonce": nonce,
            "signature": padded_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(padded_resp.status().as_u16(), 400);
    let padded_body: serde_json::Value = padded_resp.json().await.unwrap();
    assert_eq!(padded_body["error"], "Malformed PoW challenge");

    // Clean submit succeeds once
    let valid_msg = format_pow_registration_message(&admin_pk, &user_pk, challenge, &nonce);
    let valid_sig = hex::encode(user_sk.sign(valid_msg.as_bytes()).to_bytes());
    let ok_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": challenge,
            "nonce": nonce,
            "signature": valid_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 200);

    // Remove user account while retaining USED_ACTION_JTIS, then replay the exact same HTTP
    // POST /register/pow/submit request -> must fail with 409 "PoW challenge already used"
    let del_outcome = srv.state.db.delete_account_as_admin(&user_pk).unwrap();
    assert!(del_outcome.deleted_account);
    let replay_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": challenge,
            "nonce": nonce,
            "signature": valid_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status().as_u16(), 409);
    let replay_body: serde_json::Value = replay_resp.json().await.unwrap();
    assert_eq!(replay_body["error"], "PoW challenge already used");
}

#[tokio::test]
async fn pow_api_enforces_max_free_users_without_burning_jti() {
    let (_, admin_pk) = gen_keypair();
    let (u1_sk, u1_pk) = gen_keypair();
    let (u2_sk, u2_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.storage.max_free_users = 1;
    let srv = TestServer::start(cfg).await;

    // Register first user via PoW API
    let c1: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": u1_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch1 = c1["challenge"].as_str().unwrap();
    let n1 = solve_pow_nonce(ch1, 6);
    let s1 = hex::encode(
        u1_sk
            .sign(format_pow_registration_message(&admin_pk, &u1_pk, ch1, &n1).as_bytes())
            .to_bytes(),
    );
    let r1 = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(
            &serde_json::json!({ "pubkey": u1_pk, "challenge": ch1, "nonce": n1, "signature": s1 }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 200);

    // Pre-issue challenge for u2, then verify challenge gate now rejects at 503
    let c2_blocked = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": u2_pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(c2_blocked.status().as_u16(), 503);
    let c2_err: serde_json::Value = c2_blocked.json().await.unwrap();
    assert_eq!(c2_err["error"], "free_user_limit_reached");

    // Submit with a pre-created challenge must return 503 and NOT burn the JTI
    let now = unix_now();
    let pre_ch = create_pow_challenge(srv.state.db.pepper(), &u2_pk, 6, now);
    let pre_n = solve_pow_nonce(&pre_ch, 6);
    let pre_sig = hex::encode(
        u2_sk
            .sign(format_pow_registration_message(&admin_pk, &u2_pk, &pre_ch, &pre_n).as_bytes())
            .to_bytes(),
    );
    let sub_blocked = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": u2_pk,
            "challenge": pre_ch,
            "nonce": pre_n,
            "signature": pre_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_blocked.status().as_u16(), 503);

    // After increasing max_free_users, the exact same JTI can still succeed
    let mut larger_cfg = (*srv.state.config).clone();
    larger_cfg.storage.max_free_users = 2;
    let jti = format!("pow:{}", sha256_hex(pre_ch.as_bytes()));
    let rec = srv
        .state
        .db
        .register_pow_user_atomic(&larger_cfg, &u2_pk, &jti, now + 300, now)
        .unwrap();
    assert_eq!(rec.pubkey, u2_pk);

    // max_free_users = 0 means unlimited, and non-free-pool profiles are never capped by it
    let (_, u3_pk) = gen_keypair();
    let mut unlimited_cfg = larger_cfg.clone();
    unlimited_cfg.storage.max_free_users = 0;
    let c3 = create_pow_challenge(srv.state.db.pepper(), &u3_pk, 6, now);
    let j3 = format!("pow:{}", sha256_hex(c3.as_bytes()));
    let r3 = srv
        .state
        .db
        .register_pow_user_atomic(&unlimited_cfg, &u3_pk, &j3, now + 300, now)
        .unwrap();
    assert_eq!(r3.profile, "free");

    let (_, pro_pk) = gen_keypair();
    let mut pro_default_cfg = (*srv.state.config).clone();
    pro_default_cfg.storage.max_free_users = 1; // already saturated by existing free users
    pro_default_cfg.mode.default_public_profile = "pro".to_string();
    let c4 = create_pow_challenge(srv.state.db.pepper(), &pro_pk, 6, now);
    let j4 = format!("pow:{}", sha256_hex(c4.as_bytes()));
    let r4 = srv
        .state
        .db
        .register_pow_user_atomic(&pro_default_cfg, &pro_pk, &j4, now + 300, now)
        .unwrap();
    assert_eq!(r4.profile, "pro");
}

#[tokio::test]
async fn maintenance_prunes_inactive_empty_free_account_but_preserves_suspended_paid_and_hybrid() {
    let (_, admin_pk) = gen_keypair();
    let (_, stale_pk) = gen_keypair();
    let (_, fresh_pk) = gen_keypair();
    let (_, suspended_pk) = gen_keypair();
    let (_, time_limited_free_pk) = gen_keypair();
    let (_, unlimited_pro_pk) = gen_keypair();
    let (_, hybrid_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.storage.inactive_free_account_days = 60;
    let srv = TestServer::start(cfg).await;
    let db = &srv.state.db;
    let t0 = unix_now();

    db.register_or_upgrade_user(
        &srv.state.config,
        &stale_pk,
        "free",
        Some("stale@example.org"),
        None,
        "email",
        t0,
    )
    .unwrap();
    db.put_slot(
        &srv.state.config,
        &stale_pk,
        "wot",
        b"old-wot",
        &ConditionalPrecondition::None,
        t0,
    )
    .unwrap();

    db.register_or_upgrade_user(
        &srv.state.config,
        &suspended_pk,
        "free",
        Some("banned@example.org"),
        None,
        "email",
        t0,
    )
    .unwrap();
    db.set_user_status(&suspended_pk, AccountStatus::Suspended, t0)
        .unwrap();

    db.register_or_upgrade_user(
        &srv.state.config,
        &time_limited_free_pk,
        "free",
        None,
        Some(365),
        "code",
        t0,
    )
    .unwrap();
    db.register_or_upgrade_user(
        &srv.state.config,
        &unlimited_pro_pk,
        "pro",
        None,
        None,
        "code",
        t0,
    )
    .unwrap();
    db.register_or_upgrade_user(
        &srv.state.config,
        &hybrid_pk,
        "free",
        None,
        None,
        "open",
        t0,
    )
    .unwrap();
    db.put_admin_members(
        &srv.state.config,
        "card",
        std::slice::from_ref(&hybrid_pk),
        t0,
    )
    .unwrap();
    db.register_or_upgrade_user(
        &srv.state.config,
        &fresh_pk,
        "free",
        None,
        None,
        "pow",
        t0 + 35 * 86_400,
    )
    .unwrap();

    db.run_maintenance(&srv.state.config, t0 + 90 * 86_400)
        .unwrap();

    assert!(db.get_registered_user(&stale_pk).unwrap().is_none());
    let stale_status = db
        .check_email_registration_allowed(&srv.state.config, "stale@example.org", &fresh_pk)
        .unwrap();
    assert_eq!(stale_status.active_count, 0);
    assert_eq!(
        db.get_registered_user(&suspended_pk)
            .unwrap()
            .unwrap()
            .status,
        AccountStatus::Suspended
    );
    // Assigning default_public_profile ("free") normalizes valid_until = None so zombie free accounts are pruned when inactive
    assert!(
        db.get_registered_user(&time_limited_free_pk)
            .unwrap()
            .is_none(),
        "default_public_profile normalizes valid_until=None and is pruned when inactive"
    );
    assert!(db.get_registered_user(&unlimited_pro_pk).unwrap().is_some());
    assert!(db.get_registered_user(&hybrid_pk).unwrap().is_some());
    assert!(db.get_registered_user(&fresh_pk).unwrap().is_some());
}

#[tokio::test]
async fn maintenance_prunes_inactive_free_account_with_unexpired_slot_while_preserving_active_one()
{
    let (_, admin_pk) = gen_keypair();
    let (_, activity_bumped_pk) = gen_keypair();
    let (_, active_slot_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.storage.inactive_free_account_days = 60;
    let srv = TestServer::start(cfg).await;
    let db = &srv.state.db;
    let t0 = unix_now();

    // Preserved via write activity at day 35 (55d < 60d)
    db.register_or_upgrade_user(
        &srv.state.config,
        &activity_bumped_pk,
        "free",
        None,
        None,
        "pow",
        t0,
    )
    .unwrap();
    db.put_slot(
        &srv.state.config,
        &activity_bumped_pk,
        "wot",
        b"short-wot",
        &ConditionalPrecondition::None,
        t0 + 35 * 86_400,
    )
    .unwrap();

    // Idle 80d (>= 60d) with an unexpired 90d backup uploaded at day 10 -> Packet A purges both account and slot!
    db.register_or_upgrade_user(
        &srv.state.config,
        &active_slot_pk,
        "free",
        None,
        None,
        "pow",
        t0,
    )
    .unwrap();
    db.put_slot(
        &srv.state.config,
        &active_slot_pk,
        "backup",
        b"live-backup",
        &ConditionalPrecondition::None,
        t0 + 10 * 86_400,
    )
    .unwrap();

    db.run_maintenance(&srv.state.config, t0 + 90 * 86_400)
        .unwrap();

    assert!(db
        .get_registered_user(&activity_bumped_pk)
        .unwrap()
        .is_some());
    assert!(db.get_registered_user(&active_slot_pk).unwrap().is_none());
    assert!(db
        .get_slot_blob(
            &srv.state.config,
            "backup",
            &active_slot_pk,
            t0 + 90 * 86_400
        )
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn suspended_free_account_does_not_consume_pool_cap_and_is_rejected_by_pow_api() {
    let (_, admin_pk) = gen_keypair();
    let (banned_sk, banned_pk) = gen_keypair();
    let (active_sk, active_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.storage.max_free_users = 1;
    let srv = TestServer::start(cfg).await;

    let t0 = unix_now();
    srv.state
        .db
        .register_or_upgrade_user(&srv.state.config, &banned_pk, "free", None, None, "pow", t0)
        .unwrap();
    srv.state
        .db
        .set_user_status(&banned_pk, AccountStatus::Suspended, t0)
        .unwrap();

    // Suspended account MUST be rejected with 403 on both challenge and submit
    let banned_chal = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": banned_pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(banned_chal.status().as_u16(), 403);

    let pre_ch = create_pow_challenge(srv.state.db.pepper(), &banned_pk, 6, t0);
    let pre_n = solve_pow_nonce(&pre_ch, 6);
    let pre_sig = hex::encode(
        banned_sk
            .sign(
                format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{banned_pk}\n{pre_ch}\n{pre_n}")
                    .as_bytes(),
            )
            .to_bytes(),
    );
    let banned_sub = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": banned_pk,
            "challenge": pre_ch,
            "nonce": pre_n,
            "signature": pre_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(banned_sub.status().as_u16(), 403);

    // Suspended ban record must NOT consume max_free_users = 1, so active_pk succeeds!
    let c_active: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": active_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch = c_active["challenge"].as_str().unwrap();
    let n = solve_pow_nonce(ch, 6);
    let sig = hex::encode(
        active_sk
            .sign(format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{active_pk}\n{ch}\n{n}").as_bytes())
            .to_bytes(),
    );
    let ok_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": active_pk,
            "challenge": ch,
            "nonce": n,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 200);
}

#[tokio::test]
async fn concurrent_subnet_burst_enforces_daily_cap_and_failed_submit_releases_reservation() {
    let (_, admin_pk) = gen_keypair();
    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.security.max_registrations_per_ipv4_24_per_day = 1;
    let srv = TestServer::start(cfg).await;

    let now = unix_now();
    // 1. Pre-create a valid PoW for bad_pk whose DB write will fail because max_free_users=0 after?
    // Wait: fail via already-used JTI so try_reserve_registration_subnet IS taken then dropped before commit!
    let (fail_sk, fail_pk) = gen_keypair();
    let used_ch = create_pow_challenge(srv.state.db.pepper(), &fail_pk, 6, now);
    let used_jti = format!("pow:{}", sha256_hex(used_ch.as_bytes()));
    srv.state
        .db
        .consume_action_jti(&used_jti, now + 300, now)
        .unwrap();
    let used_n = solve_pow_nonce(&used_ch, 6);
    let used_sig = hex::encode(
        fail_sk
            .sign(
                format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{fail_pk}\n{used_ch}\n{used_n}")
                    .as_bytes(),
            )
            .to_bytes(),
    );
    let fail_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": fail_pk,
            "challenge": used_ch,
            "nonce": used_n,
            "signature": used_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fail_resp.status().as_u16(), 409);

    // 2. Concurrent valid submissions with cap = 1: dropped reservation must have released the slot,
    //    so EXACTLY 1 concurrent submit returns 200 and the other 4 return 429!
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let (sk, pk) = gen_keypair();
        let ch = create_pow_challenge(srv.state.db.pepper(), &pk, 6, now);
        let n = solve_pow_nonce(&ch, 6);
        let sig = hex::encode(
            sk.sign(format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{pk}\n{ch}\n{n}").as_bytes())
                .to_bytes(),
        );
        let client = srv.client.clone();
        let url = format!("{}/register/pow/submit", srv.base_url);
        set.spawn(async move {
            client
                .post(url)
                .json(&serde_json::json!({
                    "pubkey": pk,
                    "challenge": ch,
                    "nonce": n,
                    "signature": sig,
                }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });
    }
    let mut statuses = Vec::with_capacity(5);
    while let Some(res) = set.join_next().await {
        statuses.push(res.unwrap());
    }
    let ok_count = statuses.iter().filter(|&&s| s == 200).count();
    let throttled_count = statuses.iter().filter(|&&s| s == 429).count();
    assert_eq!(
        ok_count, 1,
        "Exact /24 daily cap of 1 must hold under concurrency: {:?}",
        statuses
    );
    assert_eq!(
        throttled_count, 4,
        "Remaining concurrent requests must get 429: {:?}",
        statuses
    );
}

#[tokio::test]
async fn pow_submit_returns_only_profile_granted_channels() {
    let (_, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let mut cfg = pow_api_config(&admin_pk, 6);
    // Remove "backup" from free profile while keeping it on "pro"
    let free_prof = cfg
        .profiles
        .get_mut("free")
        .expect("free profile must exist");
    free_prof.channels.remove("backup");
    let srv = TestServer::start(cfg).await;

    let ch_json: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": user_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch = ch_json["challenge"].as_str().unwrap();
    let n = solve_pow_nonce(ch, 6);
    let sig = hex::encode(
        user_sk
            .sign(format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{user_pk}\n{ch}\n{n}").as_bytes())
            .to_bytes(),
    );
    let resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": ch,
            "nonce": n,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    let chans: Vec<String> = body["channels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        !chans.contains(&"backup".to_string()),
        "free profile omitted backup: {:?}",
        chans
    );
    assert!(chans.contains(&"card".to_string()));
}

#[tokio::test]
async fn browser_landing_page_serves_html_only_for_explicit_text_html_accept() {
    let (_, admin_pk) = gen_keypair();
    let srv = TestServer::start(pow_api_config(&admin_pk, 8)).await;

    // Non-HTML Accept headers must keep returning 405 Method Not Allowed
    for accept in ["*/*", "application/json", "text/html;q=0"] {
        let resp = srv
            .client
            .get(format!("{}/sync.php", srv.base_url))
            .header("Accept", accept)
            .header("Host", "evil.attacker.invalid")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            405,
            "Accept: {} must return 405",
            accept
        );
    }

    // Explicit text/html returns 200 with canonical public_base_url deep-link (ignoring Host header)
    let html_resp = srv
        .client
        .get(format!("{}/sync.php", srv.base_url))
        .header("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
        .header("Host", "evil.attacker.invalid")
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status().as_u16(), 200);
    assert_eq!(
        html_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        html_resp
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok()),
        Some("Accept")
    );
    let body = html_resp.text().await.unwrap();
    assert!(body.contains("humoco://sync?url="));
    assert!(!body.contains("evil.attacker.invalid"));

    // Root GET / also includes the Open in Human Money App deep-link button
    let root_body = srv
        .client
        .get(format!("{}/", srv.base_url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(root_body.contains("humoco://sync?url="));
}

#[test]
fn default_storage_config_uses_90_day_inactive_free_account_retention() {
    assert_eq!(
        human_money_postbox::config::StorageConfig::default().inactive_free_account_days,
        90
    );
}

#[tokio::test]
async fn maintenance_full_cleanup_purges_slots_media_email_and_pool_at_90_days() {
    let (_, admin_pk) = gen_keypair();
    let (_, stale_full_pk) = gen_keypair();
    let (_, media_fresh_pk) = gen_keypair();
    let (_, downgrade_pk) = gen_keypair();
    let (_, replacement_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    assert_eq!(cfg.storage.inactive_free_account_days, 90);
    cfg.storage.max_free_users = 2;
    cfg.storage.downgrade_grace_days = 7;
    cfg.media.ttl_days = 0; // Disable media TTL so only 90d account hygiene can purge it
    if let Some(free_prof) = cfg.profiles.get_mut("free") {
        for ch_cfg in free_prof.channels.values_mut() {
            ch_cfg.ttl_days = 365;
        }
    }
    let srv = TestServer::start(cfg).await;
    let db = &srv.state.db;
    let t0 = unix_now();

    // 1. Stale free account with backup/post/card slots, media blob, email index, and foreign read touch
    db.register_or_upgrade_user(
        &srv.state.config,
        &stale_full_pk,
        "free",
        Some("stale-full@example.org"),
        None,
        "email",
        t0,
    )
    .unwrap();
    for ch in ["backup", "wot", "card"] {
        db.put_slot(
            &srv.state.config,
            &stale_full_pk,
            ch,
            format!("payload-{ch}").as_bytes(),
            &ConditionalPrecondition::None,
            t0,
        )
        .unwrap();
    }
    let stale_media_id = sha256_hex(b"stale-media-blob");
    db.put_media(
        &srv.state.config,
        &stale_full_pk,
        &stale_media_id,
        b"media-bytes-1234",
        &ConditionalPrecondition::None,
        t0,
    )
    .unwrap();
    // Foreign read touch at day 80 must NOT keep the inactive account alive
    db.touch_media_access(&stale_media_id, t0 + 80 * 86_400)
        .unwrap();

    // 2. Second free account saved ONLY by media.created_at at day 10 (80d < 90d at t0+90d)
    db.register_or_upgrade_user(
        &srv.state.config,
        &media_fresh_pk,
        "free",
        None,
        None,
        "pow",
        t0,
    )
    .unwrap();
    let fresh_media_id = sha256_hex(b"fresh-media-blob");
    db.put_media(
        &srv.state.config,
        &media_fresh_pk,
        &fresh_media_id,
        b"fresh-media-bytes",
        &ConditionalPrecondition::None,
        t0 + 10 * 86_400,
    )
    .unwrap();

    // 3. Overdue pro account that downgrades to free inside the same maintenance run -> fresh 90d window
    db.register_or_upgrade_user(
        &srv.state.config,
        &downgrade_pk,
        "pro",
        None,
        Some(82),
        "code",
        t0,
    )
    .unwrap();

    // Boundary check: at 90d - 1s, stale_full_pk and all its assets must still exist
    let just_before_90d = t0 + 90 * 86_400 - 1;
    db.run_maintenance(&srv.state.config, just_before_90d)
        .unwrap();
    assert!(db.get_registered_user(&stale_full_pk).unwrap().is_some());
    assert!(db
        .get_slot_blob(&srv.state.config, "backup", &stale_full_pk, just_before_90d)
        .unwrap()
        .is_some());
    assert!(db
        .get_media_blob(&srv.state.config, &stale_media_id, just_before_90d)
        .unwrap()
        .is_some());

    // At exact 90d boundary: stale_full_pk + all slots + media + EMAIL_INDEX are purged
    let at_90d = t0 + 90 * 86_400;
    db.run_maintenance(&srv.state.config, at_90d).unwrap();

    assert!(db.get_registered_user(&stale_full_pk).unwrap().is_none());
    for ch in ["backup", "wot", "card"] {
        assert!(
            db.get_slot_blob(&srv.state.config, ch, &stale_full_pk, at_90d)
                .unwrap()
                .is_none(),
            "slot {ch} must be deleted with inactive free account"
        );
    }
    assert!(db
        .get_media_blob(&srv.state.config, &stale_media_id, at_90d)
        .unwrap()
        .is_none());
    let purged_status = db
        .check_email_registration_allowed(
            &srv.state.config,
            "stale-full@example.org",
            &replacement_pk,
        )
        .unwrap();
    assert_eq!(purged_status.active_count, 0);

    assert!(db.get_registered_user(&media_fresh_pk).unwrap().is_some());
    assert!(db
        .get_media_blob(&srv.state.config, &fresh_media_id, at_90d)
        .unwrap()
        .is_some());

    let downgraded = db
        .get_registered_user(&downgrade_pk)
        .unwrap()
        .expect("freshly downgraded pro -> free account must be preserved");
    assert_eq!(downgraded.profile, "free");
    assert!(downgraded.valid_until.is_none());
    assert_eq!(downgraded.updated_at, just_before_90d);
}

#[tokio::test]
async fn maintenance_90_day_cleanup_frees_free_pool_cap_and_preserves_locks() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (_, stale_pk) = gen_keypair();
    let (_, replacement_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.storage.max_free_users = 1;
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 8;
    let srv = TestServer::start(cfg).await;
    let db = &srv.state.db;
    let t0 = unix_now();

    db.register_or_upgrade_user(&srv.state.config, &stale_pk, "free", None, None, "pow", t0)
        .unwrap();
    db.put_slot(
        &srv.state.config,
        &stale_pk,
        "backup",
        b"stale-backup",
        &ConditionalPrecondition::None,
        t0,
    )
    .unwrap();

    let lock_pub = db.lock_pubkey_bytes().unwrap();
    let creator_mig_sk = SigningKey::from_bytes(&[77u8; 32]);
    let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();
    let manifest = build_single_server_manifest(
        &admin_sk,
        lock_pub,
        creator_mig_sk.verifying_key().to_bytes(),
        quarter,
    );
    let anchor_id = manifest.anchor_id().unwrap();
    let bucket = humoco_proto::derive_bucket(&anchor_id, &lock_pub);
    let ticket = issue_pow_ticket_db(&srv, anchor_id, quarter, t0);
    let g_sk = SigningKey::from_bytes(&[78u8; 32]);
    let e0 = sign_lock_entry_helper(
        anchor_id,
        [0x41; 32],
        [0u8; 32],
        0,
        0,
        [0x51; 32],
        &g_sk,
        [0x61; 32],
        None,
        Some(&creator_mig_sk),
        8,
    );
    let lock_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0xCC; 32]),
            "entries": [e0.to_wire_hex().unwrap()],
            "manifest": manifest,
            "genesis_ticket": ticket,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(lock_resp.status().as_u16(), 200);

    // Pool cap 1 is full before cleanup
    let cap_err = db
        .register_or_upgrade_user(
            &srv.state.config,
            &replacement_pk,
            "free",
            None,
            None,
            "pow",
            t0 + 90 * 86_400,
        )
        .expect_err("max_free_users=1 must block before cleanup");
    assert!(
        matches!(
            cap_err,
            human_money_postbox::db::DbError::Http { status: 503, .. }
        ),
        "expected HTTP 503 pool cap error, got {:?}",
        cap_err
    );

    // 90-day maintenance purges stale_pk + slot, frees pool cap, and leaves LOCK_* intact
    db.run_maintenance(&srv.state.config, t0 + 90 * 86_400)
        .unwrap();
    assert!(db.get_registered_user(&stale_pk).unwrap().is_none());
    db.register_or_upgrade_user(
        &srv.state.config,
        &replacement_pk,
        "free",
        None,
        None,
        "pow",
        t0 + 90 * 86_400,
    )
    .expect("pool slot must be freed after 90-day cleanup");

    let q_str = humoco_proto::format_quarter(quarter).unwrap();
    let file_s = hex::encode(humoco_proto::derive_slot_file_id(&e0.slot, &lock_pub));
    let lock_url = format!(
        "{}/postbox_data/locks/{}/{}/{}.lock",
        srv.base_url,
        q_str,
        hex::encode(bucket),
        file_s
    );
    assert_eq!(
        srv.client
            .get(&lock_url)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
}
