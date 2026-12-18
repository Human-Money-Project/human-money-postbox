mod common;
use common::*;

use ed25519_dalek::{Signer, SigningKey};
use human_money_postbox::crypto::{
    format_admin_put_members_message, format_admin_status_message, format_delete_account_message,
    parse_member_message, random_hex, sha256_hex, unix_now,
};
use tempfile::TempDir;

#[tokio::test]
async fn test_lock_delegation_selftest_probe_and_ticket_auth() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (member_sk, member_pk) = gen_keypair();
    let (outsider_sk, _outsider_pk) = gen_keypair();
    let (reg_sk, reg_pk) = gen_keypair();

    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.max_retention_quarter = humoco_proto::encode_quarter(2032, 4).unwrap();
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 8;
    let srv = TestServer::start(cfg).await;

    // 1. GET ?info contains lock block & cached selftest
    let info: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(info["channels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "lock"));
    let lock_pub_hex = info["lock"]["lock_pub"].as_str().unwrap().to_string();
    assert_eq!(info["lock"]["selftest"]["all_passed"], true);
    assert_eq!(info["lock"]["selftest"]["runtime"], "rust");
    assert_eq!(
        info["lock"]["selftest"]["checks"]["ext_sodium"],
        "not_applicable"
    );
    assert_eq!(info["lock"]["selftest"]["checks"]["sha3_256"], "pass");
    assert_eq!(info["lock"]["ticket_pow_bits"], 8);
    let mut ok_cfg = base_hybrid_config(&admin_pk);
    ok_cfg.lock.ticket_pow_bits = humoco_proto::MAX_LOCK_POW_BITS;
    ok_cfg.lock.pow_base_bits = humoco_proto::MAX_LOCK_POW_BITS;
    assert!(ok_cfg.validate().is_ok());

    let mut bad_ticket_cfg = base_hybrid_config(&admin_pk);
    bad_ticket_cfg.lock.ticket_pow_bits = humoco_proto::MAX_LOCK_POW_BITS + 1;
    assert!(matches!(
        bad_ticket_cfg.validate(),
        Err(human_money_postbox::config::ConfigError::Validation(_))
    ));

    let mut bad_pow_cfg = base_hybrid_config(&admin_pk);
    bad_pow_cfg.lock.pow_base_bits = humoco_proto::MAX_LOCK_POW_BITS + 1;
    assert!(matches!(
        bad_pow_cfg.validate(),
        Err(human_money_postbox::config::ConfigError::Validation(_))
    ));
    assert!(info["lock"]["delegation"].is_null());

    // 2. PUT ?lock_delegate + POST ?lock_selftest
    let issued_at = unix_now();
    let del_write_url = format!("{}/sync.php", srv.base_url);
    let del_read_url = format!("{}/postbox_data", srv.base_url);
    let del_msg = human_money_postbox::crypto::format_lock_delegate_signature_message(
        &admin_pk,
        &lock_pub_hex,
        &del_write_url,
        &del_read_url,
        issued_at,
    );
    let del_body = serde_json::to_vec(&serde_json::json!({
        "admin_pub": admin_pk,
        "lock_pub": lock_pub_hex,
        "write_url": del_write_url,
        "read_url": del_read_url,
        "issued_at": issued_at,
        "sig": hex::encode(admin_sk.sign(del_msg.as_bytes()).to_bytes()),
    }))
    .unwrap();
    let ts = unix_now() as i64;
    let nonce = random_hex(16);
    let admin_msg = human_money_postbox::crypto::format_admin_put_lock_delegate_message(
        ts,
        &nonce,
        &sha256_hex(&del_body),
    );
    let del_resp = srv
        .client
        .put(format!("{}/sync.php?lock_delegate", srv.base_url))
        .header("X-Drop-Pubkey", &admin_pk)
        .header("X-Drop-Timestamp", ts.to_string())
        .header("X-Drop-Nonce", &nonce)
        .header(
            "X-Drop-Signature",
            hex::encode(admin_sk.sign(admin_msg.as_bytes()).to_bytes()),
        )
        .body(del_body)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status().as_u16(), 200);

    let ts_st = unix_now() as i64;
    let nonce_st = random_hex(16);
    let st_msg = human_money_postbox::crypto::format_admin_post_lock_selftest_message(
        ts_st,
        &nonce_st,
        human_money_postbox::crypto::EMPTY_SHA256_HEX,
    );
    let st_resp = srv
        .client
        .post(format!("{}/sync.php?lock_selftest", srv.base_url))
        .header("X-Drop-Pubkey", &admin_pk)
        .header("X-Drop-Timestamp", ts_st.to_string())
        .header("X-Drop-Nonce", &nonce_st)
        .header(
            "X-Drop-Signature",
            hex::encode(admin_sk.sign(st_msg.as_bytes()).to_bytes()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(st_resp.status().as_u16(), 200);

    // 3. Zero-write WAF probe (must verify signed response and leave buckets=0, inodes=0)
    let client_nonce = random_hex(32);
    let probe_resp: serde_json::Value = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({ "probe": true, "client_nonce": client_nonce }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(probe_resp["probe_ok"], true);
    let probe_sig_msg = human_money_postbox::crypto::format_lock_probe_signature_message(
        &lock_pub_hex,
        probe_resp["client_nonce"].as_str().unwrap(),
        probe_resp["server_time"].as_u64().unwrap(),
    );
    assert!(human_money_postbox::crypto::verify_ed25519_hex(
        &lock_pub_hex,
        probe_resp["sig"].as_str().unwrap(),
        probe_sig_msg.as_bytes()
    ));
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (0, 0));

    // 4. Ticket authorization: add admin member on channel "lock" + register public user
    let m_body = serde_json::to_vec(&serde_json::json!({ "pubkeys": [member_pk] })).unwrap();
    let ts_m = unix_now() as i64;
    let nonce_m = random_hex(16);
    let m_msg = format_admin_put_members_message("lock", ts_m, &nonce_m, &sha256_hex(&m_body));
    assert_eq!(
        srv.client
            .put(format!("{}/sync.php?members&channel=lock", srv.base_url))
            .header("X-Drop-Pubkey", &admin_pk)
            .header("X-Drop-Timestamp", ts_m.to_string())
            .header("X-Drop-Nonce", &nonce_m)
            .header(
                "X-Drop-Signature",
                hex::encode(admin_sk.sign(m_msg.as_bytes()).to_bytes())
            )
            .body(m_body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    assert_eq!(
        srv.client
            .post(format!("{}/register/open", srv.base_url))
            .form(&[("pubkey", reg_pk.as_str())])
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        303
    );

    let anchor_id = [0x11; 32];
    let q_ok = humoco_proto::encode_quarter(2031, 2).unwrap();
    let q_too_far = humoco_proto::encode_quarter(2035, 1).unwrap();

    // Member, registered user, and admin succeed; outsider rejected (403); excess retention rejected (422)
    assert_eq!(
        fetch_ticket_signed(&srv, &member_sk, anchor_id, q_ok)
            .await
            .0,
        200
    );
    assert_eq!(
        fetch_ticket_signed(&srv, &reg_sk, anchor_id, q_ok).await.0,
        200
    );
    assert_eq!(
        fetch_ticket_signed(&srv, &admin_sk, anchor_id, q_ok)
            .await
            .0,
        200
    );
    assert_eq!(
        fetch_ticket_signed(&srv, &outsider_sk, anchor_id, q_ok)
            .await
            .0,
        403
    );
    assert_eq!(
        fetch_ticket_signed(&srv, &member_sk, anchor_id, q_too_far)
            .await
            .0,
        422
    );

    // Unauthenticated PoW ticket succeeds once, replay rejected (409)
    let pow_ts = unix_now();
    let pow_nonce =
        humoco_proto::solve_ticket_pow(&anchor_id, q_ok, pow_ts, 8, 0, 100_000).unwrap();
    let pow_body = serde_json::json!({
        "anchor_id": hex::encode(anchor_id),
        "retain_until_quarter": q_ok,
        "pow_timestamp": pow_ts,
        "pow_nonce": pow_nonce,
    });
    assert_eq!(
        srv.client
            .post(format!("{}/sync.php?lock_ticket", srv.base_url))
            .json(&pow_body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        srv.client
            .post(format!("{}/sync.php?lock_ticket", srv.base_url))
            .json(&pow_body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );
}

#[tokio::test]
async fn test_lock_batch_idempotency_conflict_partial_batch_rollback_and_gc_immunity() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();

    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.max_inodes = 4;
    let srv = TestServer::start(cfg).await;

    // Register public user so user_pk can fetch ticket AND call DELETE ?account later
    srv.client
        .post(format!("{}/register/open", srv.base_url))
        .form(&[("pubkey", user_pk.as_str())])
        .send()
        .await
        .unwrap();

    let lock_pub = srv.state.db.lock_pubkey_bytes().unwrap();
    let creator_mig_sk = SigningKey::from_bytes(&[40u8; 32]);
    let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
    let quarter = humoco_proto::encode_quarter(2031, 2).unwrap();
    let manifest = build_single_server_manifest(&admin_sk, lock_pub, creator_mig_pub, quarter);
    let anchor_id = manifest.anchor_id().unwrap();
    let bucket = humoco_proto::derive_bucket(&anchor_id, &lock_pub);

    let (t_code, t_json) = fetch_ticket_signed(&srv, &user_sk, anchor_id, quarter).await;
    assert_eq!(t_code, 200);
    let ticket: humoco_proto::GenesisTicket =
        serde_json::from_value(t_json["ticket"].clone()).unwrap();

    // Build two distinct depth=0 vouchers in same anchor bucket + one depth=1 spend from voucher 1
    let g1_sk = SigningKey::from_bytes(&[41u8; 32]);
    let r1_sk = SigningKey::from_bytes(&[42u8; 32]);
    let r1_hash = humoco_proto::hash_pubkey_sha3(&r1_sk.verifying_key().to_bytes());
    let e0_v1 = sign_lock_entry_helper(
        anchor_id,
        [0x01; 32],
        [0u8; 32],
        0,
        0,
        [0x10; 32],
        &g1_sk,
        r1_hash,
        None,
        Some(&creator_mig_sk),
        8,
    );

    let g2_sk = SigningKey::from_bytes(&[43u8; 32]);
    let r2_sk = SigningKey::from_bytes(&[44u8; 32]);
    let r2_hash = humoco_proto::hash_pubkey_sha3(&r2_sk.verifying_key().to_bytes());
    let e0_v2 = sign_lock_entry_helper(
        anchor_id,
        [0x02; 32],
        [0u8; 32],
        0,
        0,
        [0x20; 32],
        &g2_sk,
        r2_hash,
        None,
        Some(&creator_mig_sk),
        8,
    );

    let r3_hash = [0x77; 32];
    let e1_v1 = sign_lock_entry_helper(
        anchor_id, [0x03; 32], e0_v1.slot, 0, 1, [0x30; 32], &r1_sk, r3_hash, None, None, 8,
    );

    let req1 = serde_json::json!({
        "anchor_id": hex::encode(anchor_id),
        "bucket": hex::encode(bucket),
        "recipient_nonce": hex::encode([0xAA; 32]),
        "entries": [e0_v1.to_wire_hex().unwrap(), e0_v2.to_wire_hex().unwrap(), e1_v1.to_wire_hex().unwrap()],
        "manifest": manifest,
        "genesis_ticket": ticket,
        "known_head_receipt": serde_json::Value::Null,
    });
    let resp1: human_money_postbox::locks::LockBatchResponse = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&req1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp1.status, "ok");
    assert!(resp1.conflict.is_none());
    assert_eq!(resp1.receipts.len(), 3);
    assert_eq!(resp1.receipts[2].write_seq, 3);
    assert!(resp1.receipts.iter().all(|r| r.verify_signature()));

    // Static read fetches exact 701 bytes for e0_v1
    let q_str = humoco_proto::format_quarter(quarter).unwrap();
    let file_s = hex::encode(humoco_proto::derive_slot_file_id(&e0_v1.slot, &lock_pub));
    let read_url = format!(
        "{}/postbox_data/locks/{}/{}/{}.lock",
        srv.base_url,
        q_str,
        hex::encode(bucket),
        file_s
    );
    let static_bytes = srv
        .client
        .get(&read_url)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(static_bytes.as_ref(), &e0_v1.to_wire_bytes().unwrap());

    // Idempotent retry does not advance write_seq
    let retry_resp: human_money_postbox::locks::LockBatchResponse = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0xAB; 32]),
            "entries": [e1_v1.to_wire_hex().unwrap()],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        retry_resp.receipts[0].kind,
        humoco_proto::LockReceiptKind::FirstWrite
    );
    assert_eq!(retry_resp.receipts[0].write_seq, 3);

    // Partial-batch conflict: [valid e1_v2 on v2, conflicting e1_v1_alt on e0_v1's child slot, skipped e2]
    // First test 1-child-slot-per-output rule with a DIFFERENT ds_tag on e0_v1 branch 0 -> 409 output_branch_already_claimed
    let illegal_branch_reuse = sign_lock_entry_helper(
        anchor_id, [0x99; 32], e0_v1.slot, 0, 1, [0x99; 32], &r1_sk, [0x88; 32], None, None, 8,
    );
    let reuse_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0xAC; 32]),
            "entries": [illegal_branch_reuse.to_wire_hex().unwrap()],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse_resp.status().as_u16(), 409);

    // Now test same ds_tag [0x03; 32] (same slot = e1_v1.slot) with DIFFERENT child_lock [0x31; 32],
    // preceded by valid new entry e1_v2 (4th inode: hits max_inodes=4 inside already active bucket!)
    let e1_v2 = sign_lock_entry_helper(
        anchor_id, [0x04; 32], e0_v2.slot, 0, 1, [0x40; 32], &r2_sk, [0x78; 32], None, None, 8,
    );
    let e1_v1_conflict = sign_lock_entry_helper(
        anchor_id, [0x03; 32], e0_v1.slot, 0, 1, [0x31; 32], &r1_sk, [0x79; 32], None, None, 8,
    );
    let conflict_resp: human_money_postbox::locks::LockBatchResponse = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0xAD; 32]),
            "entries": [e1_v2.to_wire_hex().unwrap(), e1_v1_conflict.to_wire_hex().unwrap()],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conflict_resp.status, "conflict");
    assert_eq!(conflict_resp.receipts.len(), 1); // prefix e1_v2 committed!
    assert_eq!(conflict_resp.receipts[0].write_seq, 4);
    let c = conflict_resp.conflict.unwrap();
    assert_eq!(c.entry_index, 1);
    assert_eq!(c.receipt.kind, humoco_proto::LockReceiptKind::ConflictSeen);
    assert_eq!(c.receipt.child_lock, [0x30; 32]); // stored original winner!
    assert_eq!(c.competing_entry, e1_v1.to_wire_hex().unwrap());
    assert!(c.receipt.verify_signature());

    // Now used_inodes == 4 == max_inodes: new anchor genesis_ticket returns 507!
    assert_eq!(
        fetch_ticket_signed(&srv, &user_sk, [0xEE; 32], quarter)
            .await
            .0,
        507
    );

    // DELETE ?account on user_pk MUST leave all active locks untouched!
    let ts_del = unix_now() as i64;
    let nonce_del = random_hex(16);
    let msg_del = format_delete_account_message(ts_del, &nonce_del);
    assert_eq!(
        srv.client
            .delete(format!("{}/sync.php?account", srv.base_url))
            .header("X-Drop-Pubkey", &user_pk)
            .header("X-Drop-Timestamp", ts_del.to_string())
            .header("X-Drop-Nonce", &nonce_del)
            .header(
                "X-Drop-Signature",
                hex::encode(user_sk.sign(msg_del.as_bytes()).to_bytes())
            )
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (1, 4));
    assert_eq!(
        srv.client
            .get(&read_url)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Forged known_head_receipt MUST reject (401) and NEVER freeze the bucket!
    let mut forged_head = conflict_resp.receipts[0].clone();
    forged_head.write_seq = 999;
    let forged_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0xAE; 32]),
            "entries": [e1_v1.to_wire_hex().unwrap()],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": forged_head,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(forged_resp.status().as_u16(), 401);

    // Quarterly GC immunity: 1 second before quarter_end + 30d removes 0 buckets; at threshold purges whole bucket!
    let purge_at = humoco_proto::bucket_purge_after_secs(quarter).unwrap();
    assert_eq!(srv.state.db.run_lock_gc(purge_at - 1).unwrap(), (0, 0));
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (1, 4));

    // Purge bucket via simulated clock and verify missing-bucket rollback detection
    assert_eq!(srv.state.db.run_lock_gc(purge_at).unwrap(), (1, 4));
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (0, 0));
    assert_eq!(
        srv.client
            .get(&read_url)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );

    let rollback_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0xAF; 32]),
            "entries": [e0_v1.to_wire_hex().unwrap()],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": conflict_resp.receipts[0],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rollback_resp.status().as_u16(), 409);
    let rollback_json: serde_json::Value = rollback_resp.json().await.unwrap();
    assert_eq!(rollback_json["error"], "bucket_self_frozen");
}

#[tokio::test]
async fn test_lock_key_persists_across_restarts_and_snapshot_rollback_self_freezes() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 8;

    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("srv.redb");
    let snap_path = dir.path().join("srv_seq1.redb.snap");

    let creator_mig_sk = SigningKey::from_bytes(&[50u8; 32]);
    let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
    let quarter = humoco_proto::encode_quarter(2031, 2).unwrap();

    // 1. Open server DB, commit write_seq = 1, close cleanly and take DB snapshot
    let (anchor_id, bucket, lock_pub, manifest, ticket, e0_v1, e1_v1) = {
        let db = human_money_postbox::db::SyncDb::open(&db_path, "").unwrap();
        let lp = db.lock_pubkey_bytes().unwrap();
        let admin_sk_local = SigningKey::from_bytes(&[9u8; 32]);
        let man = build_single_server_manifest(&admin_sk_local, lp, creator_mig_pub, quarter);
        let aid = man.anchor_id().unwrap();
        let bkt = humoco_proto::derive_bucket(&aid, &lp);

        let now = unix_now();
        let pn = humoco_proto::solve_ticket_pow(&aid, quarter, now, 8, 0, 100_000).unwrap();
        let tkt = db
            .issue_genesis_ticket(
                &cfg,
                human_money_postbox::locks::TicketCallerAuth::UnauthenticatedPow,
                human_money_postbox::locks::LockTicketRequest {
                    anchor_id: aid,
                    retain_until_quarter: quarter,
                    bound_root_slot: None,
                    pow_timestamp: Some(now),
                    pow_nonce: Some(pn),
                },
                now,
            )
            .unwrap();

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
        let e1 = sign_lock_entry_helper(
            aid, [0x12; 32], e0.slot, 0, 1, [0x22; 32], &r_sk, [0x77; 32], None, None, 8,
        );

        let req = human_money_postbox::locks::LockBatchRequest {
            anchor_id: aid,
            bucket: bkt,
            recipient_nonce: [0xC1; 32],
            entries: vec![e0.to_wire_hex().unwrap()],
            manifest: Some(man.clone()),
            genesis_ticket: Some(tkt.clone()),
            known_head_receipt: None,
        };
        let (code, _) = db.process_lock_batch(&cfg, req, now).unwrap();
        assert_eq!(code, 200);
        (aid, bkt, lp, man, tkt, e0, e1)
    };
    std::fs::copy(&db_path, &snap_path).unwrap();

    // 2. Reopen server DB: same lock_pub survives restart; advance to write_seq = 2 and grab receipt
    let receipt_seq2: humoco_proto::LockReceipt = {
        let db = human_money_postbox::db::SyncDb::open(&db_path, "").unwrap();
        assert_eq!(db.lock_pubkey_bytes().unwrap(), lock_pub);
        let (code, resp_val) = db
            .process_lock_batch(
                &cfg,
                human_money_postbox::locks::LockBatchRequest {
                    anchor_id,
                    bucket,
                    recipient_nonce: [0xC2; 32],
                    entries: vec![e1_v1.to_wire_hex().unwrap()],
                    manifest: Some(manifest.clone()),
                    genesis_ticket: Some(ticket.clone()),
                    known_head_receipt: None,
                },
                unix_now(),
            )
            .unwrap();
        assert_eq!(code, 200);
        let parsed: human_money_postbox::locks::LockBatchResponse =
            serde_json::from_value(resp_val).unwrap();
        assert_eq!(parsed.receipts[0].write_seq, 2);
        parsed.receipts.into_iter().next().unwrap()
    };

    // 3. Simulate hoster DB snapshot rollback back to write_seq = 1
    std::fs::copy(&snap_path, &db_path).unwrap();
    let rolled_back_db = human_money_postbox::db::SyncDb::open(&db_path, "").unwrap();
    assert_eq!(rolled_back_db.lock_pubkey_bytes().unwrap(), lock_pub);

    // Client retries with its higher known_head_receipt (write_seq = 2 > local write_seq = 1) -> Self-Freeze!
    let (rb_code, rb_val) = rolled_back_db
        .process_lock_batch(
            &cfg,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id,
                bucket,
                recipient_nonce: [0xC3; 32],
                entries: vec![e0_v1.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: Some(receipt_seq2),
            },
            unix_now(),
        )
        .unwrap();
    assert_eq!(rb_code, 409);
    assert_eq!(rb_val["error"], "bucket_self_frozen");

    // Subsequent writes to that self-frozen bucket stay blocked (409 bucket_self_frozen)
    let (sub_code, sub_val) = rolled_back_db
        .process_lock_batch(
            &cfg,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id,
                bucket,
                recipient_nonce: [0xC4; 32],
                entries: vec![e1_v1.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
            },
            unix_now(),
        )
        .unwrap();
    assert_eq!(sub_code, 409);
    assert_eq!(sub_val["error"], "bucket_self_frozen");
}

#[tokio::test]
async fn test_s01_output_branch_claimed_aborts_partial_batch_atomically() {
    let (admin_sk, _, srv) = start_lock_test_server(true).await;
    let lock_pub = srv.state.db.lock_pubkey_bytes().unwrap();
    let creator_mig_sk = SigningKey::from_bytes(&[121u8; 32]);
    let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
    let quarter = humoco_proto::encode_quarter(2031, 3).unwrap();
    let manifest = build_single_server_manifest(&admin_sk, lock_pub, creator_mig_pub, quarter);
    let anchor_id = manifest.anchor_id().unwrap();
    let bucket = humoco_proto::derive_bucket(&anchor_id, &lock_pub);
    let bucket_hex = hex::encode(bucket);
    let ticket = issue_pow_ticket_http(&srv, anchor_id, quarter).await;

    let g_sk = SigningKey::from_bytes(&[122u8; 32]);
    let r1_sk = SigningKey::from_bytes(&[123u8; 32]);
    let r1_hash = humoco_proto::hash_pubkey_sha3(&r1_sk.verifying_key().to_bytes());
    let e0 = sign_lock_entry_helper(
        anchor_id,
        [0x01; 32],
        [0u8; 32],
        0,
        0,
        [0x10; 32],
        &g_sk,
        r1_hash,
        None,
        Some(&creator_mig_sk),
        8,
    );
    let e1_a = sign_lock_entry_helper(
        anchor_id, [0x11; 32], e0.slot, 0, 1, [0x21; 32], &r1_sk, [0x71; 32], None, None, 8,
    );
    let e1_b = sign_lock_entry_helper(
        anchor_id, [0x22; 32], e0.slot, 0, 1, [0x22; 32], &r1_sk, [0x72; 32], None, None, 8,
    );

    // 1. Brand-new bucket batch [e0, e1_a, e1_b] hits output_branch_already_claimed on e1_b ->
    //    must abort atomically without creating bucket or orphan entries.
    let resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": bucket_hex,
            "recipient_nonce": hex::encode([0xD1; 32]),
            "entries": [
                e0.to_wire_hex().unwrap(),
                e1_a.to_wire_hex().unwrap(),
                e1_b.to_wire_hex().unwrap(),
            ],
            "manifest": manifest,
            "genesis_ticket": ticket,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 409);
    let err_json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(err_json["error"], "output_branch_already_claimed");
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (0, 0));
    assert!(srv
        .state
        .db
        .lock_entries_in_bucket(&bucket_hex)
        .unwrap()
        .is_empty());

    // 2. Commit [e0] first, then submit [e1_a, e1_b] -> must abort cleanly leaving ONLY e0.
    let ok_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": bucket_hex,
            "recipient_nonce": hex::encode([0xD2; 32]),
            "entries": [e0.to_wire_hex().unwrap()],
            "manifest": manifest,
            "genesis_ticket": ticket,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 200);
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (1, 1));

    let resp2 = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": bucket_hex,
            "recipient_nonce": hex::encode([0xD3; 32]),
            "entries": [e1_a.to_wire_hex().unwrap(), e1_b.to_wire_hex().unwrap()],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status().as_u16(), 409);
    let err_json2: serde_json::Value = resp2.json().await.unwrap();
    assert_eq!(err_json2["error"], "output_branch_already_claimed");
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (1, 1));
    let entries_after = srv.state.db.lock_entries_in_bucket(&bucket_hex).unwrap();
    assert_eq!(entries_after.len(), 1);
    assert!(entries_after.contains_key(&hex::encode(e0.slot)));
}

#[test]
fn test_s01_ticket_replay_rejected_at_exact_expiry_boundary() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 8;

    let dir = TempDir::new().unwrap();
    let db = human_money_postbox::db::SyncDb::open(&dir.path().join("sync.redb"), "").unwrap();

    let anchor_id = [0x61; 32];
    let quarter = humoco_proto::encode_quarter(2031, 3).unwrap();
    let t0 = 1_795_000_000u64;

    // 1. SignedMember exact-boundary replay: ts = t0 + 60, first call at t0 -> exp = t0 + 120.
    //    Replaying at now_secs = t0 + 120 keeps |now - ts| == 60 <= 60 while now_secs == exp.
    let raw_body = serde_json::to_vec(&serde_json::json!({
        "anchor_id": hex::encode(anchor_id),
        "retain_until_quarter": quarter,
    }))
    .unwrap();
    let ts_signed = (t0 + 60) as i64;
    let nonce = random_hex(16);
    let msg = parse_member_message(
        "POST",
        "lock_ticket",
        ts_signed,
        &nonce,
        &sha256_hex(&raw_body),
    );
    let sig = hex::encode(admin_sk.sign(msg.as_bytes()).to_bytes());
    let req = human_money_postbox::locks::LockTicketRequest {
        anchor_id,
        retain_until_quarter: quarter,
        bound_root_slot: None,
        pow_timestamp: None,
        pow_nonce: None,
    };

    assert!(db
        .issue_genesis_ticket(
            &cfg,
            human_money_postbox::locks::TicketCallerAuth::SignedMember {
                pubkey_hex: &admin_pk,
                timestamp: ts_signed,
                nonce: &nonce,
                sig: &sig,
                raw_body: &raw_body,
            },
            req.clone(),
            t0,
        )
        .is_ok());

    let err_member = db
        .issue_genesis_ticket(
            &cfg,
            human_money_postbox::locks::TicketCallerAuth::SignedMember {
                pubkey_hex: &admin_pk,
                timestamp: ts_signed,
                nonce: &nonce,
                sig: &sig,
                raw_body: &raw_body,
            },
            req,
            t0 + 120,
        )
        .unwrap_err();
    assert!(matches!(
        err_member,
        human_money_postbox::db::DbError::Http { status: 409, .. }
    ));

    // 2. UnauthenticatedPow exact-boundary replay: pow_ts = t0 + 300, first call at t0 -> exp = t0 + 600.
    //    Replaying at now_secs = t0 + 600 keeps |now - pow_ts| == 300 <= 300 while now_secs == exp.
    let pow_ts = t0 + 300;
    let pow_nonce =
        humoco_proto::solve_ticket_pow(&anchor_id, quarter, pow_ts, 8, 0, 200_000).unwrap();
    let pow_req = human_money_postbox::locks::LockTicketRequest {
        anchor_id,
        retain_until_quarter: quarter,
        bound_root_slot: None,
        pow_timestamp: Some(pow_ts),
        pow_nonce: Some(pow_nonce),
    };

    assert!(db
        .issue_genesis_ticket(
            &cfg,
            human_money_postbox::locks::TicketCallerAuth::UnauthenticatedPow,
            pow_req.clone(),
            t0,
        )
        .is_ok());

    let err_pow = db
        .issue_genesis_ticket(
            &cfg,
            human_money_postbox::locks::TicketCallerAuth::UnauthenticatedPow,
            pow_req,
            t0 + 600,
        )
        .unwrap_err();
    assert!(matches!(
        err_pow,
        human_money_postbox::db::DbError::Http { status: 409, .. }
    ));
}

#[tokio::test]
async fn test_s01_max_buckets_enforced_on_ticket_and_batch_creation() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 8;
    cfg.lock.max_buckets = 1;
    cfg.lock.max_inodes = 50;
    let srv = TestServer::start(cfg).await;

    let lock_pub = srv.state.db.lock_pubkey_bytes().unwrap();
    let quarter = humoco_proto::encode_quarter(2031, 3).unwrap();

    let cmig1_sk = SigningKey::from_bytes(&[161u8; 32]);
    let cmig1_pub = cmig1_sk.verifying_key().to_bytes();
    let m1 = build_single_server_manifest(&admin_sk, lock_pub, cmig1_pub, quarter);
    let aid1 = m1.anchor_id().unwrap();
    let b1 = humoco_proto::derive_bucket(&aid1, &lock_pub);

    let cmig2_sk = SigningKey::from_bytes(&[162u8; 32]);
    let cmig2_pub = cmig2_sk.verifying_key().to_bytes();
    let m2 = build_single_server_manifest(&admin_sk, lock_pub, cmig2_pub, quarter);
    let aid2 = m2.anchor_id().unwrap();
    let b2 = humoco_proto::derive_bucket(&aid2, &lock_pub);

    // Pre-fetch ticket2 BEFORE Bucket 1 exists (simulates pre-issued GenesisTicket race).
    let ticket1 = issue_pow_ticket_http(&srv, aid1, quarter).await;
    let ticket2_prefetched = issue_pow_ticket_http(&srv, aid2, quarter).await;

    let g1_sk = SigningKey::from_bytes(&[163u8; 32]);
    let r1_sk = SigningKey::from_bytes(&[164u8; 32]);
    let r1_hash = humoco_proto::hash_pubkey_sha3(&r1_sk.verifying_key().to_bytes());
    let e1_0 = sign_lock_entry_helper(
        aid1,
        [0x01; 32],
        [0u8; 32],
        0,
        0,
        [0x11; 32],
        &g1_sk,
        r1_hash,
        None,
        Some(&cmig1_sk),
        8,
    );

    // 1. Creating Bucket 1 succeeds (1/1 bucket budget used)
    let resp1 = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(aid1),
            "bucket": hex::encode(b1),
            "recipient_nonce": hex::encode([0xA1; 32]),
            "entries": [e1_0.to_wire_hex().unwrap()],
            "manifest": m1,
            "genesis_ticket": ticket1,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp1.status().as_u16(), 200);
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (1, 1));

    // 2. Existing Bucket 1 continues to accept new entries and tickets when max_buckets is full
    let e1_1 = sign_lock_entry_helper(
        aid1, [0x02; 32], e1_0.slot, 0, 1, [0x12; 32], &r1_sk, [0x77; 32], None, None, 8,
    );
    let resp1_next = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(aid1),
            "bucket": hex::encode(b1),
            "recipient_nonce": hex::encode([0xA2; 32]),
            "entries": [e1_1.to_wire_hex().unwrap()],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp1_next.status().as_u16(), 200);
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (1, 2));

    let now = unix_now();
    let pow1_existing = humoco_proto::solve_ticket_pow(
        &aid1,
        quarter,
        now,
        8,
        ticket1.issued_at + 100_000,
        200_000,
    )
    .unwrap();
    let existing_ticket_resp = srv
        .client
        .post(format!("{}/sync.php?lock_ticket", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(aid1),
            "retain_until_quarter": quarter,
            "pow_timestamp": now,
            "pow_nonce": pow1_existing,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        existing_ticket_resp.status().as_u16(),
        200,
        "POST ?lock_ticket for already-existing Bucket 1 must still succeed at max_buckets=1"
    );

    // 3. New bucket ticket request beyond max_buckets=1 must fail with 507
    let pow2 = humoco_proto::solve_ticket_pow(&aid2, quarter, now, 8, 100_000, 200_000).unwrap();
    let t2_resp = srv
        .client
        .post(format!("{}/sync.php?lock_ticket", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(aid2),
            "retain_until_quarter": quarter,
            "pow_timestamp": now,
            "pow_nonce": pow2,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        t2_resp.status().as_u16(),
        507,
        "POST ?lock_ticket for unseen bucket beyond max_buckets=1 must return 507"
    );

    // 4. Pre-fetched GenesisTicket for Bucket 2 must ALSO fail with 507 on POST ?lock
    let g2_sk = SigningKey::from_bytes(&[165u8; 32]);
    let e2_0 = sign_lock_entry_helper(
        aid2,
        [0x03; 32],
        [0u8; 32],
        0,
        0,
        [0x13; 32],
        &g2_sk,
        [0x88; 32],
        None,
        Some(&cmig2_sk),
        8,
    );
    let resp2 = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(aid2),
            "bucket": hex::encode(b2),
            "recipient_nonce": hex::encode([0xA3; 32]),
            "entries": [e2_0.to_wire_hex().unwrap()],
            "manifest": m2,
            "genesis_ticket": ticket2_prefetched,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp2.status().as_u16(),
        507,
        "POST ?lock creating unseen bucket beyond max_buckets=1 must return 507"
    );
    assert_eq!(srv.state.db.lock_bucket_count_and_inodes().unwrap(), (1, 2));
}

#[tokio::test]
async fn test_s09_f2_lock_selftest_delegate_and_probe_parity() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (outsider_sk, outsider_pk) = gen_keypair();
    let (other_sk, other_pk) = gen_keypair();

    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.max_inodes = 5;
    cfg.lock.allow_pow_tickets = false;
    cfg.lock.pow_base_bits = 8;
    let srv = TestServer::start(cfg).await;

    // 1. SelftestReport signature parity (GET + admin POST + non-admin 403 + wrong method 405)
    let st_get: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?lock_selftest", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st_get["all_passed"], true);
    verify_selftest_report_sig(&st_get);
    let lock_pub_hex = st_get["lock_pub"].as_str().unwrap().to_string();
    let lock_pub_bytes: [u8; 32] = hex::decode(&lock_pub_hex).unwrap().try_into().unwrap();

    let ts_st = unix_now() as i64;
    let nonce_st = random_hex(16);
    let st_msg = human_money_postbox::crypto::format_admin_post_lock_selftest_message(
        ts_st,
        &nonce_st,
        human_money_postbox::crypto::EMPTY_SHA256_HEX,
    );
    let st_nonadmin = srv
        .client
        .post(format!("{}/sync.php?lock_selftest", srv.base_url))
        .header("X-Drop-Pubkey", &outsider_pk)
        .header("X-Drop-Timestamp", ts_st.to_string())
        .header("X-Drop-Nonce", &nonce_st)
        .header(
            "X-Drop-Signature",
            hex::encode(outsider_sk.sign(st_msg.as_bytes()).to_bytes()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(st_nonadmin.status().as_u16(), 403);

    let st_del = srv
        .client
        .delete(format!("{}/sync.php?lock_selftest", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(st_del.status().as_u16(), 405);

    let nonce_st2 = random_hex(16);
    let st_msg2 = human_money_postbox::crypto::format_admin_post_lock_selftest_message(
        ts_st,
        &nonce_st2,
        human_money_postbox::crypto::EMPTY_SHA256_HEX,
    );
    let st_post_resp = srv
        .client
        .post(format!("{}/sync.php?lock_selftest", srv.base_url))
        .header("X-Drop-Pubkey", &admin_pk)
        .header("X-Drop-Timestamp", ts_st.to_string())
        .header("X-Drop-Nonce", &nonce_st2)
        .header(
            "X-Drop-Signature",
            hex::encode(admin_sk.sign(st_msg2.as_bytes()).to_bytes()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(st_post_resp.status().as_u16(), 200);
    let st_post: serde_json::Value = st_post_resp.json().await.unwrap();
    verify_selftest_report_sig(&st_post);

    // 2. PUT ?lock_delegate error codes (403 mismatched admin_pub, 400 bad url/uppercase sig, 401 wrong sig) & GET ?info persistence
    let issued_at = unix_now();
    let del_write = format!("{}/sync.php", srv.base_url);
    let del_read = format!("{}/postbox_data", srv.base_url);
    let send_delegate = |body_bytes: Vec<u8>| {
        let srv = &srv;
        let admin_sk = &admin_sk;
        let admin_pk = &admin_pk;
        async move {
            let ts = unix_now() as i64;
            let nonce = random_hex(16);
            let msg = human_money_postbox::crypto::format_admin_put_lock_delegate_message(
                ts,
                &nonce,
                &sha256_hex(&body_bytes),
            );
            srv.client
                .put(format!("{}/sync.php?lock_delegate", srv.base_url))
                .header("X-Drop-Pubkey", admin_pk)
                .header("X-Drop-Timestamp", ts.to_string())
                .header("X-Drop-Nonce", &nonce)
                .header(
                    "X-Drop-Signature",
                    hex::encode(admin_sk.sign(msg.as_bytes()).to_bytes()),
                )
                .body(body_bytes)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };

    let bad_admin_msg = human_money_postbox::crypto::format_lock_delegate_signature_message(
        &other_pk,
        &lock_pub_hex,
        &del_write,
        &del_read,
        issued_at,
    );
    assert_eq!(
        send_delegate(
            serde_json::to_vec(&serde_json::json!({
                "admin_pub": other_pk,
                "lock_pub": lock_pub_hex,
                "write_url": del_write,
                "read_url": del_read,
                "issued_at": issued_at,
                "sig": hex::encode(other_sk.sign(bad_admin_msg.as_bytes()).to_bytes()),
            }))
            .unwrap()
        )
        .await,
        403
    );

    let ok_del_msg = human_money_postbox::crypto::format_lock_delegate_signature_message(
        &admin_pk,
        &lock_pub_hex,
        &del_write,
        &del_read,
        issued_at,
    );
    let valid_del_sig = hex::encode(admin_sk.sign(ok_del_msg.as_bytes()).to_bytes());
    assert_eq!(
        send_delegate(
            serde_json::to_vec(&serde_json::json!({
                "admin_pub": admin_pk,
                "lock_pub": lock_pub_hex,
                "write_url": del_write,
                "read_url": del_read,
                "issued_at": issued_at,
                "sig": valid_del_sig.to_ascii_uppercase(),
            }))
            .unwrap()
        )
        .await,
        400
    );
    assert_eq!(
        send_delegate(
            serde_json::to_vec(&serde_json::json!({
                "admin_pub": admin_pk,
                "lock_pub": lock_pub_hex,
                "write_url": del_write,
                "read_url": "ftp://invalid.example/data",
                "issued_at": issued_at,
                "sig": valid_del_sig,
            }))
            .unwrap()
        )
        .await,
        400
    );
    assert_eq!(
        send_delegate(
            serde_json::to_vec(&serde_json::json!({
                "admin_pub": admin_pk,
                "lock_pub": lock_pub_hex,
                "write_url": del_write,
                "read_url": del_read,
                "issued_at": issued_at,
                "sig": "ab".repeat(64),
            }))
            .unwrap()
        )
        .await,
        401
    );
    assert_eq!(
        send_delegate(
            serde_json::to_vec(&serde_json::json!({
                "admin_pub": admin_pk,
                "lock_pub": lock_pub_hex,
                "write_url": del_write,
                "read_url": del_read,
                "issued_at": issued_at,
                "sig": valid_del_sig,
            }))
            .unwrap()
        )
        .await,
        200
    );

    let info_del: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_del["lock"]["delegation"]["write_url"], del_write);
    assert_eq!(info_del["lock"]["delegation"]["read_url"], del_read);
    assert_eq!(info_del["lock"]["delegation"]["sig"], valid_del_sig);
    assert_eq!(info_del["lock"]["inode_warning"], false);

    // 3. Probe malformed nonce (400), GET ?lock (405), GET ?lock_ticket (405), outsider non-PoW ?lock_ticket (403)
    assert_eq!(
        srv.client
            .post(format!("{}/sync.php?lock", srv.base_url))
            .json(&serde_json::json!({ "probe": true, "client_nonce": "00".repeat(32) }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        srv.client
            .get(format!("{}/sync.php?lock", srv.base_url))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        405
    );
    assert_eq!(
        srv.client
            .get(format!("{}/sync.php?lock_ticket", srv.base_url))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        405
    );

    let quarter = humoco_proto::encode_quarter(2031, 2).unwrap();
    let (creator_mig_sk, _creator_mig_pk_hex) = gen_keypair();
    let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
    let manifest =
        build_single_server_manifest(&admin_sk, lock_pub_bytes, creator_mig_pub, quarter);
    let anchor_id = manifest.anchor_id().unwrap();
    let _bucket = humoco_proto::derive_bucket(&anchor_id, &lock_pub_bytes);

    let (outsider_code, _) = fetch_ticket_signed(&srv, &outsider_sk, anchor_id, quarter).await;
    assert_eq!(outsider_code, 403);
}

#[tokio::test]
async fn test_s09_f2_lock_ticket_batch_split_branches_and_inode_warning() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.max_inodes = 5;
    cfg.lock.allow_pow_tickets = false;
    cfg.lock.pow_base_bits = 8;
    let srv = TestServer::start(cfg).await;
    let lock_pub_bytes = srv.state.db.lock_pubkey_bytes().unwrap();
    let quarter = humoco_proto::encode_quarter(2031, 2).unwrap();
    let (creator_mig_sk, _creator_mig_pk_hex) = gen_keypair();
    let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
    let manifest =
        build_single_server_manifest(&admin_sk, lock_pub_bytes, creator_mig_pub, quarter);
    let anchor_id = manifest.anchor_id().unwrap();
    let bucket = humoco_proto::derive_bucket(&anchor_id, &lock_pub_bytes);

    // 4. Valid GenesisTicket + verify GenesisTicket::verify()
    let (tkt_code, tkt_val) = fetch_ticket_signed(&srv, &admin_sk, anchor_id, quarter).await;
    assert_eq!(tkt_code, 200);
    let ticket: humoco_proto::GenesisTicket =
        serde_json::from_value(tkt_val["ticket"].clone()).unwrap();
    assert!(
        ticket.verify(),
        "GenesisTicket returned over HTTP must pass Ed25519 + retention verification"
    );
    assert_eq!(ticket.lock_pub, lock_pub_bytes);

    // 5. Prepare keys for root (depth=0) -> split outputs (branch=0 receiver, branch=1 change) & 422 adversarial checks
    let (s0_sk, _) = gen_keypair();
    let (recv1_sk, _) = gen_keypair();
    let (chg1_sk, _) = gen_keypair();
    let (wrong_mig_sk, _) = gen_keypair();

    let recv1_hash = humoco_proto::hash_pubkey_sha3(recv1_sk.verifying_key().as_bytes());
    let chg1_hash = humoco_proto::hash_pubkey_sha3(chg1_sk.verifying_key().as_bytes());
    let sink_hash = [0x99u8; 32];

    let root_entry = sign_lock_entry_helper(
        anchor_id,
        [0x10; 32],
        [0u8; 32],
        0,
        0,
        [0xA0; 32],
        &s0_sk,
        recv1_hash,
        Some(chg1_hash),
        Some(&creator_mig_sk),
        8,
    );

    // 5a. Non-list entries JSON object -> 400
    let assoc_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": "11".repeat(32),
            "entries": { "a": root_entry.to_wire_hex().unwrap() },
            "manifest": manifest,
            "genesis_ticket": ticket,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(assoc_resp.status().as_u16(), 400);

    // 5b. 422 PoW fail, 422 causal_sig fail, 422 root_mig_sig fail, 422 missing parent at depth=1
    let mut bad_pow = root_entry.clone();
    for candidate in 0u64..10_000 {
        let h =
            humoco_proto::compute_lock_pow_hash(&bad_pow.slot, &bad_pow.child_lock, 0, candidate);
        if !humoco_proto::check_pow_difficulty(&h, 8) {
            bad_pow.pow_nonce = candidate;
            break;
        }
    }
    let mut bad_causal = root_entry.clone();
    bad_causal.causal_sig[0] ^= 0xff;
    let bad_root_sig = sign_lock_entry_helper(
        anchor_id,
        [0x11; 32],
        [0u8; 32],
        0,
        0,
        [0xA1; 32],
        &s0_sk,
        recv1_hash,
        None,
        Some(&wrong_mig_sk),
        8,
    );
    let missing_parent = sign_lock_entry_helper(
        anchor_id, [0x12; 32], [0x77; 32], 0, 1, [0xA2; 32], &recv1_sk, sink_hash, None, None, 8,
    );

    for bad_e in [&bad_pow, &bad_causal, &bad_root_sig, &missing_parent] {
        let r = srv
            .client
            .post(format!("{}/sync.php?lock", srv.base_url))
            .json(&serde_json::json!({
                "anchor_id": hex::encode(anchor_id),
                "bucket": hex::encode(bucket),
                "recipient_nonce": "12".repeat(32),
                "entries": [bad_e.to_wire_hex().unwrap()],
                "manifest": manifest,
                "genesis_ticket": ticket,
                "known_head_receipt": serde_json::Value::Null,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 422);
    }

    // 6. Commit root (write_seq=1) + child on output_branch=0 (write_seq=2) + child on output_branch=1 (write_seq=3)
    // First batch: root + branch0 (2 inodes = 40%)
    let child_b0 = sign_lock_entry_helper(
        anchor_id,
        [0x20; 32],
        root_entry.slot,
        0,
        1,
        [0xB0; 32],
        &recv1_sk,
        sink_hash,
        None, // No change output!
        None,
        8,
    );
    let batch1_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": "21".repeat(32),
            "entries": [root_entry.to_wire_hex().unwrap(), child_b0.to_wire_hex().unwrap()],
            "manifest": manifest,
            "genesis_ticket": ticket,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(batch1_resp.status().as_u16(), 200);
    let b1_json: serde_json::Value = batch1_resp.json().await.unwrap();
    let r1: Vec<humoco_proto::LockReceipt> =
        serde_json::from_value(b1_json["receipts"].clone()).unwrap();
    assert_eq!(r1.len(), 2);
    assert!(r1[0].verify_signature() && r1[1].verify_signature());
    let head0 = humoco_proto::compute_bucket_init_head(&bucket, quarter);
    let head1 = humoco_proto::compute_bucket_step_head(
        &head0,
        1,
        &root_entry.slot,
        &root_entry.entry_hash().unwrap(),
    );
    let head2 = humoco_proto::compute_bucket_step_head(
        &head1,
        2,
        &child_b0.slot,
        &child_b0.entry_hash().unwrap(),
    );
    assert_eq!(r1[0].write_seq, 1);
    assert_eq!(r1[0].bucket_head, head1);
    assert_eq!(r1[1].write_seq, 2);
    assert_eq!(r1[1].bucket_head, head2);

    // Attempt output_branch=1 on child_b0 which has change_pubkey_hash=None -> 422
    let illegal_change_child = sign_lock_entry_helper(
        anchor_id,
        [0x21; 32],
        child_b0.slot,
        1,
        2,
        [0xB1; 32],
        &chg1_sk,
        sink_hash,
        None,
        None,
        8,
    );
    assert_eq!(
        srv.client
            .post(format!("{}/sync.php?lock", srv.base_url))
            .json(&serde_json::json!({
                "anchor_id": hex::encode(anchor_id),
                "bucket": hex::encode(bucket),
                "recipient_nonce": "22".repeat(32),
                "entries": [illegal_change_child.to_wire_hex().unwrap()],
                "manifest": serde_json::Value::Null,
                "genesis_ticket": serde_json::Value::Null,
                "known_head_receipt": r1[1],
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        422
    );

    // Spend valid output_branch=1 (change output) of root_entry -> 3/5 inodes = 60% -> inode_warning still false
    let child_b1 = sign_lock_entry_helper(
        anchor_id,
        [0x30; 32],
        root_entry.slot,
        1,
        1,
        [0xC0; 32],
        &chg1_sk,
        recv1_hash,
        None,
        None,
        8,
    );
    let b2_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": "23".repeat(32),
            "entries": [child_b1.to_wire_hex().unwrap()],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": r1[1],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(b2_resp.status().as_u16(), 200);
    let b2_json: serde_json::Value = b2_resp.json().await.unwrap();
    let r2: Vec<humoco_proto::LockReceipt> =
        serde_json::from_value(b2_json["receipts"].clone()).unwrap();
    assert_eq!(r2.len(), 1);
    assert!(r2[0].verify_signature());
    let head3 = humoco_proto::compute_bucket_step_head(
        &head2,
        3,
        &child_b1.slot,
        &child_b1.entry_hash().unwrap(),
    );
    assert_eq!(r2[0].write_seq, 3);
    assert_eq!(r2[0].bucket_head, head3);

    let info_60: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_60["lock"]["used_inodes"], 3);
    assert_eq!(info_60["lock"]["inode_warning"], false);

    // 7. 4th slot reaches 4/5 = 80% -> inode_warning becomes true! Also verify static .lock 701B + ETag + 304 + 405
    let grand_child = sign_lock_entry_helper(
        anchor_id,
        [0x40; 32],
        child_b1.slot,
        0,
        2,
        [0xD0; 32],
        &recv1_sk,
        sink_hash,
        None,
        None,
        8,
    );
    let b3_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": "24".repeat(32),
            "entries": [grand_child.to_wire_hex().unwrap()],
            "manifest": serde_json::Value::Null,
            "genesis_ticket": serde_json::Value::Null,
            "known_head_receipt": r2[0],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(b3_resp.status().as_u16(), 200);

    let info_80: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_80["lock"]["used_inodes"], 4);
    assert_eq!(info_80["lock"]["inode_warning"], true);

    let q_str = humoco_proto::format_quarter(quarter).unwrap();
    let file_id = humoco_proto::derive_slot_file_id(&child_b1.slot, &lock_pub_bytes);
    let lock_url = format!(
        "{}/postbox_data/locks/{}/{}/{}.lock",
        srv.base_url,
        q_str,
        hex::encode(bucket),
        hex::encode(file_id)
    );
    let get_static = srv.client.get(&lock_url).send().await.unwrap();
    assert_eq!(get_static.status().as_u16(), 200);
    let etag = get_static
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cc = get_static
        .headers()
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .to_ascii_lowercase();
    assert!(cc.contains("immutable"), "static .lock Cache-Control: {cc}");
    let wire_bytes = get_static.bytes().await.unwrap();
    let expected_wire = hex::decode(child_b1.to_wire_hex().unwrap()).unwrap();
    assert_eq!(wire_bytes.as_ref(), expected_wire.as_slice());

    let static_304 = srv
        .client
        .get(&lock_url)
        .header("If-None-Match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(static_304.status().as_u16(), 304);

    let static_405 = srv.client.post(&lock_url).send().await.unwrap();
    assert_eq!(static_405.status().as_u16(), 405);
}

#[tokio::test]
async fn test_t1_07b_server_rejects_unsigned_locator_tamper_and_cleartext_http_url() {
    let (admin_sk, _, srv) = start_lock_test_server(true).await;
    let lock_pub = srv.state.db.lock_pubkey_bytes().unwrap();
    let creator_mig_sk = SigningKey::from_bytes(&[199u8; 32]);
    let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
    let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();

    // Valid baseline manifest establishes anchor_id and proves POST ?lock path executes.
    let valid_manifest =
        build_single_server_manifest(&admin_sk, lock_pub, creator_mig_pub, quarter);
    let anchor_id = valid_manifest.anchor_id().unwrap();
    let bucket = humoco_proto::derive_bucket(&anchor_id, &lock_pub);
    let ticket = issue_pow_ticket_http(&srv, anchor_id, quarter).await;
    let g_sk = SigningKey::from_bytes(&[200u8; 32]);
    let e0 = sign_lock_entry_helper(
        anchor_id,
        [0x88; 32],
        [0u8; 32],
        0,
        0,
        [0x89; 32],
        &g_sk,
        [0x90; 32],
        None,
        Some(&creator_mig_sk),
        8,
    );
    let entry_hex = e0.to_wire_hex().unwrap();

    // Case 1: Attacker mutates write_url without valid admin locator_sig -> rejected with 400.
    let mut tampered_manifest = valid_manifest.clone();
    tampered_manifest.server.write_url = "https://attacker.example/sync.php".to_string();
    let bad_sig_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0x51; 32]),
            "entries": [&entry_hex],
            "manifest": tampered_manifest,
            "genesis_ticket": &ticket,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sig_resp.status().as_u16(), 400);
    let bad_sig_body: serde_json::Value = bad_sig_resp.json().await.unwrap();
    assert!(
        bad_sig_body["error"]
            .as_str()
            .is_some_and(|e| e.contains("manifest")
                || e.contains("locator")
                || e.contains("Invalid")),
        "unexpected 400 error body for tampered locator_sig: {bad_sig_body}"
    );

    // Case 2: Non-loopback cleartext http:// URL even if admin-signed -> rejected with 400.
    let http_signed_entry = signed_server_entry(
        "http://evil.example/sync.php",
        "https://evil.example/data",
        &admin_sk,
        lock_pub,
    );
    let mut http_manifest = valid_manifest.clone();
    http_manifest.server = http_signed_entry;
    let bad_url_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0x52; 32]),
            "entries": [&entry_hex],
            "manifest": http_manifest,
            "genesis_ticket": &ticket,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_url_resp.status().as_u16(), 400);
    let bad_url_body: serde_json::Value = bad_url_resp.json().await.unwrap();
    assert!(
        bad_url_body["error"]
            .as_str()
            .is_some_and(|e| e.contains("write_url") || e.contains("Invalid")),
        "unexpected 400 error body for non-loopback http:// URL: {bad_url_body}"
    );

    // Positive control: untouched signed manifest commits cleanly.
    let ok_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "bucket": hex::encode(bucket),
            "recipient_nonce": hex::encode([0x53; 32]),
            "entries": [&entry_hex],
            "manifest": valid_manifest,
            "genesis_ticket": &ticket,
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 200);
}

#[tokio::test]
async fn test_plan03_flat_pow_defaults_and_entry_limits() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 8;
    cfg.lock.max_entries_per_bucket = 2;
    cfg.lock.max_entries_per_bound_bucket = 2;
    assert_eq!(cfg.lock.pow_base_bits, 0);
    let srv = TestServer::start(cfg).await;

    let info: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["lock"]["pow_base_bits"], 0);
    assert_eq!(info["lock"]["max_entries_per_bucket"], 2);
    assert_eq!(info["lock"]["max_entries_per_bound_bucket"], 2);

    let lock_pub = srv.state.db.lock_pubkey_bytes().unwrap();
    let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();
    let (creator_mig_sk, _) = gen_keypair();
    let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
    let man = build_single_server_manifest(&admin_sk, lock_pub, creator_mig_pub, quarter);
    let aid = man.anchor_id().unwrap();
    let bucket = humoco_proto::derive_bucket(&aid, &lock_pub);
    let now = unix_now();
    let tkt = issue_pow_ticket_db(&srv, aid, quarter, now);

    // At pow_base_bits=0, pow_nonce=0 passes even at depth >= 16! Let's submit 2 roots (cap=2) with pow_nonce=0,
    // plus a 3rd batch whose depth=0 collides with cap=2 -> atomic 507 bucket_entry_limit_reached.
    let (s0, _) = gen_keypair();
    let (s1, _) = gen_keypair();
    let (s2, _) = gen_keypair();
    let mk_zero_root = |seed: u8, sk: &SigningKey| -> humoco_proto::LockEntry {
        let mut e = sign_lock_entry_helper(
            aid,
            [seed; 32],
            [0; 32],
            0,
            0,
            [seed.wrapping_add(0x40); 32],
            sk,
            [0x77; 32],
            None,
            Some(&creator_mig_sk),
            0,
        );
        e.pow_nonce = 0;
        e
    };
    let r1 = mk_zero_root(0x11, &s0);
    let r2 = mk_zero_root(0x12, &s1);
    let r3 = mk_zero_root(0x13, &s2);
    // Construct a depth=16 entry with pow_nonce=0 manually to verify depth scaling is completely disabled at base=0.
    let mut d16 = humoco_proto::CausalOutputProof {
        anchor_id: aid,
        slot: humoco_proto::derive_slot(&aid, &[0x99; 32]),
        parent_slot: [0x11; 32],
        output_branch: 0,
        depth: 16,
        child_lock: [0x88; 32],
        sender_pubkey: s0.verifying_key().to_bytes(),
        receiver_pubkey_hash: [0x77; 32],
        change_pubkey_hash: None,
        encrypted_payload_hash: humoco_proto::hash_encrypted_payload(
            &[0u8; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN],
        ),
        causal_sig: [0; 64],
    };
    d16.causal_sig = s0.sign(&d16.digest().unwrap()).to_bytes();
    assert!(humoco_proto::verify_lock_pow(
        &d16.slot,
        &d16.child_lock,
        d16.depth,
        0,
        humoco_proto::required_lock_pow_bits(0, 16),
    ));

    let (c1, _) = srv
        .state
        .db
        .process_lock_batch(
            &srv.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket,
                recipient_nonce: [0x21; 32],
                entries: vec![r1.to_wire_hex().unwrap(), r2.to_wire_hex().unwrap()],
                manifest: Some(man),
                genesis_ticket: Some(tkt),
                known_head_receipt: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(c1, 200);

    // 3rd distinct slot exceeds max_entries_per_bucket=2 -> 507 bucket_entry_limit_reached
    let (c3, v3) = srv
        .state
        .db
        .process_lock_batch(
            &srv.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket,
                recipient_nonce: [0x22; 32],
                entries: vec![r3.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(c3, 507);
    assert_eq!(v3["error"], "bucket_entry_limit_reached");

    // Verify flat PoW when pow_base_bits = 8 rejects zero-PoW entry (422) and accepts depth >= 16 at flat 8 bits
    let (_adm8_sk, adm8_pk) = gen_keypair();
    let mut cfg8 = base_hybrid_config(&adm8_pk);
    cfg8.lock.pow_base_bits = 8;
    cfg8.lock.allow_pow_tickets = true;
    cfg8.lock.ticket_pow_bits = 8;
    let srv8 = TestServer::start(cfg8).await;
    let lp8 = srv8.state.db.lock_pubkey_bytes().unwrap();
    let man8 = build_single_server_manifest(&admin_sk, lp8, creator_mig_pub, quarter);
    let aid8 = man8.anchor_id().unwrap();
    let bkt8 = humoco_proto::derive_bucket(&aid8, &lp8);
    let tkt8 = issue_pow_ticket_db(&srv8, aid8, quarter, now);
    let mut bad_pow_root = sign_lock_entry_helper(
        aid8,
        [0x71; 32],
        [0; 32],
        0,
        0,
        [0x72; 32],
        &s0,
        [0x73; 32],
        None,
        Some(&creator_mig_sk),
        0,
    );
    // Find a nonce guaranteed NOT to have 8 leading zero bits
    bad_pow_root.pow_nonce = (0u64..10_000)
        .find(|&n| {
            !humoco_proto::verify_lock_pow(&bad_pow_root.slot, &bad_pow_root.child_lock, 0, n, 8)
        })
        .unwrap();
    let err8 = srv8
        .state
        .db
        .process_lock_batch(
            &srv8.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid8,
                bucket: bkt8,
                recipient_nonce: [0x23; 32],
                entries: vec![bad_pow_root.to_wire_hex().unwrap()],
                manifest: Some(man8.clone()),
                genesis_ticket: Some(tkt8.clone()),
                known_head_receipt: None,
            },
            now,
        )
        .unwrap_err();
    assert!(matches!(
        err8,
        human_money_postbox::db::DbError::Http { status: 422, ref message }
            if message.to_ascii_lowercase().contains("proof-of-work")
    ));

    // Positive baseline: valid 8-bit PoW across depth 0..=16 succeeds with flat PoW=8
    let mut chain_entries = Vec::with_capacity(17);
    let mut cur_sk = s0;
    let mut prev_slot = [0u8; 32];
    for depth in 0..=16u32 {
        let (_next_sk_tmp, _) = gen_keypair();
        let (next_sk, _) = gen_keypair();
        let mut slot_seed = [0u8; 32];
        slot_seed[0..4].copy_from_slice(&depth.to_le_bytes());
        slot_seed[4] = 0x71;
        let mut entry = sign_lock_entry_helper(
            aid8,
            slot_seed,
            prev_slot,
            0,
            depth,
            [0x72; 32],
            &cur_sk,
            humoco_proto::hash_pubkey_sha3(next_sk.verifying_key().as_bytes()),
            None,
            if depth == 0 {
                Some(&creator_mig_sk)
            } else {
                None
            },
            0,
        );
        entry.pow_nonce = humoco_proto::solve_lock_pow(
            &entry.slot,
            &entry.child_lock,
            entry.depth,
            8,
            0,
            100_000,
        )
        .unwrap();
        prev_slot = entry.slot;
        cur_sk = next_sk;
        chain_entries.push(entry.to_wire_hex().unwrap());
    }
    let (ok8_c, ok8_v) = srv8
        .state
        .db
        .process_lock_batch(
            &srv8.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid8,
                bucket: bkt8,
                recipient_nonce: [0x24; 32],
                entries: chain_entries,
                manifest: Some(man8),
                genesis_ticket: Some(tkt8),
                known_head_receipt: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(ok8_c, 200);
    assert_eq!(ok8_v["status"], "ok");
    assert_eq!(ok8_v["receipts"].as_array().unwrap().len(), 17);
}

#[tokio::test]
async fn test_plan03_bound_root_slot_and_410_retention_expiry() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 8;
    cfg.lock.max_entries_per_bound_bucket = 2;
    let srv = TestServer::start(cfg).await;
    let lock_pub = srv.state.db.lock_pubkey_bytes().unwrap();
    let (creator_root_sk, _) = gen_keypair();
    let q = humoco_proto::encode_quarter(2031, 4).unwrap();
    let now = unix_now();
    let e_s1 = server_entry_for_test(&srv, &admin_sk);
    let man = humoco_proto::AnchorManifest {
        server: e_s1,
        creator_root_pub: creator_root_sk.verifying_key().to_bytes(),
        issued_at_ms: now * 1000,
        retain_until_quarter: q,
    };
    let aid = man.anchor_id().unwrap();
    let bucket = humoco_proto::derive_bucket(&aid, &lock_pub);

    let (g0, _) = gen_keypair();
    let (r1, _) = gen_keypair();
    let root_a = sign_lock_entry_helper(
        aid,
        [0x31; 32],
        [0; 32],
        0,
        0,
        [0x41; 32],
        &g0,
        humoco_proto::hash_pubkey_sha3(r1.verifying_key().as_bytes()),
        None,
        Some(&creator_root_sk),
        0,
    );
    let root_b = sign_lock_entry_helper(
        aid,
        [0x32; 32],
        [0; 32],
        0,
        0,
        [0x42; 32],
        &g0,
        [0x77; 32],
        None,
        Some(&creator_root_sk),
        0,
    );
    let (r2, _) = gen_keypair();
    let child_a = sign_lock_entry_helper(
        aid,
        [0x33; 32],
        root_a.slot,
        0,
        1,
        [0x43; 32],
        &r1,
        humoco_proto::hash_pubkey_sha3(r2.verifying_key().as_bytes()),
        None,
        None,
        0,
    );

    // 1. Bound ticket allows root_a -> second depth=0 root (root_b) rejected with 403!
    let bound_tkt = issue_bound_ticket_for_test(&srv, aid, q, now + 1, Some(root_a.slot));
    let (ok_c, _) = srv
        .state
        .db
        .process_lock_batch(
            &srv.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket,
                recipient_nonce: [0x12; 32],
                entries: vec![root_a.to_wire_hex().unwrap()],
                manifest: Some(man),
                genesis_ticket: Some(bound_tkt),
                known_head_receipt: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(ok_c, 200);

    let err_second_root = srv
        .state
        .db
        .process_lock_batch(
            &srv.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket,
                recipient_nonce: [0x13; 32],
                entries: vec![root_b.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
            },
            now,
        )
        .unwrap_err();
    assert!(matches!(
        err_second_root,
        human_money_postbox::db::DbError::Http { status: 403, .. }
    ));

    // 2. Valid depth=1 child_a commits (entry_count=2), then 3rd slot hits bound limit 507
    let (ch_c, _) = srv
        .state
        .db
        .process_lock_batch(
            &srv.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket,
                recipient_nonce: [0x14; 32],
                entries: vec![child_a.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(ch_c, 200);

    let extra_bound = sign_lock_entry_helper(
        aid,
        [0x34; 32],
        child_a.slot,
        0,
        2,
        [0x44; 32],
        &r2,
        [0x89; 32],
        Some(child_a.entry_hash().unwrap()),
        None,
        0,
    );
    let (bnd507_c, bnd507_v) = srv
        .state
        .db
        .process_lock_batch(
            &srv.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket,
                recipient_nonce: [0x16; 32],
                entries: vec![extra_bound.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(bnd507_c, 507);
    assert_eq!(bnd507_v["error"], "bucket_entry_limit_reached");

    // 3. Past-retention ticket & batch return 410 retention_expired without revocation
    let t_expired = humoco_proto::bucket_purge_after_secs(q).unwrap();
    let tkt_exp_err = srv
        .state
        .db
        .issue_genesis_ticket(
            &srv.state.config,
            human_money_postbox::locks::TicketCallerAuth::UnauthenticatedPow,
            human_money_postbox::locks::LockTicketRequest {
                anchor_id: aid,
                retain_until_quarter: q,
                bound_root_slot: Some(root_a.slot),
                pow_timestamp: Some(t_expired),
                pow_nonce: Some(
                    humoco_proto::solve_ticket_pow(&aid, q, t_expired, 0, 0, 100_000).unwrap(),
                ),
            },
            t_expired,
        )
        .unwrap_err();
    assert!(matches!(
        tkt_exp_err,
        human_money_postbox::db::DbError::Http { status: 410, ref message } if message == "retention_expired"
    ));

    let (b_exp_c, b_exp_v) = srv
        .state
        .db
        .process_lock_batch(
            &srv.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket,
                recipient_nonce: [0x15; 32],
                entries: vec![root_a.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
            },
            t_expired,
        )
        .unwrap();
    assert_eq!(b_exp_c, 410);
    assert_eq!(b_exp_v["error"], "retention_expired");
    assert!(b_exp_v.get("revocation").is_none());
}

#[tokio::test]
async fn test_lock_missing_parent_returns_canonical_422() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 8;
    let s1 = TestServer::start(cfg).await;
    let (creator_root_sk, _) = gen_keypair();
    let q = humoco_proto::encode_quarter(2031, 4).unwrap();
    let now = unix_now();
    let man = humoco_proto::AnchorManifest {
        server: server_entry_for_test(&s1, &admin_sk),
        creator_root_pub: creator_root_sk.verifying_key().to_bytes(),
        issued_at_ms: now * 1000,
        retain_until_quarter: q,
    };
    let aid = man.anchor_id().unwrap();
    let lp1 = s1.state.db.lock_pubkey_bytes().unwrap();
    let b1 = humoco_proto::derive_bucket(&aid, &lp1);

    let (r0, _) = gen_keypair();
    let (bob, _) = gen_keypair();
    let root_b = sign_lock_entry_helper(
        aid,
        [0x81; 32],
        [0; 32],
        0,
        0,
        [0xb1; 32],
        &r0,
        humoco_proto::hash_pubkey_sha3(bob.verifying_key().as_bytes()),
        None,
        Some(&creator_root_sk),
        0,
    );
    let child_1b = sign_lock_entry_helper(
        aid,
        [0x82; 32],
        root_b.slot,
        0,
        1,
        [0xb2; 32],
        &bob,
        [0x77; 32],
        Some(root_b.entry_hash().unwrap()),
        None,
        0,
    );

    // Missing parent returns 422 {error: "missing_parent"}
    let (mp_c, mp_v) = s1
        .state
        .db
        .process_lock_batch(
            &s1.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket: b1,
                recipient_nonce: [0x21; 32],
                entries: vec![child_1b.to_wire_hex().unwrap()],
                manifest: Some(man.clone()),
                genesis_ticket: Some(issue_bound_ticket_for_test(&s1, aid, q, now, None)),
                known_head_receipt: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(mp_c, 422);
    assert_eq!(mp_v["error"], humoco_proto::LOCK_ERR_MISSING_PARENT);

    // Positive baseline: submitting [root_b, child_1b] succeeds 200
    let (ok_c, ok_v) = s1
        .state
        .db
        .process_lock_batch(
            &s1.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket: b1,
                recipient_nonce: [0x22; 32],
                entries: vec![
                    root_b.to_wire_hex().unwrap(),
                    child_1b.to_wire_hex().unwrap(),
                ],
                manifest: Some(man),
                genesis_ticket: Some(issue_bound_ticket_for_test(&s1, aid, q, now + 1, None)),
                known_head_receipt: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(ok_c, 200);
    assert_eq!(ok_v["status"], "ok");
    assert_eq!(ok_v["receipts"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn test_parse_json_strict_rejects_duplicate_keys_and_trailing_garbage() {
    let (admin_sk, admin_pk) = gen_keypair();
    let cfg = base_hybrid_config(&admin_pk);
    let srv = TestServer::start(cfg).await;

    let send_admin_put = |query: &'static str, body: Vec<u8>| {
        let srv = &srv;
        let admin_sk = &admin_sk;
        let admin_pk = &admin_pk;
        async move {
            let ts = unix_now() as i64;
            let nonce = random_hex(16);
            let body_hash = sha256_hex(&body);
            let msg = match query {
                "members&channel=post" => {
                    format_admin_put_members_message("post", ts, &nonce, &body_hash)
                }
                "admin_config" => human_money_postbox::crypto::format_admin_put_config_message(
                    ts, &nonce, &body_hash,
                ),
                "revoke" => human_money_postbox::crypto::format_admin_put_revoke_message(
                    ts, &nonce, &body_hash,
                ),
                "lock_delegate" => {
                    human_money_postbox::crypto::format_admin_put_lock_delegate_message(
                        ts, &nonce, &body_hash,
                    )
                }
                other => panic!("unexpected query {other}"),
            };
            let sig = hex::encode(admin_sk.sign(msg.as_bytes()).to_bytes());
            srv.client
                .put(format!("{}/sync.php?{}", srv.base_url, query))
                .header("X-Drop-Pubkey", admin_pk)
                .header("X-Drop-Timestamp", ts.to_string())
                .header("X-Drop-Nonce", &nonce)
                .header("X-Drop-Signature", sig)
                .body(body)
                .send()
                .await
                .unwrap()
        }
    };

    // 1. Non-400 post-parse baselines across admin endpoints
    let selftest: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?lock_selftest", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lock_pub_hex = selftest["lock_pub"].as_str().unwrap();

    assert_eq!(
        send_admin_put("revoke", b"null".to_vec()).await.status(),
        200
    );
    assert_eq!(
        send_admin_put("members&channel=post", br#"{"pubkeys":[]}"#.to_vec())
            .await
            .status(),
        200
    );
    assert_eq!(
        send_admin_put(
            "admin_config",
            br#"{"max_total_storage_mb":10,"max_members":1,"max_user_storage_mb":10}"#.to_vec(),
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        send_admin_put(
            "lock_delegate",
            format!(
                r#"{{"admin_pub":"{admin_pk}","write_url":"https://a/s","read_url":"https://a/r","lock_pub":"{lock_pub_hex}","issued_at":1,"sig":"{}"}}"#,
                "00".repeat(64)
            )
            .into_bytes(),
        )
        .await
        .status(),
        401
    );

    // 2. Duplicate keys (including `\u0061` escapes & trailing garbage) MUST return 400 on all 4 admin endpoints
    assert_eq!(
        send_admin_put(
            "revoke",
            br#"{"notice":{"drop_pub":"aa","drop_pub":"bb"},"clear":false}"#.to_vec(),
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        send_admin_put("revoke", br#"{"clear":true}{"extra":1}"#.to_vec())
            .await
            .status(),
        400
    );
    assert_eq!(
        send_admin_put(
            "members&channel=post",
            br#"{"pubkeys":[],"\u0070ubkeys":[]}"#.to_vec(),
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        send_admin_put(
            "admin_config",
            br#"{"max_total_storage_mb":10,"max_members":1,"max_user_storage_mb":10,"max_members":2}"#
                .to_vec(),
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        send_admin_put(
            "lock_delegate",
            br#"{"admin_pub":"aa","write_url":"https://a/s","read_url":"https://a/r","lock_pub":"bb","issued_at":1,"sig":"cc","sig":"dd"}"#.to_vec(),
        )
        .await
        .status(),
        400
    );
}

#[tokio::test]
async fn test_parse_json_strict_rejects_duplicate_keys_on_post_lock_routes() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;

    // 1. Non-400 post-parse baselines across both POST lock endpoints
    for (query, body, expected_status) in [
        (
            "lock_ticket",
            serde_json::json!({"anchor_id": "11".repeat(32), "retain_until_quarter": 8143, "bound_root_slot": null, "pow_timestamp": 1, "pow_nonce": 0}),
            401u16,
        ),
        (
            "lock",
            serde_json::json!({"probe": true, "client_nonce": "11".repeat(32)}),
            200,
        ),
    ] {
        let resp = srv
            .client
            .post(format!("{}/sync.php?{query}", srv.base_url))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            expected_status,
            "baseline status mismatch for ?{query}"
        );
    }

    // 2. Duplicate keys MUST return 400 across both POST lock endpoints
    for (query, raw_body) in [
        ("lock_ticket", br#"{"anchor_id":"aa","anchor_id":"bb","retain_until_quarter":8143}"#.as_slice()),
        ("lock", br#"{"probe":true,"probe":false,"client_nonce":"1111111111111111111111111111111111111111111111111111111111111111"}"#.as_slice()),
    ] {
        let resp = srv
            .client
            .post(format!("{}/sync.php?{query}", srv.base_url))
            .body(raw_body.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "duplicate key not rejected for ?{query}");
    }
}

#[tokio::test]
async fn test_n1_manifest_rejects_foreign_server_and_legacy_committee_shape() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 8;
    let srv = TestServer::start(cfg).await;
    let lock_pub = srv.state.db.lock_pubkey_bytes().unwrap();
    let (other_lock_sk, _) = gen_keypair();
    let other_lock_pub = other_lock_sk.verifying_key().to_bytes();
    let (creator_root_sk, _) = gen_keypair();
    let q = humoco_proto::encode_quarter(2031, 4).unwrap();
    let now = unix_now();

    let foreign_manifest = humoco_proto::AnchorManifest {
        server: signed_server_entry(
            format!("{}/sync.php", srv.base_url),
            format!("{}/postbox_data", srv.base_url),
            &admin_sk,
            other_lock_pub,
        ),
        creator_root_pub: creator_root_sk.verifying_key().to_bytes(),
        issued_at_ms: now * 1000,
        retain_until_quarter: q,
    };
    let foreign_aid = foreign_manifest.anchor_id().unwrap();
    let foreign_bucket = humoco_proto::derive_bucket(&foreign_aid, &lock_pub);
    let (_, ticket_val) = fetch_ticket_signed(&srv, &admin_sk, foreign_aid, q).await;
    let (r0, _) = gen_keypair();
    let entry_hex = sign_lock_entry_helper(
        foreign_aid,
        [0x11; 32],
        [0; 32],
        0,
        0,
        [0x22; 32],
        &r0,
        [0x33; 32],
        None,
        Some(&creator_root_sk),
        8,
    )
    .to_wire_hex()
    .unwrap();

    let foreign_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(foreign_aid),
            "bucket": hex::encode(foreign_bucket),
            "recipient_nonce": hex::encode([0x44; 32]),
            "entries": [&entry_hex],
            "manifest": foreign_manifest,
            "genesis_ticket": &ticket_val["ticket"],
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(foreign_resp.status().as_u16(), 400);
    let foreign_body: serde_json::Value = foreign_resp.json().await.unwrap();
    assert_eq!(
        foreign_body["error"],
        "This server's lock_pub does not match manifest server"
    );

    // Legacy committee JSON (`threshold` + `servers`) MUST fail closed with 400.
    let legacy_manifest_json = serde_json::json!({
        "threshold": 1,
        "servers": [server_entry_for_test(&srv, &admin_sk)],
        "creator_root_pub": hex::encode(creator_root_sk.verifying_key().to_bytes()),
        "issued_at_ms": now * 1000,
        "retain_until_quarter": q,
    });
    let legacy_resp = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(foreign_aid),
            "bucket": hex::encode(foreign_bucket),
            "recipient_nonce": hex::encode([0x45; 32]),
            "entries": [&entry_hex],
            "manifest": legacy_manifest_json,
            "genesis_ticket": &ticket_val["ticket"],
            "known_head_receipt": serde_json::Value::Null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_resp.status().as_u16(), 400);
}

#[tokio::test]
async fn test_revoked_post_lock_routes_return_410_even_when_lock_disabled() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.enabled = false;
    let srv = TestServer::start(cfg).await;

    // Baseline: with lock.enabled = false and NO revocation, both routes return 404.
    let ticket_req = serde_json::json!({
        "anchor_id": "11".repeat(32),
        "retain_until_quarter": 8143,
        "bound_root_slot": serde_json::Value::Null,
        "pow_timestamp": 1,
        "pow_nonce": 0,
    });
    let lock_req = serde_json::json!({
        "probe": true,
        "client_nonce": "11".repeat(32),
    });
    let r_ticket_404 = srv
        .client
        .post(format!("{}/sync.php?lock_ticket", srv.base_url))
        .json(&ticket_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ticket_404.status().as_u16(), 404);
    let r_lock_404 = srv
        .client
        .post(format!("{}/sync.php?lock", srv.base_url))
        .json(&lock_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r_lock_404.status().as_u16(), 404);

    // Install active revocation notice directly (simulating a retired migrated server).
    let ts = unix_now();
    let expected_write = format!("{}/sync.php", srv.base_url);
    let mut notice = human_money_postbox::crypto::RevocationNotice {
        drop_pub: admin_pk.clone(),
        write_url: expected_write,
        issued_at: ts,
        effective_at: ts,
        reason: Some("moved to new host".to_string()),
        replacement: Some(human_money_postbox::crypto::RevocationReplacementTarget {
            write_url: "https://new-sync.example/sync.php".to_string(),
            read_url: "https://new-sync.example/postbox_data".to_string(),
            drop_pub: admin_pk.clone(),
        }),
        signature: String::new(),
    };
    let msg = human_money_postbox::crypto::canonical_revocation_message(&notice);
    notice.signature = hex::encode(admin_sk.sign(msg.as_bytes()).to_bytes());
    srv.state.db.set_revocation(Some(&notice)).unwrap();

    // Now BOTH POST ?lock_ticket and POST ?lock MUST return 410 Gone with the signed notice!
    for (route, body) in [("lock_ticket", &ticket_req), ("lock", &lock_req)] {
        let resp = srv
            .client
            .post(format!("{}/sync.php?{route}", srv.base_url))
            .json(body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            410,
            "retired server with active revocation must serve 410 on ?{route}"
        );
        let json: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            json["revocation"]["replacement"]["write_url"],
            "https://new-sync.example/sync.php"
        );
        assert_eq!(json["revocation"]["drop_pub"], admin_pk);
    }
}

#[tokio::test]
async fn test_static_lock_remains_readable_when_lock_disabled() {
    let (admin_sk, admin_pk) = gen_keypair();
    let shared_dir = tempfile::TempDir::new().unwrap();
    let shared_db_path = shared_dir.path().join("shared_retired.redb");
    let client = reqwest::Client::new();

    let mut cfg_on = base_hybrid_config(&admin_pk);
    cfg_on.server.db_path = shared_db_path.clone();
    cfg_on.lock.enabled = true;
    cfg_on.normalize();
    let listener1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    cfg_on.server.bind = addr1.to_string();
    cfg_on.server.public_base_url = format!("http://{}", addr1);
    let state1 = human_money_postbox::state::AppState::from_config(cfg_on).unwrap();
    let lock_pub = state1.db.lock_pubkey_bytes().unwrap();
    let app1 = human_money_postbox::build_router(state1);
    let (tx1, rx1) = tokio::sync::oneshot::channel::<()>();
    let h1 = tokio::spawn(async move {
        axum::serve(
            listener1,
            app1.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = rx1.await;
        })
        .await
        .expect("enabled server cleanly exits");
    });

    let base1 = format!("http://{}", addr1);
    let creator_mig_sk = SigningKey::from_bytes(&[91u8; 32]);
    let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();
    let manifest = build_single_server_manifest(
        &admin_sk,
        lock_pub,
        creator_mig_sk.verifying_key().to_bytes(),
        quarter,
    );
    let anchor_id = manifest.anchor_id().unwrap();
    let bucket = humoco_proto::derive_bucket(&anchor_id, &lock_pub);

    let ts1 = unix_now() as i64;
    let nonce1 = random_hex(16);
    let mbody = serde_json::json!({ "pubkeys": [&admin_pk] }).to_string();
    let mmsg = human_money_postbox::crypto::format_admin_put_members_message(
        "lock",
        ts1,
        &nonce1,
        &sha256_hex(mbody.as_bytes()),
    );
    let msig = hex::encode(admin_sk.sign(mmsg.as_bytes()).to_bytes());
    assert_eq!(
        client
            .put(format!("{base1}/sync.php?members&channel=lock"))
            .header("X-Drop-Pubkey", &admin_pk)
            .header("X-Drop-Timestamp", ts1.to_string())
            .header("X-Drop-Nonce", &nonce1)
            .header("X-Drop-Signature", &msig)
            .body(mbody)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let tkt_nonce = random_hex(16);
    let tkt_body = serde_json::json!({
        "anchor_id": hex::encode(anchor_id),
        "retain_until_quarter": quarter,
        "bound_root_slot": serde_json::Value::Null,
    })
    .to_string();
    let tkt_msg = human_money_postbox::crypto::parse_member_message(
        "POST",
        "lock_ticket",
        ts1,
        &tkt_nonce,
        &sha256_hex(tkt_body.as_bytes()),
    );
    let tkt_sig = hex::encode(admin_sk.sign(tkt_msg.as_bytes()).to_bytes());
    let tkt_resp: serde_json::Value = client
        .post(format!("{base1}/sync.php?lock_ticket"))
        .header("X-Drop-Pubkey", &admin_pk)
        .header("X-Drop-Timestamp", ts1.to_string())
        .header("X-Drop-Nonce", &tkt_nonce)
        .header("X-Drop-Signature", &tkt_sig)
        .body(tkt_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ticket: humoco_proto::GenesisTicket =
        serde_json::from_value(tkt_resp["ticket"].clone()).unwrap();

    let g_sk = SigningKey::from_bytes(&[92u8; 32]);
    let r_sk = SigningKey::from_bytes(&[93u8; 32]);
    let e0 = sign_lock_entry_helper(
        anchor_id,
        [0x71; 32],
        [0u8; 32],
        0,
        0,
        [0x81; 32],
        &g_sk,
        humoco_proto::hash_pubkey_sha3(&r_sk.verifying_key().to_bytes()),
        None,
        Some(&creator_mig_sk),
        0,
    );
    let batch_req = serde_json::json!({
        "anchor_id": hex::encode(anchor_id),
        "bucket": hex::encode(bucket),
        "recipient_nonce": hex::encode([0xCD; 32]),
        "entries": [e0.to_wire_hex().unwrap()],
        "manifest": manifest,
        "genesis_ticket": ticket,
        "known_head_receipt": serde_json::Value::Null,
    });
    assert_eq!(
        client
            .post(format!("{base1}/sync.php?lock"))
            .json(&batch_req)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    tx1.send(()).expect("shutdown signal 1");
    h1.await.expect("join server 1");

    let mut cfg_off = base_hybrid_config(&admin_pk);
    cfg_off.server.db_path = shared_db_path;
    cfg_off.lock.enabled = false;
    cfg_off.normalize();
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    cfg_off.server.bind = addr2.to_string();
    cfg_off.server.public_base_url = format!("http://{}", addr2);
    let state2 = human_money_postbox::state::AppState::from_config(cfg_off).unwrap();
    let app2 = human_money_postbox::build_router(state2);
    let (tx2, rx2) = tokio::sync::oneshot::channel::<()>();
    let h2 = tokio::spawn(async move {
        axum::serve(
            listener2,
            app2.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = rx2.await;
        })
        .await
        .expect("disabled server cleanly exits");
    });

    let q_str = humoco_proto::format_quarter(quarter).unwrap();
    let file_s = hex::encode(humoco_proto::derive_slot_file_id(&e0.slot, &lock_pub));
    let static_resp = client
        .get(format!(
            "http://{addr2}/postbox_data/locks/{q_str}/{}/{file_s}.lock",
            hex::encode(bucket)
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        static_resp.status().as_u16(),
        200,
        "Existing static .lock blobs must stay readable (200) even when lock.enabled = false"
    );
    assert_eq!(static_resp.bytes().await.unwrap().len(), 701);

    tx2.send(()).expect("shutdown signal 2");
    h2.await.expect("join server 2");
}

fn install_revocation_for_test(
    srv: &TestServer,
    admin_sk: &SigningKey,
    admin_pk: &str,
    issued_at: u64,
    effective_at: u64,
    reason: &str,
) {
    let mut notice = human_money_postbox::crypto::RevocationNotice {
        drop_pub: admin_pk.to_string(),
        write_url: format!("{}/sync.php", srv.base_url),
        issued_at,
        effective_at,
        reason: Some(reason.to_string()),
        replacement: None,
        signature: String::new(),
    };
    let msg = human_money_postbox::crypto::canonical_revocation_message(&notice);
    notice.signature = hex::encode(admin_sk.sign(msg.as_bytes()).to_bytes());
    srv.state.db.set_revocation(Some(&notice)).unwrap();
}

async fn authorize_card_member_for_test(
    srv: &TestServer,
    admin_sk: &SigningKey,
    admin_pk: &str,
    friend_pk: &str,
) {
    let mem_body = serde_json::to_vec(&serde_json::json!({ "pubkeys": [friend_pk] })).unwrap();
    let ts = unix_now() as i64;
    let nonce = random_hex(16);
    let sig = hex::encode(
        admin_sk
            .sign(
                format_admin_put_members_message("card", ts, &nonce, &sha256_hex(&mem_body))
                    .as_bytes(),
            )
            .to_bytes(),
    );
    assert_eq!(
        srv.client
            .put(format!("{}/sync.php?members&channel=card", srv.base_url))
            .header("X-Drop-Pubkey", admin_pk)
            .header("X-Drop-Timestamp", ts.to_string())
            .header("X-Drop-Nonce", &nonce)
            .header("X-Drop-Signature", &sig)
            .body(mem_body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
}

#[tokio::test]
async fn test_draining_mode_sync_slots_work_until_effective_at_then_410() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (friend_sk, friend_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    authorize_card_member_for_test(&srv, &admin_sk, &admin_pk, &friend_pk).await;

    let now = unix_now();
    install_revocation_for_test(
        &srv,
        &admin_sk,
        &admin_pk,
        now,
        now + 3600,
        "Orderly sunset",
    );

    let card_body = b"draining-card-sync-ok".to_vec();
    let ts_p = unix_now() as i64;
    let nonce_p = random_hex(16);
    let put_msg = parse_member_message("PUT", "card", ts_p, &nonce_p, &sha256_hex(&card_body));
    assert_eq!(
        srv.client
            .put(format!("{}/sync.php", srv.base_url))
            .header("X-Drop-Pubkey", &friend_pk)
            .header("X-Channel", "card")
            .header("X-Drop-Timestamp", ts_p.to_string())
            .header("X-Drop-Nonce", &nonce_p)
            .header(
                "X-Drop-Signature",
                hex::encode(friend_sk.sign(put_msg.as_bytes()).to_bytes()),
            )
            .body(card_body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        srv.client
            .head(format!("{}/sync.php", srv.base_url))
            .header("X-Drop-Pubkey", &friend_pk)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let ts_d = unix_now() as i64;
    let nonce_d = random_hex(16);
    let del_msg = parse_member_message("DELETE", "card", ts_d, &nonce_d, &sha256_hex(b""));
    assert_eq!(
        srv.client
            .delete(format!("{}/sync.php", srv.base_url))
            .header("X-Drop-Pubkey", &friend_pk)
            .header("X-Channel", "card")
            .header("X-Drop-Timestamp", ts_d.to_string())
            .header("X-Drop-Nonce", &nonce_d)
            .header(
                "X-Drop-Signature",
                hex::encode(friend_sk.sign(del_msg.as_bytes()).to_bytes()),
            )
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    install_revocation_for_test(&srv, &admin_sk, &admin_pk, now + 1, now, "Closed");
    assert_eq!(
        srv.client
            .head(format!("{}/sync.php", srv.base_url))
            .header("X-Drop-Pubkey", &friend_pk)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        410
    );
    let ts_after = unix_now() as i64;
    let nonce_after = random_hex(16);
    let del_after =
        parse_member_message("DELETE", "card", ts_after, &nonce_after, &sha256_hex(b""));
    assert_eq!(
        srv.client
            .delete(format!("{}/sync.php", srv.base_url))
            .header("X-Drop-Pubkey", &friend_pk)
            .header("X-Channel", "card")
            .header("X-Drop-Timestamp", ts_after.to_string())
            .header("X-Drop-Nonce", &nonce_after)
            .header(
                "X-Drop-Signature",
                hex::encode(friend_sk.sign(del_after.as_bytes()).to_bytes()),
            )
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        410
    );
}

#[tokio::test]
async fn test_draining_mode_locks_allow_depth_ge1_and_block_new_vouchers() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 4;
    let s1 = TestServer::start(cfg).await;

    let (creator_root_sk, _) = gen_keypair();
    let q = humoco_proto::encode_quarter(2031, 4).unwrap();
    let now = unix_now();
    let man = humoco_proto::AnchorManifest {
        server: server_entry_for_test(&s1, &admin_sk),
        creator_root_pub: creator_root_sk.verifying_key().to_bytes(),
        issued_at_ms: now * 1000,
        retain_until_quarter: q,
    };
    let aid = man.anchor_id().unwrap();
    let lp1 = s1.state.db.lock_pubkey_bytes().unwrap();
    let b1 = humoco_proto::derive_bucket(&aid, &lp1);

    let (r0, _) = gen_keypair();
    let (bob, _) = gen_keypair();
    let root_a = sign_lock_entry_helper(
        aid,
        [0x31; 32],
        [0; 32],
        0,
        0,
        [0xc1; 32],
        &r0,
        humoco_proto::hash_pubkey_sha3(bob.verifying_key().as_bytes()),
        None,
        Some(&creator_root_sk),
        0,
    );
    let child_1a = sign_lock_entry_helper(
        aid,
        [0x32; 32],
        root_a.slot,
        0,
        1,
        [0xc2; 32],
        &bob,
        [0x77; 32],
        Some(root_a.entry_hash().unwrap()),
        None,
        0,
    );
    let root_b_new = sign_lock_entry_helper(
        aid,
        [0x33; 32],
        [0; 32],
        0,
        0,
        [0xc3; 32],
        &r0,
        [0x88; 32],
        None,
        Some(&creator_root_sk),
        0,
    );

    let tkt = issue_bound_ticket_for_test(&s1, aid, q, now, None);
    let (c0, _) = s1
        .state
        .db
        .process_lock_batch(
            &s1.state.config,
            human_money_postbox::locks::LockBatchRequest {
                anchor_id: aid,
                bucket: b1,
                recipient_nonce: [0x11; 32],
                entries: vec![root_a.to_wire_hex().unwrap()],
                manifest: Some(man),
                genesis_ticket: Some(tkt),
                known_head_receipt: None,
            },
            now,
        )
        .unwrap();
    assert_eq!(c0, 200);

    install_revocation_for_test(&s1, &admin_sk, &admin_pk, now, now + 3600, "Orderly sunset");

    // 1. Lock probe and existing bucket B2 chain [stored depth=0, new depth=1] succeed (200).
    assert_eq!(
        s1.client
            .post(format!("{}/sync.php?lock", s1.base_url))
            .json(&serde_json::json!({ "probe": true, "client_nonce": "22".repeat(32) }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let b2_resp = s1
        .client
        .post(format!("{}/sync.php?lock", s1.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(aid),
            "bucket": hex::encode(b1),
            "recipient_nonce": "33".repeat(32),
            "entries": [root_a.to_wire_hex().unwrap(), child_1a.to_wire_hex().unwrap()],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(b2_resp.status().as_u16(), 200);
    let b2_json: serde_json::Value = b2_resp.json().await.unwrap();
    assert_eq!(b2_json["status"], "ok");
    assert_eq!(b2_json["receipts"].as_array().unwrap().len(), 2);

    // 2. ?lock_ticket, new bucket, and new depth=0 in existing bucket return 422 server_draining.
    let tkt_resp = s1
        .client
        .post(format!("{}/sync.php?lock_ticket", s1.base_url))
        .json(&serde_json::json!({ "anchor_id": "44".repeat(32), "retain_until_quarter": q }))
        .send()
        .await
        .unwrap();
    assert_eq!(tkt_resp.status().as_u16(), 422);
    assert_eq!(
        tkt_resp.json::<serde_json::Value>().await.unwrap()["error"],
        "server_draining"
    );

    let new_aid = [0x99; 32];
    let new_bkt = humoco_proto::derive_bucket(&new_aid, &lp1);
    let new_bkt_resp = s1
        .client
        .post(format!("{}/sync.php?lock", s1.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(new_aid),
            "bucket": hex::encode(new_bkt),
            "recipient_nonce": "55".repeat(32),
            "entries": [root_a.to_wire_hex().unwrap()],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(new_bkt_resp.status().as_u16(), 422);
    assert_eq!(
        new_bkt_resp.json::<serde_json::Value>().await.unwrap()["error"],
        "server_draining"
    );

    let new_depth0_resp = s1
        .client
        .post(format!("{}/sync.php?lock", s1.base_url))
        .json(&serde_json::json!({
            "anchor_id": hex::encode(aid),
            "bucket": hex::encode(b1),
            "recipient_nonce": "66".repeat(32),
            "entries": [root_b_new.to_wire_hex().unwrap()],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(new_depth0_resp.status().as_u16(), 422);
    assert_eq!(
        new_depth0_resp.json::<serde_json::Value>().await.unwrap()["error"],
        "server_draining"
    );

    // 3. Past/present effective_at turns lock routes into hard 410 Gone.
    install_revocation_for_test(&s1, &admin_sk, &admin_pk, now + 1, now, "Closed");
    assert_eq!(
        s1.client
            .post(format!("{}/sync.php?lock", s1.base_url))
            .json(&serde_json::json!({ "probe": true, "client_nonce": "77".repeat(32) }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        410
    );
    assert_eq!(
        s1.client
            .post(format!("{}/sync.php?lock_ticket", s1.base_url))
            .json(&serde_json::json!({ "anchor_id": "44".repeat(32), "retain_until_quarter": q }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        410
    );
}

#[tokio::test]
async fn test_draining_and_revoked_block_public_registration_with_410() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.mode.enable_public_registration = true;
    cfg.mode.registration_gates = vec!["open".to_string(), "pow".to_string()];
    let srv = TestServer::start(cfg).await;
    let (_, user_pk) = gen_keypair();

    // Baseline: PoW challenge succeeds before draining.
    assert_eq!(
        srv.client
            .post(format!("{}/register/pow/challenge", srv.base_url))
            .json(&serde_json::json!({ "pubkey": &user_pk }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let now = unix_now();
    let mut notice = human_money_postbox::crypto::RevocationNotice {
        drop_pub: admin_pk.clone(),
        write_url: format!("{}/sync.php", srv.base_url),
        issued_at: now,
        effective_at: now + 7200,
        reason: Some("Sunset".to_string()),
        replacement: None,
        signature: String::new(),
    };
    let msg = human_money_postbox::crypto::canonical_revocation_message(&notice);
    notice.signature = hex::encode(admin_sk.sign(msg.as_bytes()).to_bytes());
    srv.state.db.set_revocation(Some(&notice)).unwrap();

    let pow_c = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": &user_pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(pow_c.status().as_u16(), 410);

    let open_r = srv
        .client
        .post(format!("{}/register/open", srv.base_url))
        .form(&[("pubkey", user_pk.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(open_r.status().as_u16(), 410);
}

#[tokio::test]
async fn test_admin_status_reports_exact_max_active_lock_quarter() {
    let (admin_sk, admin_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.allow_pow_tickets = true;
    cfg.lock.ticket_pow_bits = 4;
    cfg.lock.max_retention_quarter = humoco_proto::encode_quarter(2035, 4).unwrap();
    let srv = TestServer::start(cfg).await;

    let fetch_status = || async {
        let ts = unix_now() as i64;
        let nonce = random_hex(16);
        let msg = format_admin_status_message(ts, &nonce);
        let sig = hex::encode(admin_sk.sign(msg.as_bytes()).to_bytes());
        srv.client
            .get(format!("{}/sync.php?status", srv.base_url))
            .header("X-Drop-Pubkey", &admin_pk)
            .header("X-Drop-Timestamp", ts.to_string())
            .header("X-Drop-Nonce", &nonce)
            .header("X-Drop-Signature", &sig)
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    };

    let empty = fetch_status().await;
    assert!(empty.get("max_active_lock_quarter").is_none());

    let now = unix_now();
    let q_low = humoco_proto::encode_quarter(2028, 2).unwrap();
    let q_high = humoco_proto::encode_quarter(2030, 3).unwrap();
    for (idx, q) in [q_low, q_high].into_iter().enumerate() {
        let (cr_sk, _) = gen_keypair();
        let man = humoco_proto::AnchorManifest {
            server: server_entry_for_test(&srv, &admin_sk),
            creator_root_pub: cr_sk.verifying_key().to_bytes(),
            issued_at_ms: now * 1000,
            retain_until_quarter: q,
        };
        let aid = man.anchor_id().unwrap();
        let lp = srv.state.db.lock_pubkey_bytes().unwrap();
        let bkt = humoco_proto::derive_bucket(&aid, &lp);
        let (r0, _) = gen_keypair();
        let root = sign_lock_entry_helper(
            aid,
            [0xa0 + idx as u8; 32],
            [0; 32],
            0,
            0,
            [0xb0 + idx as u8; 32],
            &r0,
            [0x12; 32],
            None,
            Some(&cr_sk),
            0,
        );
        let tkt = issue_bound_ticket_for_test(&srv, aid, q, now + idx as u64, None);
        let (code, _) = srv
            .state
            .db
            .process_lock_batch(
                &srv.state.config,
                human_money_postbox::locks::LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt,
                    recipient_nonce: [0x20 + idx as u8; 32],
                    entries: vec![root.to_wire_hex().unwrap()],
                    manifest: Some(man),
                    genesis_ticket: Some(tkt),
                    known_head_receipt: None,
                },
                now,
            )
            .unwrap();
        assert_eq!(code, 200);
    }

    let filled = fetch_status().await;
    assert_eq!(filled["max_active_lock_quarter"], q_high);

    // Direct SyncDb::issue_genesis_ticket enforces draining/revoked inside write_txn (no HTTP bypass)
    let notice_drain = human_money_postbox::crypto::RevocationNotice {
        drop_pub: admin_pk.clone(),
        write_url: format!("{}/sync.php", srv.base_url),
        issued_at: now + 10,
        effective_at: now + 3600,
        reason: Some("draining".to_string()),
        replacement: None,
        signature: "00".repeat(64),
    };
    srv.state.db.set_revocation(Some(&notice_drain)).unwrap();
    let (cr_sk2, _) = gen_keypair();
    let man2 = humoco_proto::AnchorManifest {
        server: server_entry_for_test(&srv, &admin_sk),
        creator_root_pub: cr_sk2.verifying_key().to_bytes(),
        issued_at_ms: (now + 10) * 1000,
        retain_until_quarter: q_high,
    };
    let aid2 = man2.anchor_id().unwrap();
    let err_drain = srv
        .state
        .db
        .issue_genesis_ticket(
            &srv.state.config,
            human_money_postbox::locks::TicketCallerAuth::UnauthenticatedPow,
            human_money_postbox::locks::LockTicketRequest {
                anchor_id: aid2,
                retain_until_quarter: q_high,
                bound_root_slot: None,
                pow_nonce: None,
                pow_timestamp: None,
            },
            now + 20,
        )
        .unwrap_err();
    assert!(matches!(
        err_drain,
        human_money_postbox::db::DbError::ServerDraining
    ));

    let notice_rev = human_money_postbox::crypto::RevocationNotice {
        effective_at: now + 15,
        issued_at: now + 15,
        ..notice_drain
    };
    srv.state.db.set_revocation(Some(&notice_rev)).unwrap();
    let err_rev = srv
        .state
        .db
        .issue_genesis_ticket(
            &srv.state.config,
            human_money_postbox::locks::TicketCallerAuth::UnauthenticatedPow,
            human_money_postbox::locks::LockTicketRequest {
                anchor_id: aid2,
                retain_until_quarter: q_high,
                bound_root_slot: None,
                pow_nonce: None,
                pow_timestamp: None,
            },
            now + 20,
        )
        .unwrap_err();
    assert!(matches!(
        err_rev,
        human_money_postbox::db::DbError::Revoked(_)
    ));

    // Once past q_high + 30d purge boundary, admin_status returns max_active_lock_quarter: None
    let purge_after = humoco_proto::bucket_purge_after_secs(q_high).unwrap();
    let st_after = srv
        .state
        .db
        .admin_status(&srv.state.config, purge_after)
        .unwrap();
    assert_eq!(st_after.max_active_lock_quarter, None);
}

#[tokio::test]
async fn test_put_lock_delegate_rejects_future_issued_at() {
    let (admin_sk, admin_pk) = gen_keypair();
    let cfg = base_hybrid_config(&admin_pk);
    let srv = TestServer::start(cfg).await;
    let now = unix_now();
    let info = srv
        .state
        .db
        .get_lock_info_json(&srv.state.config, now)
        .unwrap();
    let lock_pub_hex = info["lock_pub"].as_str().unwrap().to_string();
    let lock_pub_bytes: [u8; 32] = hex::decode(&lock_pub_hex).unwrap().try_into().unwrap();
    let admin_pub_bytes: [u8; 32] = hex::decode(&admin_pk).unwrap().try_into().unwrap();

    let sign_del = |issued_at: u64| {
        let msg = humoco_proto::format_lock_delegate_message(
            &admin_pub_bytes,
            &lock_pub_bytes,
            &format!("{}/sync.php", srv.base_url),
            &format!("{}/data", srv.base_url),
            issued_at,
        );
        let sig = admin_sk.sign(msg.as_bytes()).to_bytes();
        human_money_postbox::locks::LockDelegation {
            admin_pub: admin_pub_bytes,
            lock_pub: lock_pub_bytes,
            write_url: format!("{}/sync.php", srv.base_url),
            read_url: format!("{}/data", srv.base_url),
            issued_at,
            sig,
        }
    };

    // Baseline at boundary now + 7200 succeeds
    let ok_del = sign_del(now + 7200);
    let saved = srv
        .state
        .db
        .set_lock_delegation(&srv.state.config, ok_del, now)
        .unwrap();
    assert_eq!(saved.issued_at, now + 7200);

    // Future skew now + 7201 fails closed with 400
    let bad_del = sign_del(now + 7201);
    let err = srv
        .state
        .db
        .set_lock_delegation(&srv.state.config, bad_del, now)
        .unwrap_err();
    match err {
        human_money_postbox::db::DbError::Http { status, message } => {
            assert_eq!(status, 400);
            assert!(
                message.contains("future"),
                "expected future-skew error message, got: {message}"
            );
        }
        other => panic!("expected Http 400, got: {other:?}"),
    }
}

#[tokio::test]
async fn test_relative_retention_horizon_and_free_user_daily_ticket_quota() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (free_sk, free_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.lock.max_retention_quarter = humoco_proto::encode_quarter(2039, 4).unwrap();
    cfg.lock.max_retention_quarters_ahead = 8;
    cfg.lock.free_tickets_per_day = 2;
    let srv = TestServer::start(cfg).await;
    let now = unix_now();

    assert_eq!(
        srv.client
            .post(format!("{}/register/open", srv.base_url))
            .form(&[("pubkey", free_pk.as_str())])
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        303
    );

    let effective_max = srv.state.config.lock.effective_max_retention_quarter(now);
    let info = srv
        .state
        .db
        .get_lock_info_json(&srv.state.config, now)
        .unwrap();
    assert_eq!(
        info["max_retention_quarter"].as_u64().unwrap(),
        effective_max as u64
    );

    // Horizon boundary: effective_max succeeds, effective_max + 1 fails 422
    assert_eq!(
        fetch_ticket_signed(&srv, &free_sk, [0x01; 32], effective_max)
            .await
            .0,
        200
    );
    assert_eq!(
        fetch_ticket_signed(&srv, &free_sk, [0x02; 32], effective_max + 1)
            .await
            .0,
        422
    );

    // 2nd distinct ticket on same day succeeds; 3rd fails 429 for free account
    assert_eq!(
        fetch_ticket_signed(&srv, &free_sk, [0x03; 32], effective_max)
            .await
            .0,
        200
    );
    let (st_429, body_429) = fetch_ticket_signed(&srv, &free_sk, [0x04; 32], effective_max).await;
    assert_eq!(st_429, 429);
    assert!(
        body_429["error"]
            .as_str()
            .unwrap_or("")
            .contains("Daily lock ticket quota exceeded"),
        "unexpected 429 body: {body_429}"
    );

    // Admin is unaffected by free_tickets_per_day
    for seed in 10u8..13 {
        assert_eq!(
            fetch_ticket_signed(&srv, &admin_sk, [seed; 32], effective_max)
                .await
                .0,
            200
        );
    }
}
