mod common;

use std::collections::BTreeSet;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{base_hybrid_config, gen_keypair, sign_member_headers, TestServer};
use ed25519_dalek::{Signer, SigningKey};
use human_money_postbox::crypto::{
    format_admin_put_members_message, format_delete_account_message, parse_member_message,
    random_hex, sha256_hex, unix_now,
};
use sha2::{Digest, Sha256};

fn hash16_hex(raw: &[u8]) -> String {
    let digest = Sha256::digest(raw);
    hex::encode(&digest[..16])
}

fn build_post_box_entry(tag_seed: u8, ct_len: usize) -> (Vec<u8>, [u8; 16], String) {
    let mut entry = Vec::with_capacity(76 + ct_len);
    entry.extend_from_slice(&[0x11u8; 32]); // ephemeral_pk
    entry.extend_from_slice(&[0x22u8; 24]); // msg_nonce
    let tag_digest = Sha256::digest([b"tag-seed-".as_slice(), &[tag_seed]].concat());
    let mut tag16 = [0u8; 16];
    tag16.copy_from_slice(&tag_digest[..16]);
    entry.extend_from_slice(&tag16);
    entry.extend_from_slice(&(ct_len as u32).to_be_bytes());
    entry.resize(76 + ct_len, tag_seed);
    (entry, tag16, hex::encode(tag16))
}

fn sign_member_req(
    sk: &SigningKey,
    method: &str,
    target: &str,
    body: &[u8],
) -> Vec<(&'static str, String)> {
    let pk = hex::encode(sk.verifying_key().as_bytes());
    let ts = unix_now() as i64;
    let nonce = random_hex(16);
    let body_hash = sha256_hex(body);
    let msg = parse_member_message(method, target, ts, &nonce, &body_hash);
    let sig = hex::encode(sk.sign(msg.as_bytes()).to_bytes());
    vec![
        ("X-Drop-Pubkey", pk),
        ("X-Drop-Timestamp", ts.to_string()),
        ("X-Drop-Nonce", nonce),
        ("X-Drop-Signature", sig),
    ]
}

async fn authorize_post_members(srv: &TestServer, admin_sk: &SigningKey, members: &[&str]) {
    let admin_pk = hex::encode(admin_sk.verifying_key().as_bytes());
    let body = serde_json::json!({ "pubkeys": members }).to_string();
    let ts = unix_now() as i64;
    let nonce = random_hex(16);
    let msg = format_admin_put_members_message("post", ts, &nonce, &sha256_hex(body.as_bytes()));
    let sig = hex::encode(admin_sk.sign(msg.as_bytes()).to_bytes());
    let resp = srv
        .client
        .put(format!("{}/sync.php?members&channel=post", srv.base_url))
        .header("X-Drop-Pubkey", &admin_pk)
        .header("X-Drop-Timestamp", ts.to_string())
        .header("X-Drop-Nonce", &nonce)
        .header("X-Drop-Signature", &sig)
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

async fn put_post_acl(
    srv: &TestServer,
    owner_sk: &SigningKey,
    salt: &[u8; 16],
    ticket_hashes_hex: &[String],
    open_token_hashes_hex: &[String],
) -> reqwest::Response {
    let body = serde_json::json!({
        "salt_b64": URL_SAFE_NO_PAD.encode(salt),
        "ticket_hashes_hex": ticket_hashes_hex,
        "open_token_hashes_hex": open_token_hashes_hex,
    })
    .to_string();
    let mut req = srv
        .client
        .put(format!("{}/sync.php?post_acl", srv.base_url));
    for (k, v) in sign_member_req(owner_sk, "PUT", "post_acl", body.as_bytes()) {
        req = req.header(k, v);
    }
    req.body(body).send().await.unwrap()
}

async fn deposit_with_ticket(
    srv: &TestServer,
    slot_pk: &str,
    ticket_hdr: Option<&str>,
    entry: &[u8],
) -> reqwest::Response {
    let mut req = srv.client.post(format!(
        "{}/sync.php?post_deposit&slot={}",
        srv.base_url, slot_pk
    ));
    if let Some(t) = ticket_hdr {
        req = req.header("X-Post-Ticket", t);
    }
    req.body(entry.to_vec()).send().await.unwrap()
}

async fn get_post_inbox(
    srv: &TestServer,
    owner_sk: &SigningKey,
    if_none_match: Option<&str>,
) -> reqwest::Response {
    let mut req = srv
        .client
        .get(format!("{}/sync.php?post_inbox", srv.base_url));
    for (k, v) in sign_member_req(owner_sk, "GET", "post_inbox", b"") {
        req = req.header(k, v);
    }
    if let Some(etag) = if_none_match {
        req = req.header("If-None-Match", etag);
    }
    req.send().await.unwrap()
}

async fn ack_tags(srv: &TestServer, owner_sk: &SigningKey, tags: &[String]) -> reqwest::Response {
    let body = serde_json::json!({ "tags": tags }).to_string();
    let mut req = srv
        .client
        .post(format!("{}/sync.php?post_ack", srv.base_url));
    for (k, v) in sign_member_req(owner_sk, "POST", "post_ack", body.as_bytes()) {
        req = req.header(k, v);
    }
    req.body(body).send().await.unwrap()
}

fn parse_hmpost02_tags(bytes: &[u8]) -> Vec<[u8; 16]> {
    assert!(bytes.len() >= 10, "HMPOST02 header missing");
    assert_eq!(&bytes[..8], b"HMPOST02", "expected HMPOST02 magic");
    let count = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    let mut pos = 10usize;
    let mut tags = Vec::with_capacity(count);
    for _ in 0..count {
        assert!(pos + 76 <= bytes.len(), "truncated entry header");
        let mut tag16 = [0u8; 16];
        tag16.copy_from_slice(&bytes[pos + 56..pos + 72]);
        let ct_len = u32::from_be_bytes([
            bytes[pos + 72],
            bytes[pos + 73],
            bytes[pos + 74],
            bytes[pos + 75],
        ]) as usize;
        pos += 76 + ct_len;
        assert!(pos <= bytes.len(), "truncated entry ciphertext");
        tags.push(tag16);
    }
    assert_eq!(pos, bytes.len(), "trailing bytes in HMPOST02");
    tags
}

fn derive_test_ticket(peer_sk_seed: u8, salt: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([peer_sk_seed]);
    h.update(salt);
    h.finalize().into()
}

#[tokio::test]
async fn acl_rejects_wrong_ticket_missing_acl_and_raw_16b_hash_as_ticket_403() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let (entry, _, expected_tag) = build_post_box_entry(1, 4096);
    let salt = [0xA1u8; 16];
    let ticket_raw = derive_test_ticket(7, &salt);
    let stored_hash_hex = hash16_hex(&ticket_raw);

    // Missing ACL -> GET ?post_salt 404, POST ?post_deposit 403
    let salt_missing = srv
        .client
        .get(format!(
            "{}/sync.php?post_salt&slot={}",
            srv.base_url, owner_pk
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(salt_missing.status().as_u16(), 404);
    let dep_missing =
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(ticket_raw)), &entry).await;
    assert_eq!(dep_missing.status().as_u16(), 403);

    // Upload ACL containing SHA256(ticket_raw)[..16]
    let acl_resp = put_post_acl(
        &srv,
        &owner_sk,
        &salt,
        std::slice::from_ref(&stored_hash_hex),
        &[],
    )
    .await;
    assert_eq!(acl_resp.status().as_u16(), 200);

    // Missing header -> 403
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, None, &entry)
            .await
            .status()
            .as_u16(),
        403
    );

    // Wrong random ticket -> 403
    let wrong_ticket = [0x99u8; 32];
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(wrong_ticket)), &entry)
            .await
            .status()
            .as_u16(),
        403
    );

    // Adversarial: submitting the stored 16-byte ACL hash itself as X-Post-Ticket -> MUST be 403!
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&stored_hash_hex), &entry)
            .await
            .status()
            .as_u16(),
        403
    );
    let acl_hash_b64 = URL_SAFE_NO_PAD.encode(hex::decode(&stored_hash_hex).unwrap());
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&acl_hash_b64), &entry)
            .await
            .status()
            .as_u16(),
        403
    );

    // Positive control: actual 32-byte preimage ticket succeeds -> 200
    let ok_resp = deposit_with_ticket(
        &srv,
        &owner_pk,
        Some(&URL_SAFE_NO_PAD.encode(ticket_raw)),
        &entry,
    )
    .await;
    assert_eq!(ok_resp.status().as_u16(), 200);
    let json: serde_json::Value = ok_resp.json().await.unwrap();
    assert_eq!(json["tag"], expected_tag);
    assert_eq!(json["idempotent"], false);
}

#[tokio::test]
async fn salt_rotation_invalidates_old_ticket_and_refresh_succeeds() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt1 = [0x10u8; 16];
    let t1 = derive_test_ticket(3, &salt1);
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt1, &[hash16_hex(&t1)], &[])
            .await
            .status()
            .as_u16(),
        200
    );
    let (e1, _, _) = build_post_box_entry(10, 4096);
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t1)), &e1)
            .await
            .status()
            .as_u16(),
        200
    );

    // Rotate salt -> new ACL invalidates t1
    let salt2 = [0x20u8; 16];
    let t2 = derive_test_ticket(3, &salt2);
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt2, &[hash16_hex(&t2)], &[])
            .await
            .status()
            .as_u16(),
        200
    );

    let (e2, _, tag2) = build_post_box_entry(11, 4096);
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t1)), &e2)
            .await
            .status()
            .as_u16(),
        403
    );

    let salt_resp: serde_json::Value = srv
        .client
        .get(format!(
            "{}/sync.php?post_salt&slot={}",
            srv.base_url, owner_pk
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fetched_salt: [u8; 16] = URL_SAFE_NO_PAD
        .decode(salt_resp["salt_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(fetched_salt, salt2);

    let recomputed = derive_test_ticket(3, &fetched_salt);
    let ok = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(recomputed)), &e2).await;
    assert_eq!(ok.status().as_u16(), 200);
    assert_eq!(ok.json::<serde_json::Value>().await.unwrap()["tag"], tag2);
}

#[tokio::test]
async fn open_token_two_slot_rotation_is_deterministic() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt = [0x33u8; 16];
    let tok1 = [0xAAu8; 16];
    let tok2 = [0xBBu8; 16];
    assert_eq!(
        put_post_acl(
            &srv,
            &owner_sk,
            &salt,
            &[],
            &[hash16_hex(&tok1), hash16_hex(&tok2)],
        )
        .await
        .status()
        .as_u16(),
        200
    );

    let (e1, _, _) = build_post_box_entry(21, 4096);
    let (e2, _, _) = build_post_box_entry(22, 4096);
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&URL_SAFE_NO_PAD.encode(tok1)), &e1)
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&URL_SAFE_NO_PAD.encode(tok2)), &e2)
            .await
            .status()
            .as_u16(),
        200
    );

    // Drop tok1 from slot 1; keep only tok2
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt, &[], &[hash16_hex(&tok2)])
            .await
            .status()
            .as_u16(),
        200
    );
    let (e3, _, _) = build_post_box_entry(23, 4096);
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&URL_SAFE_NO_PAD.encode(tok1)), &e3)
            .await
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&URL_SAFE_NO_PAD.encode(tok2)), &e3)
            .await
            .status()
            .as_u16(),
        200
    );
}

#[tokio::test]
async fn personal_ticket_quota_enforces_16_entries_and_2mib_with_isolation() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt = [0x44u8; 16];
    let t_spam = derive_test_ticket(1, &salt);
    let t_other = derive_test_ticket(2, &salt);
    let t_big = derive_test_ticket(3, &salt);
    assert_eq!(
        put_post_acl(
            &srv,
            &owner_sk,
            &salt,
            &[
                hash16_hex(&t_spam),
                hash16_hex(&t_other),
                hash16_hex(&t_big)
            ],
            &[],
        )
        .await
        .status()
        .as_u16(),
        200
    );

    // 16 small entries (4096 + 76 = 4172 B each) hit 16-entry personal cap
    for i in 0u8..16 {
        let (e, _, _) = build_post_box_entry(i, 4096);
        assert_eq!(
            deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t_spam)), &e)
                .await
                .status()
                .as_u16(),
            200
        );
    }
    let (e17, _, _) = build_post_box_entry(17, 4096);
    let over_count = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t_spam)), &e17).await;
    assert_eq!(over_count.status().as_u16(), 507);
    let over_count_json = over_count.json::<serde_json::Value>().await.unwrap();
    assert_eq!(over_count_json["error"], "ticket_quota_exceeded");
    assert_eq!(over_count_json["reason"], "count");

    // Another personal ticket still succeeds immediately
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t_other)), &e17)
            .await
            .status()
            .as_u16(),
        200
    );

    // Byte quota (2 MiB = 2_097_152 B): 5th 524_202 tier (+76 header -> 524_278 * 5 > 2 MiB) -> 507 bytes
    for i in 0u8..4 {
        let (big, _, _) = build_post_box_entry(60 + i, 524_202);
        assert_eq!(
            deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t_big)), &big)
                .await
                .status()
                .as_u16(),
            200
        );
    }
    let (big5, _, _) = build_post_box_entry(64, 524_202);
    let over_bytes = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t_big)), &big5).await;
    assert_eq!(over_bytes.status().as_u16(), 507);
    let over_bytes_json = over_bytes.json::<serde_json::Value>().await.unwrap();
    assert_eq!(over_bytes_json["error"], "ticket_quota_exceeded");
    assert_eq!(over_bytes_json["reason"], "bytes");
}

#[tokio::test]
async fn open_token_quota_caps_at_3_per_ip_16_entries_and_1mib_leaving_contact_reserve() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.server.trusted_proxy_hops = 1;
    let srv = TestServer::start(cfg).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt = [0x55u8; 16];
    let tok1 = [0xC1u8; 16];
    let tok2 = [0xC2u8; 16];
    let contact = derive_test_ticket(9, &salt);
    assert_eq!(
        put_post_acl(
            &srv,
            &owner_sk,
            &salt,
            &[hash16_hex(&contact)],
            &[hash16_hex(&tok1), hash16_hex(&tok2)],
        )
        .await
        .status()
        .as_u16(),
        200
    );

    // 1. Single IP caps at 8 unacked open_token deposits -> 9th returns 429 open_token_ip_quota_exceeded with Retry-After: 15
    for i in 0u8..8 {
        let (e, _, _) = build_post_box_entry(30 + i, 4096);
        let resp = srv
            .client
            .post(format!(
                "{}/sync.php?post_deposit&slot={}",
                srv.base_url, owner_pk
            ))
            .header("X-Forwarded-For", "203.0.113.10")
            .header("X-Post-Ticket", hex::encode(tok1))
            .body(e)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }
    let (e_troll9, _, _) = build_post_box_entry(38, 4096);
    let troll9 = srv
        .client
        .post(format!(
            "{}/sync.php?post_deposit&slot={}",
            srv.base_url, owner_pk
        ))
        .header("X-Forwarded-For", "203.0.113.10")
        .header("X-Post-Ticket", hex::encode(tok2))
        .body(e_troll9)
        .send()
        .await
        .unwrap();
    assert_eq!(troll9.status().as_u16(), 429);
    assert_eq!(
        troll9
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("15")
    );
    let troll9_body = troll9.json::<serde_json::Value>().await.unwrap();
    assert_eq!(troll9_body["error"], "open_token_ip_quota_exceeded");
    assert_eq!(troll9_body["reason"], "count");

    // 2. Remaining 8 entries from distinct client IPs succeed up to 16 total -> 17th from fresh IP is 507
    for i in 0u8..8 {
        let tok = if i % 2 == 0 { &tok1 } else { &tok2 };
        let ip = format!("203.0.113.{}", 20 + (i / 3));
        let (e, _, _) = build_post_box_entry(40 + i, 4096);
        let resp = srv
            .client
            .post(format!(
                "{}/sync.php?post_deposit&slot={}",
                srv.base_url, owner_pk
            ))
            .header("X-Forwarded-For", ip)
            .header("X-Post-Ticket", hex::encode(tok))
            .body(e)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }
    let (e17, _, _) = build_post_box_entry(59, 4096);
    let r17 = srv
        .client
        .post(format!(
            "{}/sync.php?post_deposit&slot={}",
            srv.base_url, owner_pk
        ))
        .header("X-Forwarded-For", "203.0.113.99")
        .header("X-Post-Ticket", hex::encode(tok2))
        .body(e17)
        .send()
        .await
        .unwrap();
    assert_eq!(r17.status().as_u16(), 507);
    let r17_json = r17.json::<serde_json::Value>().await.unwrap();
    assert_eq!(r17_json["error"], "open_token_quota_exceeded");
    assert_eq!(r17_json["reason"], "count");

    // Contact still succeeds in reserved capacity
    let (ec, _, _) = build_post_box_entry(60, 262_144);
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(contact)), &ec)
            .await
            .status()
            .as_u16(),
        200
    );

    // Drain open-token entries, then hit 1 MiB combined cap across distinct IPs
    let inbox_raw = get_post_inbox(&srv, &owner_sk, None)
        .await
        .bytes()
        .await
        .unwrap();
    let tags: Vec<String> = parse_hmpost02_tags(&inbox_raw)
        .into_iter()
        .map(hex::encode)
        .collect();
    assert_eq!(
        ack_tags(&srv, &owner_sk, &tags).await.status().as_u16(),
        200
    );

    let (o1, _, _) = build_post_box_entry(61, 524_202);
    let (o2, _, _) = build_post_box_entry(62, 262_144);
    let (o3, _, _) = build_post_box_entry(63, 262_144);
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(tok1)), &o1)
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(tok2)), &o2)
            .await
            .status()
            .as_u16(),
        200
    );
    let over_1mib = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(tok2)), &o3).await;
    assert_eq!(over_1mib.status().as_u16(), 507);
    let over_1mib_json = over_1mib.json::<serde_json::Value>().await.unwrap();
    assert_eq!(over_1mib_json["error"], "open_token_quota_exceeded");
    assert_eq!(over_1mib_json["reason"], "bytes");
}

#[tokio::test]
async fn full_128_entry_inbox_space_low_and_profile_downsize() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt = [0x66u8; 16];
    let tok_open = [0xEEu8; 16];
    let mut tickets = Vec::new();
    let mut ticket_hashes = Vec::new();
    for seed in 1u8..=10 {
        let t = derive_test_ticket(seed, &salt);
        ticket_hashes.push(hash16_hex(&t));
        tickets.push(t);
    }
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt, &ticket_hashes, &[hash16_hex(&tok_open)])
            .await
            .status()
            .as_u16(),
        200
    );

    let mut expected_tags = Vec::new();
    // 95th entry (< 75% of 128) must NOT set space_low; 96th entry (== 75%) MUST set space_low: true on personal only
    for i in 0u8..128 {
        let t = &tickets[(i / 16) as usize];
        let (e, tag16, _) = build_post_box_entry(100 + i, 4096);
        let resp = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t)), &e).await;
        assert_eq!(resp.status().as_u16(), 200);
        let json = resp.json::<serde_json::Value>().await.unwrap();
        if i + 1 == 95 {
            assert!(
                json.get("space_low").is_none(),
                "95/128 (<75%) must not set space_low"
            );
        } else if i + 1 == 96 {
            assert_eq!(json["space_low"], serde_json::Value::Bool(true));
            // Verify open_token never exposes space_low even at >= 75%
            let (eo, _, _) = build_post_box_entry(250, 4096);
            let ro = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(tok_open)), &eo).await;
            assert_eq!(ro.status().as_u16(), 200);
            let jo = ro.json::<serde_json::Value>().await.unwrap();
            assert!(
                jo.get("space_low").is_none(),
                "open_token response must never leak space_low"
            );
            // Ack the open_token test entry immediately so personal loop fills cleanly to 128
            assert_eq!(
                ack_tags(&srv, &owner_sk, &[hex::encode(&eo[56..72])])
                    .await
                    .status()
                    .as_u16(),
                200
            );
        }
        expected_tags.push(tag16);
    }

    // 129th deposit on unused personal ticket MUST fail 507 inbox_full with reason: count
    let (e129, _, _) = build_post_box_entry(240, 4096);
    let full = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(tickets[9])), &e129).await;
    assert_eq!(full.status().as_u16(), 507);
    let full_json = full.json::<serde_json::Value>().await.unwrap();
    assert_eq!(full_json["error"], "inbox_full");
    assert_eq!(full_json["reason"], "count");

    // No FIFO eviction: exact 128 original tags remain intact and ack cleanly in 64-tag chunks
    let inbox_bytes = get_post_inbox(&srv, &owner_sk, None)
        .await
        .bytes()
        .await
        .unwrap();
    let got_tags = parse_hmpost02_tags(&inbox_bytes);
    assert_eq!(got_tags, expected_tags);
    let tag_hexes: Vec<String> = got_tags.into_iter().map(hex::encode).collect();
    for chunk in tag_hexes.chunks(64) {
        assert_eq!(
            ack_tags(&srv, &owner_sk, chunk).await.status().as_u16(),
            200
        );
    }
}

#[tokio::test]
async fn profile_config_downsize_allows_reading_and_acking_existing_entries() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    let admin_prof = cfg.mode.admin_app_profile.clone();
    cfg.profiles
        .get_mut(&admin_prof)
        .unwrap()
        .channels
        .get_mut("post")
        .unwrap()
        .max_user_count = Some(6);
    let srv = TestServer::start(cfg).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt = [0x67u8; 16];
    let t = derive_test_ticket(1, &salt);
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt, &[hash16_hex(&t)], &[])
            .await
            .status()
            .as_u16(),
        200
    );

    // 4 entries OK (4/6 < 75%), 5th sets space_low: true (5/6 >= 75%), 6th OK, 7th -> 507 inbox_full count
    let mut tags = Vec::new();
    for i in 0u8..6 {
        let (e, tag16, _) = build_post_box_entry(i, 4096);
        let resp = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t)), &e).await;
        assert_eq!(resp.status().as_u16(), 200);
        let json = resp.json::<serde_json::Value>().await.unwrap();
        if i + 1 == 4 {
            assert!(json.get("space_low").is_none());
        } else if i + 1 == 5 {
            assert_eq!(json["space_low"], serde_json::Value::Bool(true));
        }
        tags.push(hex::encode(tag16));
    }
    let (e7, _, _) = build_post_box_entry(7, 4096);
    let r7 = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t)), &e7).await;
    assert_eq!(r7.status().as_u16(), 507);
    let j7 = r7.json::<serde_json::Value>().await.unwrap();
    assert_eq!(j7["error"], "inbox_full");
    assert_eq!(j7["reason"], "count");

    // Reopen check against lowered limit via DB directly: all 6 remain readable & ackable
    let mut smaller_cfg = base_hybrid_config(&admin_pk);
    let smaller_admin_prof = smaller_cfg.mode.admin_app_profile.clone();
    smaller_cfg
        .profiles
        .get_mut(&smaller_admin_prof)
        .unwrap()
        .channels
        .get_mut("post")
        .unwrap()
        .max_user_count = Some(2);
    let now = human_money_postbox::crypto::unix_now();
    let (raw_inbox, _) = srv
        .state
        .db
        .get_post_inbox(&smaller_cfg, &owner_pk, now)
        .expect("reading inbox above lowered limit must succeed");
    assert_eq!(parse_hmpost02_tags(&raw_inbox).len(), 6);
    let ack_body = serde_json::to_vec(&serde_json::json!({ "tags": tags })).unwrap();
    assert_eq!(
        srv.state
            .db
            .ack_post_entries(&smaller_cfg, &owner_pk, &ack_body, now)
            .expect("acking inbox above lowered limit must succeed"),
        6
    );
}

#[tokio::test]
async fn concurrent_deposit_and_ack_never_loses_new_deposit() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let srv = std::sync::Arc::new(TestServer::start(base_hybrid_config(&admin_pk)).await);
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt = [0x77u8; 16];
    let mut ticket_hashes = Vec::new();
    let mut tickets = Vec::new();
    for seed in 1u8..=8 {
        let t = derive_test_ticket(seed, &salt);
        ticket_hashes.push(hash16_hex(&t));
        tickets.push(t);
    }
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt, &ticket_hashes, &[])
            .await
            .status()
            .as_u16(),
        200
    );

    let mut initial_tags = Vec::new();
    for i in 0u8..4 {
        let (e, _, tag_hex) = build_post_box_entry(i, 4096);
        assert_eq!(
            deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(tickets[0])), &e)
                .await
                .status()
                .as_u16(),
            200
        );
        initial_tags.push(tag_hex);
    }

    // Fire 12 concurrent deposits across distinct tickets interleaved with acks of the initial 4
    let mut new_tags = BTreeSet::new();
    let mut handles = Vec::new();
    for i in 0u8..12 {
        let s = srv.clone();
        let pk = owner_pk.clone();
        let t = tickets[1 + (i as usize / 4)];
        let (e, tag16, _) = build_post_box_entry(20 + i, 4096);
        new_tags.insert(tag16);
        handles.push(tokio::spawn(async move {
            let r = deposit_with_ticket(&s, &pk, Some(&hex::encode(t)), &e).await;
            assert_eq!(r.status().as_u16(), 200);
        }));
    }
    for chunk in initial_tags.chunks(2) {
        let s = srv.clone();
        let sk = SigningKey::from_bytes(&owner_sk.to_bytes());
        let ack_vec = chunk.to_vec();
        handles.push(tokio::spawn(async move {
            let r = ack_tags(&s, &sk, &ack_vec).await;
            assert_eq!(r.status().as_u16(), 200);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let inbox_bytes = get_post_inbox(&srv, &owner_sk, None)
        .await
        .bytes()
        .await
        .unwrap();
    let remaining: BTreeSet<[u8; 16]> = parse_hmpost02_tags(&inbox_bytes).into_iter().collect();
    assert_eq!(remaining, new_tags);
}

#[tokio::test]
async fn etag_304_idempotency_ttl_90d_and_legacy_rejection() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt = [0x88u8; 16];
    let t = derive_test_ticket(5, &salt);
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt, &[hash16_hex(&t)], &[])
            .await
            .status()
            .as_u16(),
        200
    );

    // 1. Legacy PUT & DELETE on X-Channel: post MUST return 400; static .post.bin is 404/403
    let ts = unix_now() as i64;
    let mut put_legacy = srv.client.put(format!("{}/sync.php", srv.base_url));
    for (k, v) in sign_member_headers(&owner_sk, "PUT", "post", "", ts, b"legacy") {
        put_legacy = put_legacy.header(k, v);
    }
    assert_eq!(
        put_legacy
            .body(b"legacy".to_vec())
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );

    let mut del_legacy = srv.client.delete(format!("{}/sync.php", srv.base_url));
    for (k, v) in sign_member_headers(&owner_sk, "DELETE", "post", "", ts, b"") {
        del_legacy = del_legacy.header(k, v);
    }
    assert_eq!(del_legacy.send().await.unwrap().status().as_u16(), 400);
    assert_eq!(
        srv.client
            .get(format!(
                "{}/postbox_data/{}.post.bin",
                srv.base_url, owner_pk
            ))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );

    // 2. Deposit & idempotent duplicate deposit
    let (e1, tag1, tag1_hex) = build_post_box_entry(1, 4096);
    let r1 = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t)), &e1).await;
    assert_eq!(r1.status().as_u16(), 200);
    assert_eq!(
        r1.json::<serde_json::Value>().await.unwrap()["idempotent"],
        false
    );

    let r2 = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t)), &e1).await;
    assert_eq!(r2.status().as_u16(), 200);
    assert_eq!(
        r2.json::<serde_json::Value>().await.unwrap()["idempotent"],
        true
    );

    // 3. GET ?post_inbox ETag & 304 Not Modified
    let pull1 = get_post_inbox(&srv, &owner_sk, None).await;
    assert_eq!(pull1.status().as_u16(), 200);
    let etag = pull1
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let body1 = pull1.bytes().await.unwrap();
    assert_eq!(parse_hmpost02_tags(&body1), vec![tag1]);

    let pull304 = get_post_inbox(&srv, &owner_sk, Some(&etag)).await;
    assert_eq!(pull304.status().as_u16(), 304);

    // 4. Ack once + zombie ack retry is idempotent (acked: 0)
    let ack1 = ack_tags(&srv, &owner_sk, std::slice::from_ref(&tag1_hex)).await;
    assert_eq!(ack1.status().as_u16(), 200);
    assert_eq!(ack1.json::<serde_json::Value>().await.unwrap()["acked"], 1);
    let ack2 = ack_tags(&srv, &owner_sk, &[tag1_hex]).await;
    assert_eq!(ack2.status().as_u16(), 200);
    assert_eq!(ack2.json::<serde_json::Value>().await.unwrap()["acked"], 0);

    // 5. 90-day TTL boundary via DB timestamps
    let t_base = unix_now();
    let (e_old, tag_old, _) = build_post_box_entry(2, 4096);
    let (e_fresh, tag_fresh, _) = build_post_box_entry(3, 4096);
    srv.state
        .db
        .deposit_post_entry(
            &srv.state.config,
            &owner_pk,
            Some(&hex::encode(t)),
            std::net::IpAddr::from([127, 0, 0, 1]),
            &e_old,
            t_base - 90 * 86_400,
        )
        .unwrap();
    srv.state
        .db
        .deposit_post_entry(
            &srv.state.config,
            &owner_pk,
            Some(&hex::encode(t)),
            std::net::IpAddr::from([127, 0, 0, 1]),
            &e_fresh,
            t_base - (90 * 86_400 - 1),
        )
        .unwrap();
    let (trimmed, _) = srv
        .state
        .db
        .get_post_inbox(&srv.state.config, &owner_pk, t_base)
        .unwrap();
    assert_eq!(parse_hmpost02_tags(&trimmed), vec![tag_fresh]);
    assert_ne!(tag_old, tag_fresh);

    srv.state
        .db
        .run_maintenance(&srv.state.config, t_base)
        .unwrap();
    let (after_maint, _) = srv
        .state
        .db
        .get_post_inbox(&srv.state.config, &owner_pk, t_base)
        .unwrap();
    assert_eq!(parse_hmpost02_tags(&after_maint), vec![tag_fresh]);

    // 6. DELETE ?account removes post ACL and inbox
    let nonce_del = random_hex(16);
    let msg_del = format_delete_account_message(ts, &nonce_del);
    let sig_del = hex::encode(owner_sk.sign(msg_del.as_bytes()).to_bytes());
    let del_acc = srv
        .client
        .delete(format!("{}/sync.php?account", srv.base_url))
        .header("X-Drop-Pubkey", &owner_pk)
        .header("X-Drop-Timestamp", ts.to_string())
        .header("X-Drop-Nonce", &nonce_del)
        .header("X-Drop-Signature", &sig_del)
        .send()
        .await
        .unwrap();
    assert_eq!(del_acc.status().as_u16(), 200);
    assert_eq!(
        srv.client
            .get(format!(
                "{}/sync.php?post_salt&slot={}",
                srv.base_url, owner_pk
            ))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
}

#[tokio::test]
async fn post_inbox_revocation_parity_blocks_writes_allows_drain_and_ack() {
    use ed25519_dalek::Signer as _;
    use human_money_postbox::crypto::{canonical_revocation_message, RevocationNotice};

    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt1 = [0x61u8; 16];
    let t1 = derive_test_ticket(11, &salt1);
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt1, &[hash16_hex(&t1)], &[])
            .await
            .status()
            .as_u16(),
        200
    );

    let (e1, tag1, tag1_hex) = build_post_box_entry(90, 4096);
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t1)), &e1)
            .await
            .status()
            .as_u16(),
        200
    );

    let now = unix_now();
    let mut notice = RevocationNotice {
        drop_pub: admin_pk.clone(),
        write_url: format!("{}/sync.php", srv.base_url),
        issued_at: now.saturating_sub(10),
        effective_at: now.saturating_sub(5),
        reason: Some("retired-for-post-parity-test".to_string()),
        replacement: None,
        signature: String::new(),
    };
    let canonical = canonical_revocation_message(&notice);
    notice.signature = hex::encode(admin_sk.sign(canonical.as_bytes()).to_bytes());
    srv.state.db.set_revocation(Some(&notice)).unwrap();

    // Writes MUST be rejected with 410 Gone + JSON revocation notice
    let salt2 = [0x62u8; 16];
    let t2 = derive_test_ticket(12, &salt2);
    let acl_revoked = put_post_acl(&srv, &owner_sk, &salt2, &[hash16_hex(&t2)], &[]).await;
    assert_eq!(acl_revoked.status().as_u16(), 410);
    let acl_json: serde_json::Value = acl_revoked.json().await.unwrap();
    assert_eq!(acl_json["revocation"]["drop_pub"], admin_pk);

    let (e2, _, _) = build_post_box_entry(91, 4096);
    let dep_revoked = deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t1)), &e2).await;
    assert_eq!(dep_revoked.status().as_u16(), 410);
    let dep_json: serde_json::Value = dep_revoked.json().await.unwrap();
    assert_eq!(dep_json["revocation"]["drop_pub"], admin_pk);

    let salt_revoked = srv
        .client
        .get(format!(
            "{}/sync.php?post_salt&slot={}",
            srv.base_url, owner_pk
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        salt_revoked.status().as_u16(),
        410,
        "GET ?post_salt must return 410 Gone during active revocation"
    );
    let salt_json: serde_json::Value = salt_revoked.json().await.unwrap();
    assert_eq!(salt_json["revocation"]["drop_pub"], admin_pk);

    // Reads & acknowledgements MUST still succeed during active revocation
    let pull = get_post_inbox(&srv, &owner_sk, None).await;
    assert_eq!(pull.status().as_u16(), 200);
    let body = pull.bytes().await.unwrap();
    assert_eq!(parse_hmpost02_tags(&body), vec![tag1]);

    let ack = ack_tags(&srv, &owner_sk, &[tag1_hex]).await;
    assert_eq!(ack.status().as_u16(), 200);
    assert_eq!(ack.json::<serde_json::Value>().await.unwrap()["acked"], 1);

    let pull_after = get_post_inbox(&srv, &owner_sk, None).await;
    assert_eq!(pull_after.status().as_u16(), 200);
    assert!(parse_hmpost02_tags(&pull_after.bytes().await.unwrap()).is_empty());
}

#[tokio::test]
async fn post_deposit_enforces_free_pool_quota_507() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (owner1_sk, owner1_pk) = gen_keypair();
    let (owner2_sk, owner2_pk) = gen_keypair();

    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.storage.max_total_storage_mb = 10;
    cfg.storage.max_free_pool_mb = 1; // 1_048_576 B shared across all free-tier users
    let srv = TestServer::start(cfg).await;

    let now = unix_now();
    for pk in [&owner1_pk, &owner2_pk] {
        srv.state
            .db
            .register_or_upgrade_user(&srv.state.config, pk, "free", None, None, "open", now)
            .unwrap();
    }

    let salt1 = [0x71u8; 16];
    let t1a = derive_test_ticket(1, &salt1);
    let t1b = derive_test_ticket(2, &salt1);
    let t1c = derive_test_ticket(3, &salt1);
    assert_eq!(
        put_post_acl(
            &srv,
            &owner1_sk,
            &salt1,
            &[hash16_hex(&t1a), hash16_hex(&t1b), hash16_hex(&t1c)],
            &[],
        )
        .await
        .status()
        .as_u16(),
        200
    );

    let salt2 = [0x72u8; 16];
    let t2a = derive_test_ticket(4, &salt2);
    assert_eq!(
        put_post_acl(&srv, &owner2_sk, &salt2, &[hash16_hex(&t2a)], &[])
            .await
            .status()
            .as_u16(),
        200
    );

    // 3 * 262_220 B = 786_660 B (< 1 MiB) -> succeeds
    for (i, ticket) in [t1a, t1b, t1c].into_iter().enumerate() {
        let (entry, _, _) = build_post_box_entry(100 + i as u8, 262_144);
        assert_eq!(
            deposit_with_ticket(&srv, &owner1_pk, Some(&hex::encode(ticket)), &entry)
                .await
                .status()
                .as_u16(),
            200
        );
    }

    // 4th 262_220 B deposit on another free user pushes pool to 1_048_880 B > 1_048_576 B -> 507
    let (overflow_entry, _, _) = build_post_box_entry(104, 262_144);
    let overflow =
        deposit_with_ticket(&srv, &owner2_pk, Some(&hex::encode(t2a)), &overflow_entry).await;
    assert_eq!(overflow.status().as_u16(), 507);
}

#[tokio::test]
async fn post_deposit_prunes_expired_entries_before_global_quota() {
    const POST_INBOX_TTL_SECS: u64 = 90 * 86_400;

    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.storage.max_total_storage_mb = 1; // 1_048_576 B tight global ceiling
    cfg.storage.max_free_pool_mb = 1;
    let srv = TestServer::start(cfg).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt = [0x81u8; 16];
    let t1 = derive_test_ticket(21, &salt);
    let t2 = derive_test_ticket(22, &salt);
    let t3 = derive_test_ticket(23, &salt);
    let t4 = derive_test_ticket(24, &salt);
    assert_eq!(
        put_post_acl(
            &srv,
            &owner_sk,
            &salt,
            &[
                hash16_hex(&t1),
                hash16_hex(&t2),
                hash16_hex(&t3),
                hash16_hex(&t4),
            ],
            &[],
        )
        .await
        .status()
        .as_u16(),
        200
    );

    let now = unix_now();
    let expired_ts = now.saturating_sub(POST_INBOX_TTL_SECS + 60);
    for (i, ticket) in [t1, t2, t3].into_iter().enumerate() {
        let (old_entry, _, _) = build_post_box_entry(110 + i as u8, 262_144);
        srv.state
            .db
            .deposit_post_entry(
                &srv.state.config,
                &owner_pk,
                Some(&hex::encode(ticket)),
                std::net::IpAddr::from([127, 0, 0, 1]),
                &old_entry,
                expired_ts,
            )
            .unwrap();
    }

    // Fresh 262_220 B HTTP deposit would exceed 1 MiB if expired entries weren't pruned & persisted first
    let (fresh_entry, fresh_tag, _) = build_post_box_entry(114, 262_144);
    let fresh_resp =
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(t4)), &fresh_entry).await;
    assert_eq!(fresh_resp.status().as_u16(), 200);

    let pull = get_post_inbox(&srv, &owner_sk, None).await;
    assert_eq!(pull.status().as_u16(), 200);
    assert_eq!(
        parse_hmpost02_tags(&pull.bytes().await.unwrap()),
        vec![fresh_tag]
    );
}

#[tokio::test]
async fn admin_members_summary_counts_post_acl_and_inbox_usage() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let before = srv.state.db.list_admin_members_summary().unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].pubkey, owner_pk);
    assert_eq!(before[0].used_bytes, 0);
    assert_eq!(before[0].slot_count, 0);

    let salt = [0x91u8; 16];
    let ticket = derive_test_ticket(31, &salt);
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt, &[hash16_hex(&ticket)], &[])
            .await
            .status()
            .as_u16(),
        200
    );
    let after_acl = srv.state.db.list_admin_members_summary().unwrap();
    let acl_only_bytes = after_acl[0].used_bytes;
    assert!(acl_only_bytes > 0);
    assert_eq!(after_acl[0].slot_count, 0);

    let (entry, tag, _) = build_post_box_entry(120, 4096);
    assert_eq!(
        deposit_with_ticket(&srv, &owner_pk, Some(&hex::encode(ticket)), &entry)
            .await
            .status()
            .as_u16(),
        200
    );

    let after_deposit = srv.state.db.list_admin_members_summary().unwrap();
    assert_eq!(after_deposit[0].slot_count, 1);
    assert!(after_deposit[0].used_bytes > acl_only_bytes + entry.len() as u64);

    assert_eq!(
        ack_tags(&srv, &owner_sk, &[hex::encode(tag)])
            .await
            .status()
            .as_u16(),
        200
    );

    let after_ack = srv.state.db.list_admin_members_summary().unwrap();
    assert_eq!(after_ack[0].slot_count, 0);
    assert_eq!(after_ack[0].used_bytes, acl_only_bytes);
}

#[tokio::test]
async fn admin_user_summaries_include_post_acl_and_inbox_usage() {
    let (_admin_sk, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let srv = TestServer::start(base_hybrid_config(&admin_pk)).await;
    let now = unix_now();

    srv.state
        .db
        .register_or_upgrade_user(&srv.state.config, &user_pk, "free", None, None, "open", now)
        .unwrap();

    let salt = [0x92u8; 16];
    let ticket = derive_test_ticket(32, &salt);
    assert_eq!(
        put_post_acl(&srv, &user_sk, &salt, &[hash16_hex(&ticket)], &[])
            .await
            .status()
            .as_u16(),
        200
    );

    let after_acl = srv
        .state
        .db
        .get_admin_user_summary(&srv.state.config, &user_pk, now)
        .unwrap()
        .unwrap();
    let acl_only_bytes = after_acl.used_bytes;
    assert!(
        acl_only_bytes > 0,
        "get_admin_user_summary must count POST_ACL bytes"
    );
    assert_eq!(after_acl.slot_count, 0);

    let (entry, _, _) = build_post_box_entry(121, 4096);
    assert_eq!(
        deposit_with_ticket(&srv, &user_pk, Some(&hex::encode(ticket)), &entry)
            .await
            .status()
            .as_u16(),
        200
    );

    let listed = srv
        .state
        .db
        .list_admin_users(&srv.state.config, now)
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].pubkey, user_pk);
    assert_eq!(
        listed[0].slot_count, 1,
        "list_admin_users must count active POST_INBOXES"
    );
    assert!(
        listed[0].used_bytes > acl_only_bytes + entry.len() as u64,
        "list_admin_users must include POST_ACL + POST_INBOXES bytes"
    );

    let single = srv
        .state
        .db
        .get_admin_user_summary(&srv.state.config, &user_pk, now)
        .unwrap()
        .unwrap();
    assert_eq!(single.slot_count, listed[0].slot_count);
    assert_eq!(single.used_bytes, listed[0].used_bytes);
}

#[tokio::test]
async fn post_inbox_honors_configured_ttl_days() {
    let (admin_sk, admin_pk) = gen_keypair();
    let (owner_sk, owner_pk) = gen_keypair();
    let mut cfg = base_hybrid_config(&admin_pk);
    cfg.profiles
        .get_mut("friends")
        .unwrap()
        .channels
        .get_mut("post")
        .unwrap()
        .ttl_days = 1;
    let srv = TestServer::start(cfg).await;
    authorize_post_members(&srv, &admin_sk, &[&owner_pk]).await;

    let salt = [0x93u8; 16];
    let ticket = derive_test_ticket(33, &salt);
    assert_eq!(
        put_post_acl(&srv, &owner_sk, &salt, &[hash16_hex(&ticket)], &[])
            .await
            .status()
            .as_u16(),
        200
    );

    let (entry, tag, _) = build_post_box_entry(122, 4096);
    let ticket_hex = hex::encode(ticket);
    let t0 = unix_now();
    let client_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    srv.state
        .db
        .deposit_post_entry(
            &srv.state.config,
            &owner_pk,
            Some(&ticket_hex),
            client_ip,
            &entry,
            t0,
        )
        .unwrap();

    // At +12h (< 1 day), message must still be returned.
    let (hmpost_live, _) = srv
        .state
        .db
        .get_post_inbox(&srv.state.config, &owner_pk, t0 + 12 * 3600)
        .unwrap();
    assert_eq!(parse_hmpost02_tags(&hmpost_live), vec![tag]);

    // At +2 days (>= 1 day configured ttl_days, well below 90d), message must be expired.
    let (hmpost_expired, _) = srv
        .state
        .db
        .get_post_inbox(&srv.state.config, &owner_pk, t0 + 2 * 86_400)
        .unwrap();
    assert!(
        parse_hmpost02_tags(&hmpost_expired).is_empty(),
        "get_post_inbox must honor configured post.ttl_days=1 instead of hardcoded 90 days"
    );
}
