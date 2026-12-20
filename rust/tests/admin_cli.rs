mod common;

use std::fs;
use std::net::SocketAddr;

use ed25519_dalek::SigningKey;
use human_money_postbox::admin_cli::{
    activate_lock_remote, canonicalize_write_url, evaluate_delegation_health,
    generate_admin_keypair_to_file, normalize_url_for_compare, parse_admin_signing_key_hex,
    validate_read_url_for_write_url, DelegationHealth,
};
use human_money_postbox::build_router;
use human_money_postbox::config::Config;
use human_money_postbox::crypto::hash_admin_token;
use human_money_postbox::state::AppState;
use tempfile::TempDir;
use tokio::net::TcpListener;

async fn spawn_test_server(mut cfg: Config) -> (SocketAddr, AppState, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    cfg.server.public_base_url = format!("http://127.0.0.1:{}", addr.port());
    cfg.normalize();
    let mut state = AppState::from_config(cfg).expect("state");
    state.admin_login_ticket_min_age_secs = 0;
    let router = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, state, handle)
}

fn make_base_config(dir: &TempDir, admin_pubkey: String) -> Config {
    let mut cfg = Config::default();
    cfg.server.db_path = dir.path().join("postbox.redb");
    cfg.server.data_dir = "d-0123456789abcdef".to_string();
    cfg.server.admin_pubkey = admin_pubkey;
    cfg.mode.enable_admin_app = !cfg.server.admin_pubkey.is_empty();
    cfg.mode.enable_public_registration = true;
    cfg.lock.enabled = true;
    cfg.security.admin_token_hash = hash_admin_token("test-admin-pw").expect("hash");
    cfg
}

#[test]
fn admin_keygen_creates_0600_file_and_refuses_overwrite() {
    let dir = TempDir::new().expect("tempdir");
    let key_path = dir.path().join("admin.key");

    let (pk_hex, returned_sk) =
        generate_admin_keypair_to_file(Some(&key_path)).expect("keygen should succeed");
    assert!(
        returned_sk.is_none(),
        "secret key must not be returned when written to --out-key"
    );
    assert_eq!(pk_hex.len(), 64);

    let saved = fs::read_to_string(&key_path).expect("read key file");
    let sk = parse_admin_signing_key_hex(&saved).expect("parse saved sk");
    assert_eq!(hex::encode(sk.verifying_key().to_bytes()), pk_hex);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "secret key file must be chmod 0600");
    }

    let overwrite_err = generate_admin_keypair_to_file(Some(&key_path))
        .expect_err("must refuse to overwrite existing key file");
    assert!(
        overwrite_err.contains("Refusing to overwrite"),
        "unexpected overwrite error: {overwrite_err}"
    );
}

#[test]
fn canonicalize_write_url_enforces_https_except_loopback() {
    assert_eq!(
        canonicalize_write_url("https://sync.example.org").unwrap(),
        "https://sync.example.org/sync.php"
    );
    assert_eq!(
        canonicalize_write_url("https://sync.example.org:443/sync.php").unwrap(),
        "https://sync.example.org/sync.php"
    );
    assert_eq!(
        canonicalize_write_url("https://sync.example.org/sub/").unwrap(),
        "https://sync.example.org/sub/sync.php"
    );
    assert_eq!(
        canonicalize_write_url("https://sync.example.org/postbox/sync.php").unwrap(),
        "https://sync.example.org/postbox/sync.php"
    );
    assert_eq!(
        canonicalize_write_url("http://127.0.0.1:8080").unwrap(),
        "http://127.0.0.1:8080/sync.php"
    );
    assert_eq!(
        canonicalize_write_url("http://[::1]:8080").unwrap(),
        "http://[::1]:8080/sync.php"
    );
    let err = canonicalize_write_url("http://sync.example.org").unwrap_err();
    assert!(
        err.contains("only allowed for loopback"),
        "unexpected cleartext error: {err}"
    );
    let q_err = canonicalize_write_url("https://sync.example.org/sync.php?foo=1").unwrap_err();
    assert!(q_err.contains("query"), "unexpected query error: {q_err}");
    let f_err = canonicalize_write_url("https://sync.example.org/sync.php#frag").unwrap_err();
    assert!(
        f_err.contains("fragment"),
        "unexpected fragment error: {f_err}"
    );
    let u_err = canonicalize_write_url("https://user:pass@sync.example.org/sync.php").unwrap_err();
    assert!(
        u_err.contains("userinfo"),
        "unexpected userinfo error: {u_err}"
    );
    let p_err = canonicalize_write_url("https://sync.example.org:0/sync.php").unwrap_err();
    assert!(p_err.contains("Port 0"), "unexpected port 0 error: {p_err}");
}

#[test]
fn normalize_and_validate_read_url_enforce_public_https_and_case_sensitive_paths() {
    assert_eq!(
        normalize_url_for_compare("HTTPS://Sync.Example.ORG:443/Postbox/sync.php/"),
        "https://sync.example.org/Postbox/sync.php"
    );
    assert_ne!(
        normalize_url_for_compare("https://sync.example.org/Postbox/sync.php"),
        normalize_url_for_compare("https://sync.example.org/postbox/sync.php")
    );
    assert_eq!(
        validate_read_url_for_write_url(
            "https://sync.example.org/sync.php",
            "https://cdn.example.org/postbox_data/",
        )
        .unwrap(),
        "https://cdn.example.org/postbox_data"
    );
    assert_eq!(
        validate_read_url_for_write_url(
            "http://127.0.0.1:8080/sync.php",
            "http://127.0.0.1:8080/postbox_data",
        )
        .unwrap(),
        "http://127.0.0.1:8080/postbox_data"
    );
    let lb_err = validate_read_url_for_write_url(
        "https://sync.example.org/sync.php",
        "http://127.0.0.1:8080/postbox_data",
    )
    .unwrap_err();
    assert!(
        lb_err.contains("public_base_url"),
        "unexpected loopback read_url error: {lb_err}"
    );
    let q_err = validate_read_url_for_write_url(
        "https://sync.example.org/sync.php",
        "https://sync.example.org/postbox_data?x=1",
    )
    .unwrap_err();
    assert!(q_err.contains("query"), "unexpected query error: {q_err}");
    let f_err = validate_read_url_for_write_url(
        "https://sync.example.org/sync.php",
        "https://sync.example.org/postbox_data#top",
    )
    .unwrap_err();
    assert!(
        f_err.contains("fragment"),
        "unexpected fragment error: {f_err}"
    );
}

#[test]
fn evaluate_delegation_health_handles_ports_path_case_and_key_mismatch() {
    assert_eq!(
        evaluate_delegation_health(
            "aa",
            "bb",
            "https://sync.example.org:443/sync.php",
            "https://sync.example.org:443/postbox_data",
            Some((
                "AA",
                "BB",
                "https://sync.example.org/sync.php",
                "https://sync.example.org/postbox_data/"
            ))
        ),
        DelegationHealth::Ok
    );
    assert_eq!(
        evaluate_delegation_health(
            "cc",
            "bb",
            "https://sync.example.org/sync.php",
            "https://sync.example.org/postbox_data",
            Some((
                "aa",
                "bb",
                "https://sync.example.org/sync.php",
                "https://sync.example.org/postbox_data"
            ))
        ),
        DelegationHealth::KeyMismatch
    );
    assert_eq!(
        evaluate_delegation_health(
            "aa",
            "bb",
            "https://sync.example.org/Postbox/sync.php",
            "https://sync.example.org/Postbox/postbox_data",
            Some((
                "aa",
                "bb",
                "https://sync.example.org/postbox/sync.php",
                "https://sync.example.org/Postbox/postbox_data"
            ))
        ),
        DelegationHealth::UrlMismatch
    );
}

#[tokio::test]
async fn activate_lock_end_to_end_monotonic_and_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let admin_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let admin_pub = hex::encode(admin_sk.verifying_key().to_bytes());
    let wrong_sk = SigningKey::from_bytes(&[0x99u8; 32]);

    let cfg = make_base_config(&dir, admin_pub.clone());
    let (addr, state, handle) = spawn_test_server(cfg).await;
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    // Wrong key aborts BEFORE any PUT (delegation stays None)
    let wrong_err = activate_lock_remote(&base_url, &wrong_sk)
        .await
        .expect_err("wrong admin key must abort");
    assert!(
        wrong_err.contains("does not match server drop_pub"),
        "unexpected wrong key error: {wrong_err}"
    );
    assert!(
        state.db.get_lock_delegation().unwrap().is_none(),
        "delegation must remain None after wrong-key abort"
    );

    // Valid activation canonicalizes base URL -> /sync.php, uploads & verifies via ?info
    let (write_url, read_url, lock_pub, issued_1) = activate_lock_remote(&base_url, &admin_sk)
        .await
        .expect("activate_lock should succeed");
    assert_eq!(write_url, format!("{}/sync.php", base_url));
    assert_eq!(read_url, format!("{}/d-0123456789abcdef", base_url));
    let expected_lock_pub = state.db.lock_pubkey_hex().unwrap();
    assert_eq!(lock_pub, expected_lock_pub);
    assert!(issued_1 > 0);
    let stored_1 = state.db.get_lock_delegation().unwrap().expect("stored");
    assert_eq!(stored_1.issued_at, issued_1);
    assert_eq!(hex::encode(stored_1.admin_pub), admin_pub);
    assert_eq!(hex::encode(stored_1.lock_pub), expected_lock_pub);
    assert_eq!(stored_1.write_url, write_url);
    assert_eq!(stored_1.read_url, read_url);

    // Re-running succeeds with strictly increasing issued_at
    let (_, _, _, issued_2) = activate_lock_remote(&base_url, &admin_sk)
        .await
        .expect("second activate_lock should succeed");
    assert!(
        issued_2 > issued_1,
        "issued_at must strictly increase ({issued_2} <= {issued_1})"
    );
    handle.abort();
}

#[tokio::test]
async fn activate_lock_rejects_empty_server_admin_pubkey_with_guidance() {
    let dir = TempDir::new().expect("tempdir");
    let admin_sk = SigningKey::from_bytes(&[0x43u8; 32]);
    let cfg = make_base_config(&dir, String::new());
    let (addr, _state, handle) = spawn_test_server(cfg).await;
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let err = activate_lock_remote(&base_url, &admin_sk)
        .await
        .expect_err("empty server.admin_pubkey must fail clearly");
    assert!(
        err.contains("server.admin_pubkey is empty"),
        "unexpected empty admin_pubkey error: {err}"
    );
    assert!(
        err.contains(&hex::encode(admin_sk.verifying_key().to_bytes())),
        "error must include exact admin_pubkey to paste into config.toml: {err}"
    );
    handle.abort();
}

#[tokio::test]
async fn admin_ui_overview_shows_delegation_missing_and_delegated_badges() {
    let dir = TempDir::new().expect("tempdir");
    let admin_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let admin_pub = hex::encode(admin_sk.verifying_key().to_bytes());
    let cfg = make_base_config(&dir, admin_pub.clone());
    let (addr, _state, handle) = spawn_test_server(cfg).await;
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");

    let ticket = common::fetch_admin_login_ticket(&client, &format!("{}/admin", base_url)).await;

    let login_resp = client
        .post(format!("{}/admin/login", base_url))
        .form(&[("token", "test-admin-pw"), ("ticket", ticket.as_str())])
        .send()
        .await
        .expect("login");
    assert_eq!(login_resp.status().as_u16(), 303);
    let sess_cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("set-cookie")
        .to_str()
        .expect("cookie str")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();

    let html_missing = client
        .get(format!("{}/admin", base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .expect("dashboard missing")
        .text()
        .await
        .expect("text missing");
    assert!(
        html_missing.contains("Delegation missing"),
        "overview must warn when lock.delegation is missing"
    );
    assert!(
        html_missing.contains(&format!("activate-lock --url {}/sync.php", base_url)),
        "overview must display exact activate-lock command"
    );

    // Activate via real CLI helper and verify dashboard updates
    activate_lock_remote(&base_url, &admin_sk)
        .await
        .expect("activate_lock");

    let html_ok = client
        .get(format!("{}/admin", base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .expect("dashboard ok")
        .text()
        .await
        .expect("text ok");
    assert!(
        html_ok.contains(r#"<span class="badge ok">Delegated</span>"#),
        "overview must show Delegated badge once valid delegation matches URLs"
    );
    assert!(
        !html_ok.contains("Delegation missing"),
        "warning badge must disappear after valid delegation"
    );
    handle.abort();
}

#[tokio::test]
async fn activate_lock_rejects_http_redirect_without_following() {
    use axum::{response::Redirect, routing::get, Router};
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let router = Router::new().route(
        "/sync.php",
        get(|| async { Redirect::temporary("http://127.0.0.1:1/sync.php?info") }),
    );
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("redirect server");
    });
    let sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let err = activate_lock_remote(&format!("http://127.0.0.1:{}", addr.port()), &sk)
        .await
        .expect_err("redirect must fail closed");
    assert!(
        err.contains("HTTP 307"),
        "expected HTTP 307 failure without following redirect, got: {err}"
    );
    handle.abort();
}

#[tokio::test]
async fn admin_ui_overview_shows_key_mismatch_and_url_mismatch_badges() {
    use ed25519_dalek::Signer;
    use human_money_postbox::crypto::{format_lock_delegate_signature_message, unix_now};

    let dir = TempDir::new().expect("tempdir");
    let old_sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let new_sk = SigningKey::from_bytes(&[0x62u8; 32]);
    let old_pub = hex::encode(old_sk.verifying_key().to_bytes());
    let new_pub = hex::encode(new_sk.verifying_key().to_bytes());

    let cfg = make_base_config(&dir, new_pub.clone());
    let (addr, state, handle) = spawn_test_server(cfg.clone()).await;
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let lock_pub_hex = state.db.lock_pubkey_hex().unwrap();
    let lock_pub_bytes: [u8; 32] = hex::decode(&lock_pub_hex).unwrap().try_into().unwrap();
    let now = unix_now();

    // 1. Key mismatch (stored delegation signed by old admin_pub before rotation to new_pub)
    let mut old_cfg = state.config.as_ref().clone();
    old_cfg.server.admin_pubkey = old_pub.clone();
    let stale_write = format!("{}/sync.php", base_url);
    let stale_read = format!("{}/d-0123456789abcdef", base_url);
    let stale_msg = format_lock_delegate_signature_message(
        &old_pub,
        &lock_pub_hex,
        &stale_write,
        &stale_read,
        now,
    );
    let stale_del = human_money_postbox::locks::LockDelegation {
        admin_pub: old_sk.verifying_key().to_bytes(),
        lock_pub: lock_pub_bytes,
        write_url: stale_write,
        read_url: stale_read.clone(),
        issued_at: now,
        sig: old_sk.sign(stale_msg.as_bytes()).to_bytes(),
    };
    state
        .db
        .set_lock_delegation(&old_cfg, stale_del, now)
        .unwrap();

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let ticket = common::fetch_admin_login_ticket(&client, &format!("{}/admin", base_url)).await;
    let login_resp = client
        .post(format!("{}/admin/login", base_url))
        .form(&[("token", "test-admin-pw"), ("ticket", ticket.as_str())])
        .send()
        .await
        .expect("login");
    assert_eq!(login_resp.status().as_u16(), 303);
    let sess_cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("set-cookie")
        .to_str()
        .expect("cookie str")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();

    let html_key = client
        .get(format!("{}/admin", base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .expect("dashboard key mismatch")
        .text()
        .await
        .expect("text");
    assert!(
        html_key.contains("Delegation key mismatch"),
        "overview must warn on admin_pubkey/lock_pub mismatch (old={old_pub}, new={new_pub})"
    );

    // 2. URL mismatch (matching keys, stale write_url)
    let mismatch_write = "https://old.example.org/sync.php".to_string();
    let mismatch_msg = format_lock_delegate_signature_message(
        &new_pub,
        &lock_pub_hex,
        &mismatch_write,
        &stale_read,
        now + 1,
    );
    let url_mismatch_del = human_money_postbox::locks::LockDelegation {
        admin_pub: new_sk.verifying_key().to_bytes(),
        lock_pub: lock_pub_bytes,
        write_url: mismatch_write,
        read_url: stale_read,
        issued_at: now + 1,
        sig: new_sk.sign(mismatch_msg.as_bytes()).to_bytes(),
    };
    state
        .db
        .set_lock_delegation(state.config.as_ref(), url_mismatch_del, now + 1)
        .unwrap();

    let html_url = client
        .get(format!("{}/admin", base_url))
        .header(reqwest::header::COOKIE, &sess_cookie)
        .send()
        .await
        .expect("dashboard url mismatch")
        .text()
        .await
        .expect("text");
    assert!(
        html_url.contains("Delegation URL mismatch"),
        "overview must warn on delegation URL mismatch"
    );
    handle.abort();
}

#[test]
fn hash_token_stdin_hashes_without_cli_arg_and_rejects_empty() {
    use human_money_postbox::crypto::TokenVerifierCache;
    use std::io::Write;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_human-money-postbox");
    let secret = "S3cr3t-P@ss!\\with\"quotes&dollar$";

    let mut child = Command::new(bin)
        .args(["hash-token", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hash-token --stdin");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(format!("{secret}\n").as_bytes())
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait");
    assert!(
        out.status.success(),
        "hash-token --stdin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hash = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(
        hash.starts_with("$argon2id$"),
        "expected Argon2id hash, got: {hash}"
    );
    assert!(
        TokenVerifierCache::default().verify_token(&hash, secret),
        "generated hash must verify original secret"
    );

    let mut empty_child = Command::new(bin)
        .args(["hash-token", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn empty hash-token --stdin");
    empty_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"   \n")
        .expect("write empty stdin");
    let empty_out = empty_child.wait_with_output().expect("wait empty");
    assert!(!empty_out.status.success(), "empty stdin must fail");
    assert!(
        String::from_utf8_lossy(&empty_out.stderr).contains("Token cannot be empty"),
        "unexpected empty stderr: {}",
        String::from_utf8_lossy(&empty_out.stderr)
    );

    let conflict_out = Command::new(bin)
        .args(["hash-token", "--stdin", "--token", "abc"])
        .output()
        .expect("run conflict");
    assert!(!conflict_out.status.success());
    assert!(
        String::from_utf8_lossy(&conflict_out.stderr).contains("Cannot pass both"),
        "unexpected conflict stderr: {}",
        String::from_utf8_lossy(&conflict_out.stderr)
    );

    let eof_child = Command::new(bin)
        .args(["hash-token", "--stdin"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn eof hash-token --stdin");
    let eof_out = eof_child.wait_with_output().expect("wait eof");
    assert!(!eof_out.status.success(), "zero-byte EOF stdin must fail");
    assert!(
        String::from_utf8_lossy(&eof_out.stderr).contains("Token cannot be empty"),
        "unexpected EOF stderr: {}",
        String::from_utf8_lossy(&eof_out.stderr)
    );
}

#[test]
fn check_config_accepts_valid_and_rejects_invalid_toml() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_human-money-postbox");
    let dir = TempDir::new().expect("tempdir");

    let gen_out = Command::new(bin)
        .args(["generate-config", "--mode", "public"])
        .output()
        .expect("generate-config");
    assert!(
        gen_out.status.success(),
        "generate-config failed: {}",
        String::from_utf8_lossy(&gen_out.stderr)
    );
    let valid_path = dir.path().join("valid.toml");
    fs::write(&valid_path, &gen_out.stdout).expect("write valid config");

    let ok_out = Command::new(bin)
        .args(["check-config", "--config"])
        .arg(&valid_path)
        .output()
        .expect("check-config valid");
    assert!(
        ok_out.status.success(),
        "expected valid config OK, stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&ok_out.stdout).contains("Configuration OK"),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&ok_out.stdout)
    );

    let invalid_path = dir.path().join("invalid.toml");
    let broken =
        String::from_utf8_lossy(&gen_out.stdout).replace("https://sync.example.org", "not-a-url");
    fs::write(&invalid_path, broken.as_bytes()).expect("write invalid config");

    let bad_out = Command::new(bin)
        .args(["check-config", "--config"])
        .arg(&invalid_path)
        .output()
        .expect("check-config invalid");
    assert!(!bad_out.status.success(), "invalid config must fail");
    assert!(
        String::from_utf8_lossy(&bad_out.stderr).contains("Configuration error"),
        "unexpected invalid stderr: {}",
        String::from_utf8_lossy(&bad_out.stderr)
    );

    let missing_out = Command::new(bin)
        .args(["check-config", "--config"])
        .arg(dir.path().join("does-not-exist.toml"))
        .output()
        .expect("check-config missing");
    assert!(!missing_out.status.success(), "missing config must fail");
    assert!(
        String::from_utf8_lossy(&missing_out.stderr).contains("Configuration error"),
        "unexpected missing stderr: {}",
        String::from_utf8_lossy(&missing_out.stderr)
    );
}
