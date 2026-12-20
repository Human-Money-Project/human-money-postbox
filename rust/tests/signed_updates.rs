use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::Router;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use human_money_postbox::build_router;
use human_money_postbox::config::Config;
use human_money_postbox::crypto::{create_admin_login_ticket, hash_admin_token, unix_now};
use human_money_postbox::state::AppState;
use human_money_postbox::update::{
    run_update_check_with_urls, DockerImageSpec, PostboxReleasePayload, ReleaseArtifactSpec,
    ReleaseManifestEnvelope, UpdateCheckOutcome, POSTBOX_MANIFEST_DOMAIN_PREFIX,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

fn sign_manifest_bytes(
    domain: &[u8],
    key_id: &str,
    sk: &SigningKey,
    payload: &PostboxReleasePayload,
) -> Vec<u8> {
    let payload_bytes = serde_json::to_vec(payload).expect("serialize payload");
    let mut signed = Vec::with_capacity(domain.len() + payload_bytes.len());
    signed.extend_from_slice(domain);
    signed.extend_from_slice(&payload_bytes);
    let sig = sk.sign(&signed);
    let env = ReleaseManifestEnvelope {
        payload_b64: base64::engine::general_purpose::STANDARD.encode(&payload_bytes),
        key_id: key_id.to_string(),
        sig: hex::encode(sig.to_bytes()),
    };
    serde_json::to_vec(&env).expect("serialize envelope")
}

fn sample_payload(
    version: &str,
    seq: u64,
    security: bool,
    bin_bytes: &[u8],
) -> PostboxReleasePayload {
    let sha = hex::encode(Sha256::digest(bin_bytes));
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        "linux-x86_64".to_string(),
        ReleaseArtifactSpec {
            url: format!(
                "https://github.com/Human-Money-Project/human-money-postbox/releases/download/v{}/human-money-postbox-linux-x86_64",
                version
            ),
            sha256: sha,
            bytes: bin_bytes.len() as u64,
            filename: "human-money-postbox-linux-x86_64".to_string(),
        },
    );
    let mut notes = BTreeMap::new();
    notes.insert("en".to_string(), format!("Critical fix in {}", version));
    notes.insert("de".to_string(), format!("Wichtiger Fix in {}", version));
    PostboxReleasePayload {
        schema_version: 1,
        manifest_seq: seq,
        published_at: "2026-12-20T09:00:00Z".to_string(),
        version: version.to_string(),
        min_protocol_version: 1,
        security,
        notes_i18n: notes,
        release_url: format!(
            "https://github.com/Human-Money-Project/human-money-postbox/releases/tag/v{}",
            version
        ),
        artifacts,
        docker: Some(DockerImageSpec {
            image: "ghcr.io/human-money-project/human-money-postbox".to_string(),
            tag: format!("v{}", version),
            digest: format!("sha256:{}", "ef".repeat(32)),
        }),
    }
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_human-money-postbox")
}

#[test]
fn cli_check_config_print_bind_maps_unspecified_addresses() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("config.toml");

    let mut cfg = Config::default();
    cfg.server.bind = "0.0.0.0:8123".to_string();
    cfg.server.db_path = dir.path().join("postbox.redb");
    cfg.mode.enable_admin_app = false;
    cfg.mode.enable_public_registration = true;
    cfg.security.admin_token_hash = hash_admin_token("pw").expect("hash");
    fs::write(&cfg_path, toml::to_string_pretty(&cfg).expect("toml")).expect("write");

    let out = Command::new(bin_path())
        .args(["check-config", "--print-bind", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run check-config");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "127.0.0.1:8123"
    );

    cfg.server.bind = "[::]:9123".to_string();
    fs::write(&cfg_path, toml::to_string_pretty(&cfg).expect("toml")).expect("write v6");
    let out6 = Command::new(bin_path())
        .args(["check-config", "--print-bind", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run check-config v6");
    assert!(
        out6.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out6.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out6.stdout).trim(), "[::1]:9123");
}

#[test]
fn cli_verify_release_validates_signature_file_docker_and_rejects_bad_inputs() {
    let dir = TempDir::new().expect("tempdir");
    let sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let dummy_bin = b"fake-postbox-binary-payload-v0.4.12";
    let bin_file = dir.path().join("candidate");
    fs::write(&bin_file, dummy_bin).expect("write dummy bin");

    let payload = sample_payload("0.4.12", 4, true, dummy_bin);
    let manifest = dir.path().join("manifest.json");
    fs::write(
        &manifest,
        sign_manifest_bytes(POSTBOX_MANIFEST_DOMAIN_PREFIX, "release-v1", &sk, &payload),
    )
    .expect("write manifest");

    // 1. Happy path with file + docker digest
    let out = Command::new(bin_path())
        .args(["verify-release", "--manifest"])
        .arg(&manifest)
        .args(["--arch", "linux-x86_64", "--file"])
        .arg(&bin_file)
        .args([
            "--docker",
            "--current-version",
            "0.4.11",
            "--min-seq",
            "4",
            "--pubkey",
            &pk_hex,
            "--backup-pubkey",
            &pk_hex,
        ])
        .output()
        .expect("verify-release");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("STATUS=update_available\n"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("VERSION=0.4.12\n"), "stdout: {stdout}");
    assert!(stdout.contains("SECURITY=true\n"), "stdout: {stdout}");
    assert!(
        stdout.contains(&format!(
            "DOCKER_IMAGE_DIGEST=ghcr.io/human-money-project/human-money-postbox@sha256:{}\n",
            "ef".repeat(32)
        )),
        "stdout: {stdout}"
    );

    // 2. Up-to-date returns exit 0 with STATUS=up_to_date
    let same_out = Command::new(bin_path())
        .args(["verify-release", "--manifest"])
        .arg(&manifest)
        .args([
            "--current-version",
            "0.4.12",
            "--pubkey",
            &pk_hex,
            "--backup-pubkey",
            &pk_hex,
        ])
        .output()
        .expect("verify-release up_to_date");
    assert!(same_out.status.success());
    assert!(String::from_utf8_lossy(&same_out.stdout).contains("STATUS=up_to_date\n"));

    // 3. Downgrade rejected
    let down_out = Command::new(bin_path())
        .args(["verify-release", "--manifest"])
        .arg(&manifest)
        .args([
            "--current-version",
            "0.5.0",
            "--pubkey",
            &pk_hex,
            "--backup-pubkey",
            &pk_hex,
        ])
        .output()
        .expect("verify-release downgrade");
    assert!(!down_out.status.success());
    assert!(String::from_utf8_lossy(&down_out.stderr).contains("Downgrade rejected"));

    // 4. manifest_seq rollback rejected
    let seq_out = Command::new(bin_path())
        .args(["verify-release", "--manifest"])
        .arg(&manifest)
        .args([
            "--current-version",
            "0.4.11",
            "--min-seq",
            "5",
            "--pubkey",
            &pk_hex,
            "--backup-pubkey",
            &pk_hex,
        ])
        .output()
        .expect("verify-release min-seq");
    assert!(!seq_out.status.success());
    assert!(String::from_utf8_lossy(&seq_out.stderr).contains("Manifest rollback rejected"));

    // 5. Tampered binary rejected
    let bad_bin = dir.path().join("bad_candidate");
    fs::write(&bad_bin, b"tampered-postbox-binary-payload-v99").expect("write bad bin");
    let bad_out = Command::new(bin_path())
        .args(["verify-release", "--manifest"])
        .arg(&manifest)
        .args(["--arch", "linux-x86_64", "--file"])
        .arg(&bad_bin)
        .args([
            "--current-version",
            "0.4.11",
            "--pubkey",
            &pk_hex,
            "--backup-pubkey",
            &pk_hex,
        ])
        .output()
        .expect("verify-release bad bin");
    assert!(!bad_out.status.success());
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("SHA-256 mismatch"));
}

#[tokio::test]
async fn update_check_enforces_stale_mirror_protection_and_security_alert_dedup() {
    let dir = TempDir::new().expect("tempdir");
    let sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());

    let m_new = sign_manifest_bytes(
        POSTBOX_MANIFEST_DOMAIN_PREFIX,
        "release-v1",
        &sk,
        &sample_payload("9.9.9", 10, true, b"bin-999"),
    );
    let m_stale = sign_manifest_bytes(
        POSTBOX_MANIFEST_DOMAIN_PREFIX,
        "release-v1",
        &sk,
        &sample_payload("9.9.8", 5, false, b"bin-998"),
    );

    let m_new_clone = m_new.clone();
    let m_stale_clone = m_stale.clone();
    let mock_router = Router::new()
        .route("/new.json", get(move || async move { m_new_clone.clone() }))
        .route(
            "/stale.json",
            get(move || async move { m_stale_clone.clone() }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        axum::serve(listener, mock_router)
            .await
            .expect("mock manifest server");
    });

    let mut cfg = Config::default();
    cfg.server.db_path = dir.path().join("postbox.redb");
    cfg.mode.enable_admin_app = false;
    cfg.mode.enable_public_registration = true;
    cfg.security.admin_token_hash = hash_admin_token("pw").expect("hash");
    cfg.updates.enabled = true;
    cfg.notifications.enabled = true;
    cfg.notifications.admin_email = "ops@example.org".to_string();
    cfg.email.enabled = true;
    cfg.email.transport = "log".to_string();
    let state = AppState::from_config(cfg).expect("state");

    let new_url = format!("http://127.0.0.1:{}/new.json", addr.port());
    let stale_url = format!("http://127.0.0.1:{}/stale.json", addr.port());

    let out1 = run_update_check_with_urls(
        &state,
        1_000,
        true,
        std::slice::from_ref(&new_url),
        true,
        &pk_hex,
        &pk_hex,
    )
    .await;
    match out1 {
        UpdateCheckOutcome::Updated { summary } => {
            assert_eq!(summary.version, "9.9.9");
            assert!(summary.security);
        }
        other => panic!("expected Updated, got {other:?}"),
    }
    assert_eq!(
        state
            .update_state
            .read()
            .last_notified_security_version
            .as_deref(),
        Some("9.9.9")
    );
    assert_eq!(state.update_state.read().highest_manifest_seq, 10);

    // Cooldown rejects rapid repeat forced check
    let cd = run_update_check_with_urls(
        &state,
        1_010,
        true,
        std::slice::from_ref(&new_url),
        true,
        &pk_hex,
        &pk_hex,
    )
    .await;
    match cd {
        UpdateCheckOutcome::CooldownActive { retry_after_secs } => assert_eq!(retry_after_secs, 50),
        other => panic!("expected CooldownActive, got {other:?}"),
    }

    // Stale mirror after cooldown must NOT overwrite latest or lower highest_manifest_seq
    let stale_res =
        run_update_check_with_urls(&state, 1_100, true, &[stale_url], true, &pk_hex, &pk_hex).await;
    match stale_res {
        UpdateCheckOutcome::Failed { error } => {
            assert!(error.contains("stale manifest_seq 5 < 10"), "got: {error}");
        }
        other => panic!("expected Failed on stale mirror, got {other:?}"),
    }
    assert_eq!(state.update_state.read().highest_manifest_seq, 10);
    assert_eq!(
        state
            .update_state
            .read()
            .latest
            .as_ref()
            .map(|l| l.version.as_str()),
        Some("9.9.9")
    );

    // Re-checking same security release does NOT send a duplicate alert
    let nstate_before = state.db.load_notification_state().expect("nstate before");
    let out2 =
        run_update_check_with_urls(&state, 1_200, true, &[new_url], true, &pk_hex, &pk_hex).await;
    assert!(matches!(out2, UpdateCheckOutcome::Updated { .. }));
    let nstate_after = state.db.load_notification_state().expect("nstate after");
    assert_eq!(nstate_before.last_sent_at, nstate_after.last_sent_at);

    handle.abort();
}

#[tokio::test]
async fn admin_overview_renders_cached_update_banner_and_enforces_csrf_on_check() {
    let dir = TempDir::new().expect("tempdir");
    let mut cfg = Config::default();
    cfg.server.db_path = dir.path().join("postbox.redb");
    cfg.server.public_base_url = "https://sync.example.org".to_string();
    cfg.mode.enable_admin_app = false;
    cfg.mode.enable_public_registration = true;
    cfg.mode.enable_admin_ui = true;
    cfg.security.admin_token_hash = hash_admin_token("secret-admin-pw").expect("hash");
    cfg.updates.enabled = true;
    let mut state = AppState::from_config(cfg).expect("state");
    state.admin_login_ticket_min_age_secs = 0;

    // Seed cached security update directly (no network I/O needed)
    {
        let mut guard = state.update_state.write();
        guard.highest_manifest_seq = 7;
        guard.last_checked_at = unix_now();
        guard.latest = Some(human_money_postbox::update::VerifiedReleaseSummary {
            version: "9.8.7".to_string(),
            manifest_seq: 7,
            published_at: "2026-12-20T09:00:00Z".to_string(),
            security: true,
            min_protocol_version: 1,
            notes_en: "Patches critical check".to_string(),
            notes_de: "Behebt kritischen Check".to_string(),
            release_url:
                "https://github.com/Human-Money-Project/human-money-postbox/releases/tag/v9.8.7"
                    .to_string(),
            docker_digest: None,
        });
    }

    let router = build_router(state.clone());

    // Log in to /admin
    let ticket = create_admin_login_ticket(state.db.pepper(), unix_now());
    let login_body = format!("token=secret-admin-pw&ticket={}", ticket);
    let login_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(login_body))
                .expect("login req"),
        )
        .await
        .expect("login resp");
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    let set_cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("set-cookie")
        .to_str()
        .expect("cookie str")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();

    // GET /admin must show cached security banner & Check for Updates button
    let page_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin")
                .header(header::COOKIE, &set_cookie)
                .body(Body::empty())
                .expect("get admin"),
        )
        .await
        .expect("admin page");
    assert_eq!(page_resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        page_resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(body.contains("Security Update Available: v9.8.7"));
    assert!(body.contains("Patches critical check"));
    assert!(body.contains("/admin/updates/check"));

    // GET /admin with Accept-Language: de must show German heading & notes_de
    let de_page_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin")
                .header(header::COOKIE, &set_cookie)
                .header(header::ACCEPT_LANGUAGE, "de-DE,de;q=0.9")
                .body(Body::empty())
                .expect("get admin de"),
        )
        .await
        .expect("admin page de");
    assert_eq!(de_page_resp.status(), StatusCode::OK);
    let de_body = String::from_utf8(
        de_page_resp
            .into_body()
            .collect()
            .await
            .expect("collect de")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8 de");
    assert!(de_body.contains("<html lang=\"de\">"));
    assert!(de_body.contains("Sicherheits-Update verfügbar: v9.8.7"));
    assert!(de_body.contains("Behebt kritischen Check"));
    assert!(!de_body.contains("Patches critical check"));

    // Invalid CSRF must redirect to expired without updating state
    let csrf_resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/updates/check")
                .header(header::COOKIE, &set_cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("csrf=wrong-token"))
                .expect("csrf req"),
        )
        .await
        .expect("csrf resp");
    assert_eq!(csrf_resp.status(), StatusCode::SEE_OTHER);
    let loc = csrf_resp
        .headers()
        .get(header::LOCATION)
        .expect("location")
        .to_str()
        .expect("loc str");
    assert!(loc.contains("e=expired"), "unexpected location: {loc}");
}
