use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};
use url::Url;

use crate::crypto::unix_now;
use crate::release_keys::{
    ACTIVE_RELEASE_KEY_ID, ACTIVE_RELEASE_PUBKEY_HEX, BACKUP_RELEASE_KEY_ID,
    BACKUP_RELEASE_PUBKEY_HEX,
};
use crate::state::AppState;

pub const POSTBOX_MANIFEST_DOMAIN_PREFIX: &[u8] = b"HUMOCO-POSTBOX-RELEASE-MANIFEST-V1\n";
pub const DEFAULT_MANIFEST_URL: &str = "https://github.com/Human-Money-Project/human-money-postbox/releases/latest/download/postbox-release-manifest.json";
pub const FALLBACK_MANIFEST_URLS: &[&str] =
    &["https://manifest.menschlich-miteinander.org/postbox-release-manifest.json"];

pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 24 * 3600;
pub const MANUAL_CHECK_COOLDOWN_SECS: u64 = 60;
pub const UPDATE_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const UPDATE_USER_AGENT: &str = "humoco-postbox-update-check";
const MAX_REDIRECT_HOPS: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifestEnvelope {
    pub payload_b64: String,
    pub key_id: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseArtifactSpec {
    pub url: String,
    pub sha256: String,
    pub bytes: u64,
    pub filename: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DockerImageSpec {
    pub image: String,
    pub tag: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostboxReleasePayload {
    pub schema_version: u32,
    pub manifest_seq: u64,
    pub published_at: String,
    pub version: String,
    pub min_protocol_version: u32,
    pub security: bool,
    #[serde(default)]
    pub notes_i18n: BTreeMap<String, String>,
    pub release_url: String,
    #[serde(default)]
    pub artifacts: BTreeMap<String, ReleaseArtifactSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker: Option<DockerImageSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedReleaseSummary {
    pub version: String,
    pub manifest_seq: u64,
    pub published_at: String,
    pub security: bool,
    pub min_protocol_version: u32,
    #[serde(default)]
    pub notes_en: String,
    #[serde(default)]
    pub notes_de: String,
    pub release_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_digest: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseUpdateState {
    #[serde(default)]
    pub highest_manifest_seq: u64,
    #[serde(default)]
    pub last_checked_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_notified_security_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<VerifiedReleaseSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployMode {
    Docker,
    NativeManaged,
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    Disabled,
    SkippedInterval,
    CooldownActive { retry_after_secs: u64 },
    Updated { summary: VerifiedReleaseSummary },
    UpToDate { version: String },
    Failed { error: String },
}

pub fn detect_deploy_mode() -> DeployMode {
    if Path::new("/.dockerenv").exists()
        || std::env::var("HUMOCO_DEPLOY_MODE").ok().as_deref() == Some("docker")
    {
        DeployMode::Docker
    } else if Path::new("/usr/local/sbin/human-money-postbox-update").exists() {
        DeployMode::NativeManaged
    } else {
        DeployMode::Manual
    }
}

pub fn parse_semver(s: &str) -> Option<(u64, u64, u64, Option<String>)> {
    if s.is_empty() || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => {
            if p.is_empty() {
                return None;
            }
            for ident in p.split('.') {
                if ident.is_empty()
                    || !ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return None;
                }
            }
            (c, Some(p.to_string()))
        }
        None => (s, None),
    };
    let mut parts = core.split('.');
    let maj = parse_semver_num(parts.next()?)?;
    let min = parse_semver_num(parts.next()?)?;
    let pat = parse_semver_num(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((maj, min, pat, pre))
}

fn parse_semver_num(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u64>().ok()
}

pub fn compare_semver(a: &str, b: &str) -> Result<Ordering, String> {
    let (am, an, ap, apre) =
        parse_semver(a).ok_or_else(|| format!("Invalid SemVer version '{}'", a))?;
    let (bm, bn, bp, bpre) =
        parse_semver(b).ok_or_else(|| format!("Invalid SemVer version '{}'", b))?;
    match (am, an, ap).cmp(&(bm, bn, bp)) {
        Ordering::Equal => match (apre.as_deref(), bpre.as_deref()) {
            (None, None) => Ok(Ordering::Equal),
            (None, Some(_)) => Ok(Ordering::Greater),
            (Some(_), None) => Ok(Ordering::Less),
            (Some(pa), Some(pb)) => Ok(compare_prerelease(pa, pb)),
        },
        other => Ok(other),
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                if sa == sb {
                    continue;
                }
                let na = sa.parse::<u64>().ok();
                let nb = sb.parse::<u64>().ok();
                let ord = match (na, nb) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn is_safe_https_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() != raw.len()
        || !trimmed.starts_with("https://")
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    Url::parse(trimmed).is_ok_and(|u| {
        u.scheme() == "https" && u.has_host() && u.username().is_empty() && u.password().is_none()
    })
}

fn is_safe_filename(raw: &str) -> bool {
    if raw.is_empty() || raw == "." || raw == ".." || raw.contains("..") {
        return false;
    }
    !raw.chars()
        .any(|c| c == '/' || c == '\\' || c.is_control() || c == '\0')
}

fn is_lower_hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn validate_postbox_payload(payload: &PostboxReleasePayload) -> Result<(), String> {
    if payload.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported manifest schema_version {} (expected {})",
            payload.schema_version, MANIFEST_SCHEMA_VERSION
        ));
    }
    if payload.manifest_seq < 1 {
        return Err("Manifest manifest_seq must be >= 1".to_string());
    }
    if payload.published_at.trim().is_empty() {
        return Err("Manifest published_at is empty".to_string());
    }
    if parse_semver(&payload.version).is_none() {
        return Err(format!(
            "Manifest version '{}' is not valid SemVer",
            payload.version
        ));
    }
    if payload.min_protocol_version < 1 {
        return Err("Manifest min_protocol_version must be >= 1".to_string());
    }
    if !is_safe_https_url(&payload.release_url) {
        return Err("Manifest release_url must be a valid https:// URL".to_string());
    }
    for (key, spec) in &payload.artifacts {
        if !is_safe_https_url(&spec.url) {
            return Err(format!(
                "Artifact '{}' url must be a valid https:// URL",
                key
            ));
        }
        if !is_lower_hex_len(&spec.sha256, 64) {
            return Err(format!(
                "Artifact '{}' sha256 must be 64 lowercase hex characters",
                key
            ));
        }
        if spec.bytes == 0 {
            return Err(format!("Artifact '{}' bytes must be > 0", key));
        }
        if !is_safe_filename(&spec.filename) {
            return Err(format!(
                "Artifact '{}' filename '{}' is invalid",
                key, spec.filename
            ));
        }
    }
    if let Some(docker) = &payload.docker {
        if docker.image.trim().is_empty()
            || docker
                .image
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err("Docker image must be non-empty without whitespace".to_string());
        }
        if docker.tag.trim().is_empty()
            || docker
                .tag
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err("Docker tag must be non-empty without whitespace".to_string());
        }
        match docker.digest.strip_prefix("sha256:") {
            Some(hex_part) if is_lower_hex_len(hex_part, 64) => {}
            _ => {
                return Err(
                    "Docker digest must match sha256:<64 lowercase hex characters>".to_string(),
                );
            }
        }
    }
    Ok(())
}

pub fn verify_manifest_bytes(
    raw: &[u8],
    active_pub_hex: &str,
    backup_pub_hex: &str,
) -> Result<(String, PostboxReleasePayload), String> {
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "Manifest exceeds maximum allowed size ({} > {} bytes)",
            raw.len(),
            MAX_MANIFEST_BYTES
        ));
    }
    let env: ReleaseManifestEnvelope = serde_json::from_slice(raw)
        .map_err(|e| format!("Invalid manifest envelope JSON: {}", e))?;

    let pub_hex = if env.key_id == ACTIVE_RELEASE_KEY_ID {
        active_pub_hex
    } else if env.key_id == BACKUP_RELEASE_KEY_ID {
        backup_pub_hex
    } else {
        return Err(format!(
            "Unknown manifest key_id '{}' (expected '{}' or '{}')",
            env.key_id, ACTIVE_RELEASE_KEY_ID, BACKUP_RELEASE_KEY_ID
        ));
    };

    let pub_bytes =
        hex::decode(pub_hex.trim()).map_err(|_| "Invalid verifying public key hex".to_string())?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| "Verifying public key must be 32 bytes".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|_| "Invalid Ed25519 verifying public key".to_string())?;

    if env.sig.len() != 128 {
        return Err("Manifest signature must be 128 hex characters".to_string());
    }
    let sig_bytes =
        hex::decode(&env.sig).map_err(|_| "Manifest signature is not valid hex".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Manifest signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(env.payload_b64.trim())
        .map_err(|_| "Manifest payload_b64 is not valid base64".to_string())?;

    let mut signed = Vec::with_capacity(POSTBOX_MANIFEST_DOMAIN_PREFIX.len() + payload_bytes.len());
    signed.extend_from_slice(POSTBOX_MANIFEST_DOMAIN_PREFIX);
    signed.extend_from_slice(&payload_bytes);

    verifying_key
        .verify(&signed, &signature)
        .map_err(|_| "Ed25519 manifest signature verification failed".to_string())?;

    let payload: PostboxReleasePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("Invalid manifest payload JSON: {}", e))?;
    validate_postbox_payload(&payload)?;
    Ok((env.key_id, payload))
}

pub fn verify_local_file_against_artifact(
    file_path: &Path,
    spec: &ReleaseArtifactSpec,
) -> Result<(), String> {
    let mut file = File::open(file_path)
        .map_err(|e| format!("Failed to open '{}': {}", file_path.display(), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed to read '{}': {}", file_path.display(), e))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > spec.bytes {
            return Err(format!(
                "Artifact size mismatch: '{}' exceeds expected {} bytes",
                file_path.display(),
                spec.bytes
            ));
        }
        hasher.update(&buf[..n]);
    }
    if total != spec.bytes {
        return Err(format!(
            "Artifact size mismatch: got {} bytes, expected {} bytes",
            total, spec.bytes
        ));
    }
    let got_hex = hex::encode(hasher.finalize());
    if got_hex != spec.sha256 {
        return Err(format!(
            "Artifact SHA-256 mismatch: got {}, expected {}",
            got_hex, spec.sha256
        ));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if h == "localhost" {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    false
}

fn is_disallowed_redirect_ip(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = h.parse::<IpAddr>() else {
        return h.eq_ignore_ascii_case("localhost");
    };
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

pub fn check_redirect_allowed(
    target: &Url,
    hops: usize,
    allow_loopback_http: bool,
) -> Result<(), &'static str> {
    if hops >= MAX_REDIRECT_HOPS {
        return Err("too many redirects");
    }
    if !target.username().is_empty() || target.password().is_some() {
        return Err("redirect URL must not contain credentials");
    }
    let host = target.host_str().unwrap_or("");
    if host.is_empty() {
        return Err("redirect URL missing host");
    }
    match target.scheme() {
        "https" => {
            if !allow_loopback_http && is_disallowed_redirect_ip(host) {
                return Err("redirect to internal/loopback IP rejected");
            }
            Ok(())
        }
        "http" if allow_loopback_http && is_loopback_host(host) => Ok(()),
        _ => Err("non-HTTPS redirect rejected"),
    }
}

pub fn build_update_http_client(allow_loopback_http: bool) -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        let hops = attempt.previous().len();
        match check_redirect_allowed(attempt.url(), hops, allow_loopback_http) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(io::Error::other(reason)),
        }
    });
    reqwest::Client::builder()
        .timeout(UPDATE_HTTP_TIMEOUT)
        .user_agent(UPDATE_USER_AGENT)
        .redirect(policy)
        .build()
        .map_err(|e| format!("Failed to build update HTTP client: {}", e))
}

async fn fetch_manifest_bounded(
    client: &reqwest::Client,
    url: &str,
    allow_loopback_http: bool,
) -> Result<Vec<u8>, String> {
    let parsed = Url::parse(url).map_err(|_| format!("Invalid manifest URL '{}'", url))?;
    check_redirect_allowed(&parsed, 0, allow_loopback_http)
        .map_err(|reason| format!("Refusing manifest URL '{}': {}", url, reason))?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("HTTP request failed for {}: {}", url, e))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {} from {}", resp.status().as_u16(), url));
    }
    if let Some(len) = resp.content_length() {
        if len > MAX_MANIFEST_BYTES as u64 {
            return Err(format!(
                "Manifest Content-Length {} exceeds limit {} bytes",
                len, MAX_MANIFEST_BYTES
            ));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading manifest body from {}: {}", url, e))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
            return Err(format!(
                "Manifest body exceeds limit {} bytes",
                MAX_MANIFEST_BYTES
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn manifest_urls_from_env() -> (Vec<String>, bool) {
    if let Ok(raw) = std::env::var("HUMOCO_POSTBOX_MANIFEST_URL") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let allow_loopback = cfg!(test)
                || Url::parse(trimmed).ok().is_some_and(|u| {
                    u.scheme() == "http" && is_loopback_host(u.host_str().unwrap_or(""))
                });
            return (vec![trimmed.to_string()], allow_loopback);
        }
    }
    let mut urls = Vec::with_capacity(1 + FALLBACK_MANIFEST_URLS.len());
    urls.push(DEFAULT_MANIFEST_URL.to_string());
    for u in FALLBACK_MANIFEST_URLS {
        urls.push((*u).to_string());
    }
    (urls, false)
}

pub fn summarize_payload(payload: &PostboxReleasePayload) -> VerifiedReleaseSummary {
    VerifiedReleaseSummary {
        version: payload.version.clone(),
        manifest_seq: payload.manifest_seq,
        published_at: payload.published_at.clone(),
        security: payload.security,
        min_protocol_version: payload.min_protocol_version,
        notes_en: payload
            .notes_i18n
            .get("en")
            .cloned()
            .unwrap_or_else(|| format!("Human Money Postbox {}", payload.version)),
        notes_de: payload
            .notes_i18n
            .get("de")
            .cloned()
            .unwrap_or_else(|| format!("Human Money Postbox {}", payload.version)),
        release_url: payload.release_url.clone(),
        docker_digest: payload
            .docker
            .as_ref()
            .map(|d| format!("{}@{}", d.image, d.digest)),
    }
}

pub async fn run_update_check_pass(
    state: &AppState,
    now_secs: u64,
    force: bool,
) -> UpdateCheckOutcome {
    let (urls, allow_loopback) = manifest_urls_from_env();
    run_update_check_with_urls(
        state,
        now_secs,
        force,
        &urls,
        allow_loopback,
        ACTIVE_RELEASE_PUBKEY_HEX,
        BACKUP_RELEASE_PUBKEY_HEX,
    )
    .await
}

pub async fn run_update_check_with_urls(
    state: &AppState,
    now_secs: u64,
    force: bool,
    urls: &[String],
    allow_loopback_http: bool,
    active_pub_hex: &str,
    backup_pub_hex: &str,
) -> UpdateCheckOutcome {
    if !state.config.updates.enabled {
        return UpdateCheckOutcome::Disabled;
    }

    {
        let guard = state.update_state.read();
        if !force
            && guard.last_checked_at > 0
            && now_secs.saturating_sub(guard.last_checked_at) < UPDATE_CHECK_INTERVAL_SECS
        {
            return UpdateCheckOutcome::SkippedInterval;
        }
    }

    if force {
        let mut last_manual = state.last_manual_update_check.lock();
        if let Some(prev) = *last_manual {
            let elapsed = now_secs.saturating_sub(prev);
            if elapsed < MANUAL_CHECK_COOLDOWN_SECS {
                return UpdateCheckOutcome::CooldownActive {
                    retry_after_secs: MANUAL_CHECK_COOLDOWN_SECS - elapsed,
                };
            }
        }
        *last_manual = Some(now_secs);
    }

    let client = match build_update_http_client(allow_loopback_http) {
        Ok(c) => c,
        Err(e) => return UpdateCheckOutcome::Failed { error: e },
    };

    let current_highest = state.update_state.read().highest_manifest_seq;
    let mut best_payload: Option<PostboxReleasePayload> = None;
    let mut errors = Vec::new();

    for url in urls {
        match fetch_manifest_bounded(&client, url, allow_loopback_http).await {
            Ok(bytes) => match verify_manifest_bytes(&bytes, active_pub_hex, backup_pub_hex) {
                Ok((_key_id, payload)) => {
                    if payload.manifest_seq < current_highest {
                        errors.push(format!(
                            "{}: stale manifest_seq {} < {}",
                            url, payload.manifest_seq, current_highest
                        ));
                        continue;
                    }
                    best_payload = Some(payload);
                    break;
                }
                Err(e) => {
                    errors.push(format!("{}: {}", url, e));
                }
            },
            Err(e) => {
                errors.push(e);
            }
        }
    }

    let Some(payload) = best_payload else {
        let err_msg = errors.join("; ");
        warn!(error = %err_msg, "Postbox update check failed");
        let mut next = state.update_state.read().clone();
        next.last_checked_at = now_secs;
        next.last_error = Some(err_msg.clone());
        if let Err(e) = state.db.save_release_update_state(&next) {
            warn!(error = %e, "Failed to persist update check error state");
        }
        *state.update_state.write() = next;
        return UpdateCheckOutcome::Failed { error: err_msg };
    };

    let summary = summarize_payload(&payload);
    let current_version = env!("CARGO_PKG_VERSION");
    let is_newer = compare_semver(current_version, &payload.version) == Ok(Ordering::Less);

    let should_alert_security = {
        let guard = state.update_state.read();
        is_newer
            && payload.security
            && state.config.notifications.enabled
            && guard.last_notified_security_version.as_deref() != Some(payload.version.as_str())
    };

    let mut next = state.update_state.read().clone();
    next.highest_manifest_seq = next.highest_manifest_seq.max(payload.manifest_seq);
    next.last_checked_at = now_secs;
    next.last_error = None;
    next.latest = Some(summary.clone());

    if should_alert_security {
        let sent = crate::notifier::send_security_update_alert(
            state,
            &summary.version,
            &summary.notes_de,
            &summary.notes_en,
            &summary.release_url,
            now_secs,
        )
        .await;
        if sent {
            next.last_notified_security_version = Some(summary.version.clone());
        }
    }

    if let Err(e) = state.db.save_release_update_state(&next) {
        warn!(error = %e, "Failed to persist verified release update state");
    }
    *state.update_state.write() = next;

    if is_newer {
        info!(
            current = current_version,
            latest = %summary.version,
            security = summary.security,
            "Verified Postbox update available"
        );
        UpdateCheckOutcome::Updated { summary }
    } else {
        debug!(current = current_version, latest = %summary.version, "Postbox is up to date");
        UpdateCheckOutcome::UpToDate {
            version: current_version.to_string(),
        }
    }
}

fn sanitize_kv_value(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && *c != '\n' && *c != '\r')
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub fn run_verify_release_cli(
    manifest_path: PathBuf,
    arch: Option<String>,
    file_path: Option<PathBuf>,
    docker: bool,
    current_version: Option<String>,
    min_seq: u64,
    allow_same_version: bool,
    pubkey_override: Option<String>,
    backup_pubkey_override: Option<String>,
) -> i32 {
    let raw = match File::open(&manifest_path).and_then(|f| {
        let mut buf = Vec::new();
        f.take((MAX_MANIFEST_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        Ok(buf)
    }) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "Failed to read manifest '{}': {}",
                manifest_path.display(),
                e
            );
            return 1;
        }
    };
    let active_pub = pubkey_override
        .as_deref()
        .unwrap_or(ACTIVE_RELEASE_PUBKEY_HEX);
    let backup_pub = backup_pubkey_override
        .as_deref()
        .unwrap_or(BACKUP_RELEASE_PUBKEY_HEX);

    let (_key_id, payload) = match verify_manifest_bytes(&raw, active_pub, backup_pub) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Manifest verification failed: {}", e);
            return 1;
        }
    };

    if payload.manifest_seq < min_seq {
        eprintln!(
            "Manifest rollback rejected: manifest_seq {} < required min_seq {}",
            payload.manifest_seq, min_seq
        );
        return 1;
    }

    let cur = current_version
        .as_deref()
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let cmp = match compare_semver(&payload.version, cur) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Version comparison failed: {}", e);
            return 1;
        }
    };

    if cmp == Ordering::Less {
        eprintln!(
            "Downgrade rejected: manifest version {} < current version {}",
            payload.version, cur
        );
        return 1;
    }

    let status = if cmp == Ordering::Equal && !allow_same_version {
        "up_to_date"
    } else {
        "update_available"
    };

    if status == "up_to_date" {
        println!("STATUS=up_to_date");
        println!("VERSION={}", sanitize_kv_value(&payload.version));
        println!("MANIFEST_SEQ={}", payload.manifest_seq);
        println!("SECURITY={}", payload.security);
        println!("RELEASE_URL={}", sanitize_kv_value(&payload.release_url));
        return 0;
    }

    if let Some(arch_key) = arch {
        let Some(spec) = payload.artifacts.get(&arch_key) else {
            eprintln!("Manifest does not contain artifact for arch '{}'", arch_key);
            return 1;
        };
        if let Some(fp) = file_path {
            if let Err(e) = verify_local_file_against_artifact(&fp, spec) {
                eprintln!("{}", e);
                return 1;
            }
        }
        println!("ASSET_URL={}", sanitize_kv_value(&spec.url));
        println!("ASSET_SHA256={}", sanitize_kv_value(&spec.sha256));
        println!("ASSET_BYTES={}", spec.bytes);
        println!("ASSET_FILENAME={}", sanitize_kv_value(&spec.filename));
    }

    if docker {
        let Some(dk) = payload.docker.as_ref() else {
            eprintln!("Manifest does not contain a signed docker image digest");
            return 1;
        };
        println!(
            "DOCKER_IMAGE_DIGEST={}@{}",
            sanitize_kv_value(&dk.image),
            sanitize_kv_value(&dk.digest)
        );
        println!("DOCKER_TAG={}", sanitize_kv_value(&dk.tag));
    }

    println!("STATUS={}", status);
    println!("VERSION={}", sanitize_kv_value(&payload.version));
    println!("MANIFEST_SEQ={}", payload.manifest_seq);
    println!("SECURITY={}", payload.security);
    println!("RELEASE_URL={}", sanitize_kv_value(&payload.release_url));
    0
}

pub fn now_unix() -> u64 {
    unix_now()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sign_envelope(
        domain: &[u8],
        key_id: &str,
        sk: &SigningKey,
        payload: &PostboxReleasePayload,
    ) -> Vec<u8> {
        let payload_bytes = serde_json::to_vec(payload).unwrap();
        let mut msg = Vec::with_capacity(domain.len() + payload_bytes.len());
        msg.extend_from_slice(domain);
        msg.extend_from_slice(&payload_bytes);
        let sig = sk.sign(&msg);
        let env = ReleaseManifestEnvelope {
            payload_b64: base64::engine::general_purpose::STANDARD.encode(&payload_bytes),
            key_id: key_id.to_string(),
            sig: hex::encode(sig.to_bytes()),
        };
        serde_json::to_vec(&env).unwrap()
    }

    fn sample_payload(version: &str, seq: u64, security: bool) -> PostboxReleasePayload {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "linux-x86_64".to_string(),
            ReleaseArtifactSpec {
                url: format!(
                    "https://github.com/Human-Money-Project/human-money-postbox/releases/download/v{}/human-money-postbox-linux-x86_64",
                    version
                ),
                sha256: "ab".repeat(32),
                bytes: 1234,
                filename: "human-money-postbox-linux-x86_64".to_string(),
            },
        );
        let mut notes = BTreeMap::new();
        notes.insert("en".to_string(), format!("Release {}", version));
        notes.insert("de".to_string(), format!("Version {}", version));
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
                digest: format!("sha256:{}", "cd".repeat(32)),
            }),
        }
    }

    #[test]
    fn verify_manifest_accepts_active_and_backup_keys() {
        let active_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let backup_sk = SigningKey::from_bytes(&[0x22u8; 32]);
        let active_hex = hex::encode(active_sk.verifying_key().to_bytes());
        let backup_hex = hex::encode(backup_sk.verifying_key().to_bytes());

        let payload = sample_payload("0.4.12", 5, true);
        let raw_active = sign_envelope(
            POSTBOX_MANIFEST_DOMAIN_PREFIX,
            ACTIVE_RELEASE_KEY_ID,
            &active_sk,
            &payload,
        );
        let (kid, parsed) = verify_manifest_bytes(&raw_active, &active_hex, &backup_hex).unwrap();
        assert_eq!(kid, "release-v1");
        assert_eq!(parsed.version, "0.4.12");
        assert_eq!(parsed.manifest_seq, 5);
        assert!(parsed.security);

        let raw_backup = sign_envelope(
            POSTBOX_MANIFEST_DOMAIN_PREFIX,
            BACKUP_RELEASE_KEY_ID,
            &backup_sk,
            &payload,
        );
        let (kid2, _) = verify_manifest_bytes(&raw_backup, &active_hex, &backup_hex).unwrap();
        assert_eq!(kid2, "backup-v1");
    }

    #[test]
    fn verify_manifest_rejects_app_domain_prefix_tamper_and_unknown_key() {
        let active_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let backup_sk = SigningKey::from_bytes(&[0x22u8; 32]);
        let active_hex = hex::encode(active_sk.verifying_key().to_bytes());
        let backup_hex = hex::encode(backup_sk.verifying_key().to_bytes());
        let payload = sample_payload("0.4.12", 2, false);

        // App domain prefix replay must be rejected.
        let app_signed = sign_envelope(
            b"HUMOCO-RELEASE-MANIFEST-V1\n",
            ACTIVE_RELEASE_KEY_ID,
            &active_sk,
            &payload,
        );
        let err = verify_manifest_bytes(&app_signed, &active_hex, &backup_hex)
            .expect_err("app domain prefix must be rejected");
        assert_eq!(err, "Ed25519 manifest signature verification failed");

        // Unknown key_id rejected.
        let unknown = sign_envelope(
            POSTBOX_MANIFEST_DOMAIN_PREFIX,
            "rogue-v1",
            &active_sk,
            &payload,
        );
        let err = verify_manifest_bytes(&unknown, &active_hex, &backup_hex)
            .expect_err("unknown key_id must be rejected");
        assert!(
            err.contains("Unknown manifest key_id 'rogue-v1'"),
            "got: {err}"
        );

        // Tampered payload rejected.
        let valid = sign_envelope(
            POSTBOX_MANIFEST_DOMAIN_PREFIX,
            ACTIVE_RELEASE_KEY_ID,
            &active_sk,
            &payload,
        );
        let mut env: ReleaseManifestEnvelope = serde_json::from_slice(&valid).unwrap();
        let mut tampered_payload = payload.clone();
        tampered_payload.version = "9.9.9".to_string();
        env.payload_b64 = base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&tampered_payload).unwrap());
        let err =
            verify_manifest_bytes(&serde_json::to_vec(&env).unwrap(), &active_hex, &backup_hex)
                .expect_err("tampered payload must fail signature verification");
        assert_eq!(err, "Ed25519 manifest signature verification failed");
    }

    #[test]
    fn semver_ordering_and_validation() {
        assert_eq!(compare_semver("0.4.11", "0.4.12").unwrap(), Ordering::Less);
        assert_eq!(
            compare_semver("0.4.12", "0.4.11").unwrap(),
            Ordering::Greater
        );
        assert_eq!(compare_semver("0.4.11", "0.4.11").unwrap(), Ordering::Equal);
        assert_eq!(
            compare_semver("0.4.11-rc.1", "0.4.11").unwrap(),
            Ordering::Less
        );
        assert_eq!(
            compare_semver("0.4.11-rc.2", "0.4.11-rc.10").unwrap(),
            Ordering::Less
        );
        assert!(parse_semver("v0.4.11").is_none());
        assert!(parse_semver("01.2.3").is_none());
        assert!(parse_semver("0.4").is_none());
    }

    #[test]
    fn redirect_policy_enforces_https_max_hops_and_no_private_ips() {
        let gh_cdn = Url::parse("https://objects.githubusercontent.com/file").unwrap();
        assert_eq!(check_redirect_allowed(&gh_cdn, 0, false), Ok(()));
        assert_eq!(
            check_redirect_allowed(&gh_cdn, MAX_REDIRECT_HOPS, false),
            Err("too many redirects")
        );

        let downgrade = Url::parse("http://objects.githubusercontent.com/file").unwrap();
        assert_eq!(
            check_redirect_allowed(&downgrade, 1, false),
            Err("non-HTTPS redirect rejected")
        );

        let loopback_https = Url::parse("https://127.0.0.1/secret").unwrap();
        assert_eq!(
            check_redirect_allowed(&loopback_https, 1, false),
            Err("redirect to internal/loopback IP rejected")
        );
        let loopback_http = Url::parse("http://127.0.0.1:9999/m.json").unwrap();
        assert_eq!(check_redirect_allowed(&loopback_http, 1, true), Ok(()));
    }

    #[test]
    fn payload_validation_rejects_bad_docker_digest_and_traversal_filename() {
        let mut p = sample_payload("0.4.12", 1, false);
        p.docker.as_mut().unwrap().digest = "sha256:NOTHEX".to_string();
        let err = validate_postbox_payload(&p).expect_err("bad digest must fail");
        assert!(err.contains("Docker digest"), "got: {err}");

        let mut p2 = sample_payload("0.4.12", 1, false);
        p2.artifacts.get_mut("linux-x86_64").unwrap().filename = "../evil".to_string();
        let err = validate_postbox_payload(&p2).expect_err("path traversal filename must fail");
        assert!(err.contains("invalid"), "got: {err}");
    }

    #[test]
    fn verify_local_file_checks_size_and_sha256() {
        let dir = tempfile::TempDir::new().unwrap();
        let fp = dir.path().join("bin");
        let content = b"hello-postbox-binary";
        std::fs::write(&fp, content).unwrap();
        let sha = hex::encode(Sha256::digest(content));
        let spec = ReleaseArtifactSpec {
            url: "https://example.org/bin".to_string(),
            sha256: sha,
            bytes: content.len() as u64,
            filename: "bin".to_string(),
        };
        assert!(verify_local_file_against_artifact(&fp, &spec).is_ok());

        let mut bad_sha = spec.clone();
        bad_sha.sha256 = "00".repeat(32);
        let err =
            verify_local_file_against_artifact(&fp, &bad_sha).expect_err("sha mismatch must fail");
        assert!(err.contains("SHA-256 mismatch"), "got: {err}");

        let mut bad_size = spec;
        bad_size.bytes = content.len() as u64 - 1;
        let err = verify_local_file_against_artifact(&fp, &bad_size)
            .expect_err("size mismatch must fail");
        assert!(err.contains("size mismatch"), "got: {err}");
    }

    #[tokio::test]
    async fn fetch_manifest_rejects_non_https_initial_url() {
        let client = build_update_http_client(false).expect("client");
        let err = fetch_manifest_bounded(&client, "http://example.org/manifest.json", false)
            .await
            .expect_err("non-HTTPS initial URL must be rejected");
        assert!(err.contains("non-HTTPS"), "got: {err}");
    }
}
