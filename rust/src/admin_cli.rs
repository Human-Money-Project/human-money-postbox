use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use reqwest::redirect::Policy;
use serde::Deserialize;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::crypto::{
    format_admin_put_lock_delegate_message, format_lock_delegate_signature_message,
    is_valid_lock_delegation_url, random_hex, sha256_hex, unix_now, verify_ed25519_hex,
};
use crate::locks::LockDelegation;

#[derive(Debug, Deserialize)]
struct SyncInfoResponse {
    #[serde(default)]
    drop_pub: String,
    #[serde(default)]
    read_url: String,
    #[serde(default)]
    lock: Option<SyncInfoLockSection>,
}

#[derive(Debug, Deserialize)]
struct SyncInfoLockSection {
    lock_pub: String,
    #[serde(default)]
    delegation: Option<LockDelegation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationHealth {
    AdminPubkeyMissing,
    Missing,
    KeyMismatch,
    UrlMismatch,
    Ok,
}

fn is_loopback_host(host: Host<&str>) -> bool {
    matches!(host, Host::Domain(d) if d.eq_ignore_ascii_case("localhost"))
        || matches!(host, Host::Ipv4(ip) if ip.is_loopback())
        || matches!(host, Host::Ipv6(ip) if ip.is_loopback())
}

/// Normalizes a URL for delegation comparison: lowercases scheme & host, strips default
/// ports (`:80` / `:443`), trims trailing `/`, and preserves path case.
pub fn normalize_url_for_compare(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(parsed) = Url::parse(trimmed) {
        if let Some(host_str) = parsed.host_str() {
            let scheme = parsed.scheme();
            let authority = match (scheme, parsed.port()) {
                ("https", Some(443)) | ("http", Some(80)) | (_, None) => {
                    host_str.to_ascii_lowercase()
                }
                (_, Some(p)) => format!("{}:{}", host_str.to_ascii_lowercase(), p),
            };
            let path = parsed.path().trim_end_matches('/');
            let mut out = format!("{}://{}{}", scheme, authority, path);
            if let Some(q) = parsed.query() {
                out.push('?');
                out.push_str(q);
            }
            if let Some(f) = parsed.fragment() {
                out.push('#');
                out.push_str(f);
            }
            return out;
        }
    }
    trimmed.trim_end_matches('/').to_string()
}

/// Evaluates whether the server's lock delegation matches the current operator key,
/// lock key, and configured URLs. Shared between startup log checks and `/admin`.
pub fn evaluate_delegation_health(
    admin_pubkey: &str,
    current_lock_pub: &str,
    expected_write_url: &str,
    expected_read_url: &str,
    delegation: Option<(&str, &str, &str, &str)>,
) -> DelegationHealth {
    if admin_pubkey.trim().is_empty() {
        return DelegationHealth::AdminPubkeyMissing;
    }
    let Some((del_admin_pub, del_lock_pub, del_write_url, del_read_url)) = delegation else {
        return DelegationHealth::Missing;
    };
    if !del_admin_pub.eq_ignore_ascii_case(admin_pubkey.trim())
        || (!current_lock_pub.trim().is_empty()
            && !del_lock_pub.eq_ignore_ascii_case(current_lock_pub.trim()))
    {
        return DelegationHealth::KeyMismatch;
    }
    if normalize_url_for_compare(del_write_url) != normalize_url_for_compare(expected_write_url)
        || normalize_url_for_compare(del_read_url) != normalize_url_for_compare(expected_read_url)
    {
        return DelegationHealth::UrlMismatch;
    }
    DelegationHealth::Ok
}

/// Validates a server-returned `read_url` relative to the target `write_url`.
/// Rejects userinfo, query, fragment, port 0, and loopback/HTTP `read_url`s for public HTTPS servers.
pub fn validate_read_url_for_write_url(write_url: &str, read_url: &str) -> Result<String, String> {
    let trimmed = read_url.trim();
    if !is_valid_lock_delegation_url(trimmed) {
        return Err(format!("Server returned invalid read_url '{}'", trimmed));
    }
    let write_parsed = Url::parse(write_url)
        .map_err(|e| format!("Invalid canonical write_url '{}': {}", write_url, e))?;
    let read_parsed = Url::parse(trimmed)
        .map_err(|e| format!("Server returned invalid read_url '{}': {}", trimmed, e))?;
    if !read_parsed.username().is_empty() || read_parsed.password().is_some() {
        return Err(format!(
            "Server returned read_url with userinfo credentials: '{}'",
            trimmed
        ));
    }
    if read_parsed.query().is_some() || read_parsed.fragment().is_some() {
        return Err(format!(
            "Server returned read_url with query or fragment: '{}'",
            trimmed
        ));
    }
    if read_parsed.port() == Some(0) {
        return Err(format!(
            "Server returned read_url with port 0: '{}'",
            trimmed
        ));
    }
    let write_is_loopback = write_parsed.host().is_some_and(is_loopback_host);
    let read_is_loopback = read_parsed.host().is_some_and(is_loopback_host);
    if write_parsed.scheme() == "https"
        && !write_is_loopback
        && (read_parsed.scheme() != "https" || read_is_loopback)
    {
        return Err(format!(
            "Server returned non-public read_url '{}' for HTTPS postbox '{}'. Set `server.public_base_url` in config.toml to your public https:// URL, restart the server, then re-run activate-lock.",
            trimmed, write_url
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Validates and canonicalizes a postbox write URL to end in `/sync.php`.
/// Requires `https://` for remote hosts; permits `http://` strictly for loopback hosts.
pub fn canonicalize_write_url(raw_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("URL cannot be empty".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(
            "URL must not contain whitespace, control characters, or backslashes".to_string(),
        );
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{}", trimmed)
    };
    let parsed =
        Url::parse(&with_scheme).map_err(|e| format!("Invalid URL '{}': {}", raw_url, e))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL must not contain userinfo credentials".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("URL must not contain query parameters or fragments".to_string());
    }
    let scheme = parsed.scheme();
    let Some(host) = parsed.host() else {
        return Err("URL is missing a host".to_string());
    };
    let Some(host_str) = parsed.host_str() else {
        return Err("URL is missing a host".to_string());
    };
    if parsed.port() == Some(0) {
        return Err("Port 0 is not allowed".to_string());
    }
    let is_loopback = is_loopback_host(host);
    match scheme {
        "https" => {}
        "http" if is_loopback => {}
        "http" => {
            return Err(
                "Plain http:// is only allowed for loopback hosts; use https://".to_string(),
            );
        }
        other => {
            return Err(format!(
                "Unsupported URL scheme '{}'; only https:// (or loopback http://) is allowed",
                other
            ));
        }
    }
    let authority = match (scheme, parsed.port()) {
        ("https", Some(443)) | ("http", Some(80)) | (_, None) => host_str.to_ascii_lowercase(),
        (_, Some(p)) => format!("{}:{}", host_str.to_ascii_lowercase(), p),
    };
    let clean_path = parsed.path().trim_end_matches('/');
    let canonical_path = if clean_path.is_empty() {
        "/sync.php".to_string()
    } else if clean_path.ends_with("/sync.php") {
        clean_path.to_string()
    } else {
        format!("{}/sync.php", clean_path)
    };
    let write_url = format!("{}://{}{}", scheme, authority, canonical_path);
    if !is_valid_lock_delegation_url(&write_url) {
        return Err(format!(
            "Canonicalized URL '{}' failed validation",
            write_url
        ));
    }
    Ok(write_url)
}

/// Generates a fresh Ed25519 operator keypair.
/// When `out_key` is provided, writes the hex secret key with mode `0600` (on Unix)
/// without overwriting any existing file and never prints the secret key to stdout.
pub fn generate_admin_keypair_to_file(
    out_key: Option<&Path>,
) -> Result<(String, Option<Zeroizing<String>>), String> {
    let sk = SigningKey::generate(&mut OsRng);
    let sk_hex = Zeroizing::new(hex::encode(sk.to_bytes()));
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());

    if let Some(path) = out_key {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path).map_err(|e| {
            format!(
                "Refusing to overwrite or create '{}': {}",
                path.display(),
                e
            )
        })?;
        file.write_all(sk_hex.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("Failed writing secret key to '{}': {}", path.display(), e))?;
        Ok((pk_hex, None))
    } else {
        Ok((pk_hex, Some(sk_hex)))
    }
}

pub fn parse_admin_signing_key_hex(raw: &str) -> Result<SigningKey, String> {
    let trimmed = Zeroizing::new(raw.trim().to_string());
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Admin secret key must be exactly 64 hex characters".to_string());
    }
    let decoded = Zeroizing::new(
        hex::decode(trimmed.as_bytes())
            .map_err(|_| "Admin secret key is not valid hex".to_string())?,
    );
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    if decoded.len() != 32 {
        return Err("Admin secret key must be exactly 32 bytes (64 hex characters)".to_string());
    }
    key_bytes.copy_from_slice(&decoded);
    Ok(SigningKey::from_bytes(&key_bytes))
}

pub fn load_admin_signing_key(sk_file: Option<&Path>) -> Result<SigningKey, String> {
    let raw =
        if let Some(path) = sk_file {
            Zeroizing::new(fs::read_to_string(path).map_err(|e| {
                format!("Failed to read secret key file '{}': {}", path.display(), e)
            })?)
        } else {
            if io::stdin().is_terminal() {
                eprint!("Enter 64-hex admin secret key (followed by Enter): ");
                let _ = io::stderr().flush();
            }
            let mut buf = Zeroizing::new(String::new());
            io::stdin()
                .lock()
                .read_line(&mut buf)
                .map_err(|e| format!("Failed to read admin secret key from stdin: {}", e))?;
            buf
        };
    parse_admin_signing_key_hex(&raw)
}

fn verify_delegation_signature(
    del: &LockDelegation,
    expected_write_url: &str,
    expected_read_url: &str,
    expected_admin_pub: &str,
    expected_lock_pub: &str,
) -> Result<(), String> {
    let admin_hex = hex::encode(del.admin_pub);
    let lock_hex = hex::encode(del.lock_pub);
    if admin_hex != expected_admin_pub {
        return Err("Post-upload delegation admin_pub mismatch".to_string());
    }
    if lock_hex != expected_lock_pub {
        return Err("Post-upload delegation lock_pub mismatch".to_string());
    }
    if normalize_url_for_compare(&del.write_url) != normalize_url_for_compare(expected_write_url) {
        return Err(format!(
            "Post-upload delegation write_url mismatch: got '{}', expected '{}'",
            del.write_url, expected_write_url
        ));
    }
    if normalize_url_for_compare(&del.read_url) != normalize_url_for_compare(expected_read_url) {
        return Err(format!(
            "Post-upload delegation read_url mismatch: got '{}', expected '{}'",
            del.read_url, expected_read_url
        ));
    }
    let msg = format_lock_delegate_signature_message(
        &admin_hex,
        &lock_hex,
        &del.write_url,
        &del.read_url,
        del.issued_at,
    );
    if !verify_ed25519_hex(&admin_hex, &hex::encode(del.sig), msg.as_bytes()) {
        return Err("Post-upload delegation signature verification failed".to_string());
    }
    Ok(())
}

/// Fetches `GET ?info`, verifies operator key match, signs a 5-field `HUMOCO-LOCK-DELEGATE-V1`
/// delegation, uploads it via signed `PUT ?lock_delegate`, and re-verifies via `GET ?info`.
pub async fn activate_lock_remote(
    raw_url: &str,
    admin_sk: &SigningKey,
) -> Result<(String, String, String, u64), String> {
    let write_url = canonicalize_write_url(raw_url)?;
    let info_url = format!("{}?info", write_url);
    let delegate_url = format!("{}?lock_delegate", write_url);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(Policy::none())
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {}", e))?;

    let info_resp = client
        .get(&info_url)
        .send()
        .await
        .map_err(|e| format!("Failed to fetch {}: {}", info_url, e))?;
    if !info_resp.status().is_success() {
        let status = info_resp.status();
        let snippet = info_resp.text().await.unwrap_or_default();
        return Err(format!(
            "GET {} failed with HTTP {}: {}",
            info_url,
            status,
            snippet.chars().take(240).collect::<String>()
        ));
    }
    let info: SyncInfoResponse = info_resp
        .json()
        .await
        .map_err(|e| format!("Invalid JSON from {}: {}", info_url, e))?;

    let admin_pub_bytes = admin_sk.verifying_key().to_bytes();
    let admin_pub_hex = hex::encode(admin_pub_bytes);

    let lock_info = info.lock.ok_or_else(|| {
        "Lock channel is not enabled on this server. Set [lock] enabled = true in config.toml and restart.".to_string()
    })?;
    let drop_pub_lower = info.drop_pub.trim().to_ascii_lowercase();
    if drop_pub_lower != admin_pub_hex {
        return Err(format!(
            "Provided secret key does not match server drop_pub (key={}, server={}); aborting before PUT. Either server.admin_pubkey is empty (so the server returns a generated fallback drop_pub) or configured to a different operator key. Set `admin_pubkey = \"{}\"` under [server] in config.toml, restart the server, and re-run activate-lock.",
            admin_pub_hex, drop_pub_lower, admin_pub_hex
        ));
    }

    let lock_pub_hex = lock_info.lock_pub.trim().to_ascii_lowercase();
    let lock_pub_bytes: [u8; 32] = hex::decode(&lock_pub_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            format!(
                "Invalid lock_pub returned by server: '{}'",
                lock_info.lock_pub
            )
        })?;

    let read_url = validate_read_url_for_write_url(&write_url, &info.read_url)?;

    let now = unix_now();
    let prev_issued = lock_info
        .delegation
        .as_ref()
        .map(|d| d.issued_at)
        .unwrap_or(0);
    let issued_at = now.max(prev_issued.saturating_add(1)).max(1);
    if issued_at > now.saturating_add(7200) {
        return Err(format!(
            "Existing delegation issued_at ({}) is more than 2 hours ahead of local clock ({}); check server/local clock before retrying.",
            prev_issued, now
        ));
    }

    let del_msg = format_lock_delegate_signature_message(
        &admin_pub_hex,
        &lock_pub_hex,
        &write_url,
        &read_url,
        issued_at,
    );
    let del_sig = admin_sk.sign(del_msg.as_bytes()).to_bytes();
    let delegation = LockDelegation {
        admin_pub: admin_pub_bytes,
        lock_pub: lock_pub_bytes,
        write_url: write_url.clone(),
        read_url: read_url.clone(),
        issued_at,
        sig: del_sig,
    };
    let body = serde_json::to_vec(&delegation)
        .map_err(|e| format!("Failed to serialize LockDelegation JSON: {}", e))?;

    let ts = now as i64;
    let nonce = random_hex(16);
    let body_hash = sha256_hex(&body);
    let req_msg = format_admin_put_lock_delegate_message(ts, &nonce, &body_hash);
    let req_sig_hex = hex::encode(admin_sk.sign(req_msg.as_bytes()).to_bytes());

    let put_resp = client
        .put(&delegate_url)
        .header("X-Drop-Pubkey", &admin_pub_hex)
        .header("X-Drop-Timestamp", ts.to_string())
        .header("X-Drop-Nonce", &nonce)
        .header("X-Drop-Signature", &req_sig_hex)
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| format!("Failed to send PUT {}: {}", delegate_url, e))?;
    if !put_resp.status().is_success() {
        let status = put_resp.status();
        let snippet = put_resp.text().await.unwrap_or_default();
        return Err(format!(
            "PUT {} failed with HTTP {}: {}",
            delegate_url,
            status,
            snippet.chars().take(240).collect::<String>()
        ));
    }

    // Post-upload verification via GET ?info
    let verify_resp = client
        .get(&info_url)
        .send()
        .await
        .map_err(|e| format!("Post-upload verification GET {} failed: {}", info_url, e))?;
    if !verify_resp.status().is_success() {
        return Err(format!(
            "Post-upload verification GET {} returned HTTP {}",
            info_url,
            verify_resp.status()
        ));
    }
    let verify_info: SyncInfoResponse = verify_resp
        .json()
        .await
        .map_err(|e| format!("Invalid JSON during post-upload verification: {}", e))?;
    let saved_del = verify_info.lock.and_then(|l| l.delegation).ok_or_else(|| {
        "Post-upload verification failed: lock.delegation is still missing in ?info".to_string()
    })?;
    verify_delegation_signature(
        &saved_del,
        &write_url,
        &read_url,
        &admin_pub_hex,
        &lock_pub_hex,
    )?;
    if saved_del.issued_at != issued_at {
        return Err(format!(
            "Post-upload verification failed: expected issued_at={}, got {}",
            issued_at, saved_del.issued_at
        ));
    }

    Ok((write_url, read_url, lock_pub_hex, issued_at))
}

pub fn run_admin_keygen(out_key: Option<PathBuf>) -> i32 {
    match generate_admin_keypair_to_file(out_key.as_deref()) {
        Ok((pk_hex, maybe_sk)) => {
            if let Some(ref path) = out_key {
                eprintln!(
                    "Saved Ed25519 admin secret key to {} (mode 0600 on Unix).",
                    path.display()
                );
                eprintln!("Keep this secret key file local/offline — never place it in config.toml or on a shared server.");
                println!("admin_pubkey = \"{}\"", pk_hex);
            } else if let Some(sk_hex) = maybe_sk {
                eprintln!("WARNING: Keep admin_secret_key strictly local/offline! Do NOT commit it or paste it into config.toml.");
                println!("admin_pubkey = \"{}\"", pk_hex);
                println!("admin_secret_key = \"{}\"", sk_hex.as_str());
            }
            eprintln!();
            eprintln!("Next steps:");
            eprintln!(
                "  1. Put `admin_pubkey = \"{}\"` under [server] in config.toml",
                pk_hex
            );
            eprintln!("  2. Start/restart human-money-postbox with [lock] enabled = true");
            eprintln!("  3. Run: human-money-postbox activate-lock --url https://<your-domain> --sk-file <path-to-key>");
            0
        }
        Err(e) => {
            eprintln!("admin-keygen error: {}", e);
            1
        }
    }
}

pub async fn run_activate_lock(url: String, sk_file: Option<PathBuf>) -> i32 {
    let sk = match load_admin_signing_key(sk_file.as_deref()) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("activate-lock error: {}", e);
            return 1;
        }
    };
    match activate_lock_remote(&url, &sk).await {
        Ok((write_url, read_url, lock_pub, issued_at)) => {
            println!("Lock delegation activated and verified!");
            println!("  write_url: {}", write_url);
            println!("  read_url:  {}", read_url);
            println!("  lock_pub:  {}", lock_pub);
            println!("  issued_at: {}", issued_at);
            0
        }
        Err(e) => {
            eprintln!("activate-lock error: {}", e);
            1
        }
    }
}
