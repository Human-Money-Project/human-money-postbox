// Phase 1 (`human-money-postbox`) intentionally uses strictly `N = 1` (one fixed, pubkey-pinned
// cooperative server per voucher for groups/regions — no custody, no zero-trust blockchain BFT).
// Outages degrade cleanly to Offline-Yellow; server dishonesty is cryptographically exposed via
// `EquivocationProof` (and double-spenders via Layer-1 SST V5). Multi-operator fault-tolerant /
// federated cells belong strictly in Phase 2 (`human-money-node` / HMNN v2, `ADR-001`).
// Do NOT re-introduce multi-server committees, quorum thresholds, or BFT folding here.

use std::collections::{BTreeMap, HashMap};

use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::{
    bucket_purge_after_secs, compute_bucket_init_head, compute_bucket_step_head, decode_hex_fixed,
    decode_quarter, derive_bucket, derive_slot_file_id, format_quarter, parse_quarter,
    required_lock_pow_bits, AnchorManifest, GenesisTicket, LockEntry, LockPubKey, LockReceipt,
    LockReceiptKind, LOCK_ENTRY_IDENTITY_LEN, LOCK_ENTRY_WIRE_LEN,
};
use redb::{ReadableTable, ReadableTableMetadata, WriteTransaction};
use serde::{Deserialize, Serialize};
use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroizing;

use crate::config::Config;
use crate::crypto::{
    format_lock_delegate_signature_message, format_lock_probe_signature_message,
    format_lock_selftest_signature_message, is_valid_lock_delegation_url, sha256_hex,
    verify_ed25519_hex,
};
use crate::db::{
    AccountStatus, DbError, RegisteredUserRecord, SyncDb, ADMIN_MEMBERS,
    BOOTSTRAPPED_ADMIN_PUBKEY_META, LOCK_BUCKETS, LOCK_ENTRIES, LOCK_FILE_INDEX,
    LOCK_OUTPUT_CLAIMS, LOCK_QUARTER_INDEX, LOCK_TICKET_QUOTA, NONCES, REGISTERED_USERS,
    SERVER_META,
};

pub(crate) const LOCK_KEY_META: &str = "lock_key";
const LOCK_DELEGATION_META: &str = "lock_delegation";
pub(crate) const LOCK_SELFTEST_META: &str = "lock_selftest";
pub(crate) const LOCK_USED_INODES_META: &str = "lock_used_inodes";
const LOCK_SELFTEST_PROBE_META: &str = "lock_selftest_probe";
const TICKET_POW_WINDOW_SECS: u64 = 300;
const TICKET_POW_REPLAY_TTL_SECS: u64 = 600;
const MAX_LOCK_BATCH_ENTRIES: usize = 64;
const MAX_MANIFEST_FUTURE_SKEW_SECS: u64 = 7200;

pub(crate) fn check_manifest_not_future(
    manifest: &AnchorManifest,
    now_secs: u64,
) -> Result<(), DbError> {
    let max_secs = now_secs.saturating_add(MAX_MANIFEST_FUTURE_SKEW_SECS);
    let max_ms = max_secs.saturating_mul(1_000);
    if manifest.issued_at_ms > max_ms {
        return Err(DbError::http(
            400,
            "Manifest issued_at_ms too far in future",
        ));
    }
    Ok(())
}

/// FIPS 202 `SHA3-256(b"abc")` KAT digest used by `?lock_selftest`.
const SHA3_256_ABC_KAT_HEX: &str =
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockDelegation {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub admin_pub: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub lock_pub: LockPubKey,
    pub write_url: String,
    pub read_url: String,
    pub issued_at: u64,
    #[serde(with = "humoco_proto::types::serde_hex_64")]
    pub sig: [u8; 64],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelftestChecks {
    pub ext_sodium: String,
    pub sha3_256: String,
    pub atomic_link_eexist: String,
    pub fsync: String,
    pub ignore_user_abort: String,
    pub storage_writable: String,
    pub inode_budget: String,
    pub fastcgi_finish_request: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelftestReport {
    pub runtime: String,
    pub checked_at: u64,
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub lock_pub: LockPubKey,
    pub php_version: Option<String>,
    pub checks: SelftestChecks,
    pub free_inodes: u64,
    pub all_passed: bool,
    #[serde(with = "humoco_proto::types::serde_hex_64")]
    pub sig: [u8; 64],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockTicketRequest {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub anchor_id: [u8; 32],
    pub retain_until_quarter: u16,
    pub pow_timestamp: Option<u64>,
    pub pow_nonce: Option<u64>,
    #[serde(default, with = "humoco_proto::types::serde_hex_opt_32")]
    pub bound_root_slot: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockBatchRequest {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub anchor_id: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub bucket: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub recipient_nonce: [u8; 32],
    pub entries: Vec<String>,
    pub manifest: Option<AnchorManifest>,
    pub genesis_ticket: Option<GenesisTicket>,
    pub known_head_receipt: Option<LockReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockBatchConflict {
    pub entry_index: usize,
    pub slot: String,
    pub receipt: LockReceipt,
    pub competing_entry: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockBatchResponse {
    pub status: String,
    pub bucket: String,
    pub retain_until_quarter: u16,
    pub receipts: Vec<LockReceipt>,
    pub conflict: Option<LockBatchConflict>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BucketFreezeState {
    Active,
    SelfFrozen { frozen_at: u64, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockBucketRecord {
    pub anchor_id: [u8; 32],
    pub retain_until_quarter: u16,
    pub creator_root_pub: [u8; 32],
    pub write_seq: u64,
    pub bucket_head: [u8; 32],
    #[serde(default, with = "humoco_proto::types::serde_hex_opt_32")]
    pub bound_root_slot: Option<[u8; 32]>,
    #[serde(default)]
    pub ticket_admitted: bool,
    #[serde(default)]
    pub entry_count: u64,
    pub freeze_state: BucketFreezeState,
}

pub enum TicketCallerAuth<'a> {
    SignedMember {
        pubkey_hex: &'a str,
        timestamp: i64,
        nonce: &'a str,
        sig: &'a str,
        raw_body: &'a [u8],
    },
    UnauthenticatedPow,
}

struct PendingReceipt {
    kind: LockReceiptKind,
    slot: [u8; 32],
    child_lock: [u8; 32],
    entry_hash: [u8; 32],
    write_seq: u64,
    bucket_head: [u8; 32],
}

struct PendingConflict {
    idx: usize,
    slot: [u8; 32],
    receipt: PendingReceipt,
    stored_hex: String,
}

enum LockBatchTxOutcome {
    Frozen {
        status_code: u16,
        body: serde_json::Value,
        newly_frozen: bool,
    },
    OutputBranchClaimed {
        parent_slot: String,
        output_branch: u8,
    },
    MissingParent,
    BucketEntryLimitReached,
    ServerDraining,
    Committed {
        retain_until_quarter: u16,
        pending_receipts: Vec<PendingReceipt>,
        conflict: Option<Box<PendingConflict>>,
    },
}

pub(crate) fn is_quarter_retention_expired(retain_until_quarter: u16, now_secs: u64) -> bool {
    bucket_purge_after_secs(retain_until_quarter)
        .map(|purge_at| now_secs >= purge_at)
        .unwrap_or(true)
}

pub(crate) fn load_lock_signing_key_read(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<SigningKey, DbError> {
    let raw = meta
        .get(LOCK_KEY_META)?
        .ok_or_else(|| DbError::Backend("Missing SERVER_META['lock_key']".to_string()))?;
    let bytes = raw.value();
    if bytes.len() != 32 {
        return Err(DbError::Backend("Corrupted lock_key length".to_string()));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(bytes);
    Ok(SigningKey::from_bytes(&seed))
}

pub(crate) fn read_used_inodes(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<u64, DbError> {
    match meta.get(LOCK_USED_INODES_META)? {
        Some(g) if g.value().len() == 8 => {
            let arr: [u8; 8] = g
                .value()
                .try_into()
                .map_err(|_| DbError::Backend("invalid used_inodes".to_string()))?;
            Ok(u64::from_le_bytes(arr))
        }
        Some(_) => Err(DbError::Backend("corrupted lock_used_inodes".to_string())),
        None => Ok(0),
    }
}

fn sign_lock_receipt(
    lock_sk: &SigningKey,
    bucket: [u8; 32],
    retain_until_quarter: u16,
    recipient_nonce: [u8; 32],
    pending: PendingReceipt,
) -> LockReceipt {
    let mut r = LockReceipt {
        kind: pending.kind,
        lock_pub: lock_sk.verifying_key().to_bytes(),
        bucket,
        slot: pending.slot,
        child_lock: pending.child_lock,
        entry_hash: pending.entry_hash,
        retain_until_quarter,
        write_seq: pending.write_seq,
        bucket_head: pending.bucket_head,
        recipient_nonce,
        sig: [0u8; 64],
    };
    r.sig = lock_sk.sign(&r.digest()).to_bytes();
    r
}

pub(crate) fn bucket_entry_prefix(bucket_hex: &str) -> String {
    format!("{}:", bucket_hex)
}

pub(crate) fn bucket_slot_key(bucket_hex: &str, slot_hex: &str) -> String {
    format!("{}:{}", bucket_hex, slot_hex)
}

pub(crate) fn output_claim_key(
    bucket_hex: &str,
    parent_slot_hex: &str,
    output_branch: u8,
) -> String {
    format!("{}:{}:{}", bucket_hex, parent_slot_hex, output_branch)
}

pub(crate) fn quarter_index_key(quarter: u16, bucket_hex: &str) -> String {
    format!("{:05}:{}", quarter, bucket_hex)
}

pub(crate) fn file_index_key(quarter_str: &str, bucket_hex: &str, file_hex: &str) -> String {
    format!("{}/{}/{}", quarter_str, bucket_hex, file_hex)
}

pub(crate) fn remove_keys_with_prefix(
    table: &mut redb::Table<'_, &str, &[u8]>,
    prefix: &str,
) -> Result<usize, DbError> {
    let mut matched = Vec::new();
    for entry in table.range(prefix..)? {
        let (k, _) = entry?;
        if !k.value().starts_with(prefix) {
            break;
        }
        matched.push(k.value().to_string());
    }
    let count = matched.len();
    for k in matched {
        let _ = table.remove(k.as_str())?;
    }
    Ok(count)
}

pub fn validate_bootstrap_public_urls(cfg: &Config) -> Result<(String, String), String> {
    let raw_write = format!(
        "{}/sync.php",
        cfg.server.public_base_url.trim_end_matches('/')
    );
    let canonical_write = crate::admin_cli::canonicalize_write_url(&raw_write)?;
    if let Ok(parsed) = url::Url::parse(&canonical_write) {
        if parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("sync.example.org"))
        {
            return Err(
                "server.public_base_url is still set to the placeholder 'sync.example.org'. Set your real https:// domain in config.toml and restart first."
                    .to_string(),
            );
        }
    }
    let clean_read =
        crate::admin_cli::validate_read_url_for_write_url(&canonical_write, &cfg.read_url())?;
    Ok((canonical_write, clean_read))
}

impl SyncDb {
    pub fn lock_pubkey_bytes(&self) -> Result<[u8; 32], DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        Ok(load_lock_signing_key_read(&meta)?
            .verifying_key()
            .to_bytes())
    }

    pub fn lock_pubkey_hex(&self) -> Result<String, DbError> {
        Ok(hex::encode(self.lock_pubkey_bytes()?))
    }

    pub fn sign_slot_ack(
        &self,
        pubkey: &str,
        channel: &str,
        etag: &str,
        timestamp: u64,
    ) -> Result<serde_json::Value, DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        let lock_sk = load_lock_signing_key_read(&meta)?;
        let lock_pub_hex = hex::encode(lock_sk.verifying_key().to_bytes());
        let msg = format!(
            "HUMOCO-SLOT-ACK-V1\n{}\n{}\n{}\n{}\n{}",
            lock_pub_hex, pubkey, channel, etag, timestamp
        );
        let sig_hex = hex::encode(lock_sk.sign(msg.as_bytes()).to_bytes());
        Ok(serde_json::json!({
            "lock_pub": lock_pub_hex,
            "pubkey": pubkey,
            "channel": channel,
            "etag": etag,
            "timestamp": timestamp,
            "sig": sig_hex,
        }))
    }

    pub fn get_lock_delegation(&self) -> Result<Option<LockDelegation>, DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        match meta.get(LOCK_DELEGATION_META)? {
            Some(g) => Ok(Some(serde_json::from_slice(g.value())?)),
            None => Ok(None),
        }
    }

    pub fn set_lock_delegation(
        &self,
        cfg: &Config,
        del: LockDelegation,
        now_secs: u64,
    ) -> Result<LockDelegation, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        let Some(effective_admin) = self.effective_admin_pubkey(cfg) else {
            return Err(DbError::http(
                403,
                "server.admin_pubkey must be configured to delegate lock key",
            ));
        };
        let admin_pub_hex = hex::encode(del.admin_pub);
        if admin_pub_hex != effective_admin {
            return Err(DbError::http(
                403,
                "Delegation admin_pub does not match configured admin_pubkey",
            ));
        }
        let lock_pub = self.lock_pubkey_bytes()?;
        if del.lock_pub != lock_pub {
            return Err(DbError::http(
                400,
                "Delegation lock_pub does not match this server's lock_pub",
            ));
        }
        if del.issued_at == 0
            || !is_valid_lock_delegation_url(&del.write_url)
            || !is_valid_lock_delegation_url(&del.read_url)
        {
            return Err(DbError::http(400, "Invalid lock delegation payload"));
        }
        if del.issued_at > now_secs.saturating_add(7200) {
            return Err(DbError::http(
                400,
                "Delegation issued_at is too far in the future",
            ));
        }

        let lock_pub_hex = hex::encode(del.lock_pub);
        let msg = format_lock_delegate_signature_message(
            &admin_pub_hex,
            &lock_pub_hex,
            &del.write_url,
            &del.read_url,
            del.issued_at,
        );
        let sig_hex = hex::encode(del.sig);
        if !verify_ed25519_hex(&admin_pub_hex, &sig_hex, msg.as_bytes()) {
            return Err(DbError::http(401, "Invalid lock delegation signature"));
        }

        let write_txn = self.raw_db().begin_write()?;
        {
            let mut meta = write_txn.open_table(SERVER_META)?;
            let encoded = serde_json::to_vec(&del)?;
            meta.insert(LOCK_DELEGATION_META, encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(del)
    }

    /// Atomically persists an operator pubkey and its signed 5-field lock delegation
    /// **once** inside `SERVER_META` when neither `config.toml` nor `postbox.redb` has
    /// an operator key or delegation configured yet.
    pub fn bootstrap_admin_pubkey_and_delegation(
        &self,
        cfg: &Config,
        del: LockDelegation,
        now_secs: u64,
    ) -> Result<LockDelegation, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        if !cfg.server.admin_pubkey.is_empty() {
            return Err(DbError::http(
                409,
                "Operator key is already configured in config.toml",
            ));
        }
        let (expected_write_url, expected_read_url) =
            validate_bootstrap_public_urls(cfg).map_err(|msg| DbError::http(400, msg))?;

        let lock_pub = self.lock_pubkey_bytes()?;
        if del.lock_pub != lock_pub {
            return Err(DbError::http(
                400,
                "Delegation lock_pub does not match this server's lock_pub",
            ));
        }
        if !is_valid_lock_delegation_url(&del.write_url)
            || !is_valid_lock_delegation_url(&del.read_url)
        {
            return Err(DbError::http(400, "Invalid lock delegation payload"));
        }
        if crate::admin_cli::normalize_url_for_compare(&del.write_url)
            != crate::admin_cli::normalize_url_for_compare(&expected_write_url)
            || crate::admin_cli::normalize_url_for_compare(&del.read_url)
                != crate::admin_cli::normalize_url_for_compare(&expected_read_url)
        {
            return Err(DbError::http(
                400,
                "Delegation URLs do not match this server's configured public_base_url/read_url",
            ));
        }
        if del.issued_at == 0
            || del.issued_at > now_secs.saturating_add(7200)
            || del.issued_at < now_secs.saturating_sub(3600)
        {
            return Err(DbError::http(
                400,
                "Delegation issued_at is outside the allowed clock window",
            ));
        }

        let admin_pub_hex = hex::encode(del.admin_pub);
        let lock_pub_hex = hex::encode(del.lock_pub);
        let msg = format_lock_delegate_signature_message(
            &admin_pub_hex,
            &lock_pub_hex,
            &del.write_url,
            &del.read_url,
            del.issued_at,
        );
        let sig_hex = hex::encode(del.sig);
        if !verify_ed25519_hex(&admin_pub_hex, &sig_hex, msg.as_bytes()) {
            return Err(DbError::http(401, "Invalid lock delegation signature"));
        }

        let write_txn = self.raw_db().begin_write()?;
        {
            let mut meta = write_txn.open_table(SERVER_META)?;
            if meta.get(BOOTSTRAPPED_ADMIN_PUBKEY_META)?.is_some()
                || meta.get(LOCK_DELEGATION_META)?.is_some()
            {
                return Err(DbError::http(
                    409,
                    "Operator key or lock delegation is already configured",
                ));
            }
            let encoded = serde_json::to_vec(&del)?;
            meta.insert(BOOTSTRAPPED_ADMIN_PUBKEY_META, admin_pub_hex.as_bytes())?;
            meta.insert(LOCK_DELEGATION_META, encoded.as_slice())?;
        }
        write_txn.commit()?;
        self.set_cached_bootstrapped_admin_pubkey(admin_pub_hex);
        Ok(del)
    }

    pub fn get_or_run_lock_selftest(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<SelftestReport, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        {
            let read_txn = self.raw_db().begin_read()?;
            let meta = read_txn.open_table(SERVER_META)?;
            if let Some(g) = meta.get(LOCK_SELFTEST_META)? {
                let report: SelftestReport = serde_json::from_slice(g.value())?;
                return Ok(report);
            }
        }
        self.run_lock_selftest(cfg, now_secs)
    }

    pub fn run_lock_selftest(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<SelftestReport, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }

        let sha3_ok = hex::encode(Sha3_256::digest(b"abc")) == SHA3_256_ABC_KAT_HEX;
        let write_txn = self.raw_db().begin_write()?;
        let (lock_sk, used_inodes, storage_writable) = {
            let mut meta = write_txn.open_table(SERVER_META)?;
            let sk = load_lock_signing_key_read(&meta)?;
            let used = read_used_inodes(&meta)?;
            let probe_bytes = now_secs.to_le_bytes();
            let writable = meta
                .insert(LOCK_SELFTEST_PROBE_META, probe_bytes.as_slice())
                .is_ok();
            (sk, used, writable)
        };
        write_txn.commit()?;

        let free_inodes = cfg.lock.max_inodes.saturating_sub(used_inodes);
        let inode_ok = free_inodes > 0;
        let all_passed = sha3_ok && storage_writable && inode_ok;

        let checks = SelftestChecks {
            ext_sodium: "not_applicable".to_string(),
            sha3_256: if sha3_ok { "pass" } else { "fail" }.to_string(),
            atomic_link_eexist: "not_applicable".to_string(),
            fsync: if storage_writable { "pass" } else { "fail" }.to_string(),
            ignore_user_abort: "not_applicable".to_string(),
            storage_writable: if storage_writable { "pass" } else { "fail" }.to_string(),
            inode_budget: if inode_ok { "pass" } else { "fail" }.to_string(),
            fastcgi_finish_request: "not_applicable".to_string(),
        };

        let lock_pub = lock_sk.verifying_key().to_bytes();
        let lock_pub_hex = hex::encode(lock_pub);
        let canonical_checks_line = format!(
            "{},{},{},{},{},{},{},{},{}",
            checks.ext_sodium,
            checks.sha3_256,
            checks.atomic_link_eexist,
            checks.fsync,
            checks.ignore_user_abort,
            checks.storage_writable,
            checks.inode_budget,
            checks.fastcgi_finish_request,
            free_inodes
        );
        let checks_digest_hex = sha256_hex(canonical_checks_line.as_bytes());
        let msg = format_lock_selftest_signature_message(
            "rust",
            now_secs,
            &lock_pub_hex,
            all_passed,
            &checks_digest_hex,
        );
        let sig = lock_sk.sign(msg.as_bytes()).to_bytes();

        let report = SelftestReport {
            runtime: "rust".to_string(),
            checked_at: now_secs,
            lock_pub,
            php_version: None,
            checks,
            free_inodes,
            all_passed,
            sig,
        };

        let save_txn = self.raw_db().begin_write()?;
        {
            let mut meta = save_txn.open_table(SERVER_META)?;
            let encoded = serde_json::to_vec(&report)?;
            meta.insert(LOCK_SELFTEST_META, encoded.as_slice())?;
        }
        save_txn.commit()?;
        Ok(report)
    }

    pub fn sign_lock_probe(
        &self,
        cfg: &Config,
        client_nonce: &str,
        now_secs: u64,
    ) -> Result<serde_json::Value, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        let clean_nonce = client_nonce.trim();
        let nonce_bytes = decode_hex_fixed::<32>(clean_nonce).map_err(|_| {
            DbError::http(
                400,
                "Invalid probe client_nonce (expected 64 lowercase hex)",
            )
        })?;
        if nonce_bytes == [0u8; 32] {
            return Err(DbError::http(400, "Probe client_nonce must be non-zero"));
        }

        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        let lock_sk = load_lock_signing_key_read(&meta)?;
        let lock_pub_hex = hex::encode(lock_sk.verifying_key().to_bytes());
        let msg = format_lock_probe_signature_message(&lock_pub_hex, clean_nonce, now_secs);
        let sig_hex = hex::encode(lock_sk.sign(msg.as_bytes()).to_bytes());

        Ok(serde_json::json!({
            "probe_ok": true,
            "lock_pub": lock_pub_hex,
            "client_nonce": clean_nonce,
            "server_time": now_secs,
            "sig": sig_hex,
        }))
    }

    pub fn get_lock_info_json(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<serde_json::Value, DbError> {
        if !cfg.lock.enabled {
            return Ok(serde_json::Value::Null);
        }
        let selftest = self.get_or_run_lock_selftest(cfg, now_secs)?;
        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        let lock_pub_hex = hex::encode(
            load_lock_signing_key_read(&meta)?
                .verifying_key()
                .as_bytes(),
        );
        let delegation = match meta.get(LOCK_DELEGATION_META)? {
            Some(g) => Some(serde_json::from_slice::<LockDelegation>(g.value())?),
            None => None,
        };
        let used_inodes = read_used_inodes(&meta)?;
        let inode_warning =
            used_inodes.saturating_mul(100) >= cfg.lock.max_inodes.saturating_mul(80);

        let effective_max_q = cfg.lock.effective_max_retention_quarter(now_secs);
        Ok(serde_json::json!({
            "lock_pub": lock_pub_hex,
            "delegation": delegation,
            "max_retention_quarter": effective_max_q,
            "max_inodes": cfg.lock.max_inodes,
            "used_inodes": used_inodes,
            "inode_warning": inode_warning,
            "max_entries_per_bucket": cfg.lock.max_entries_per_bucket,
            "max_entries_per_bound_bucket": cfg.lock.max_entries_per_bound_bucket,
            "pow_base_bits": cfg.lock.pow_base_bits,
            "allow_pow_tickets": cfg.lock.allow_pow_tickets,
            "ticket_pow_bits": cfg.lock.ticket_pow_bits,
            "selftest": selftest,
        }))
    }

    pub fn issue_genesis_ticket(
        &self,
        cfg: &Config,
        caller: TicketCallerAuth<'_>,
        req: LockTicketRequest,
        now_secs: u64,
    ) -> Result<GenesisTicket, DbError> {
        if decode_quarter(req.retain_until_quarter).is_err() {
            return Err(DbError::http(400, "Invalid retain_until_quarter"));
        }
        if req.bound_root_slot == Some([0u8; 32]) {
            return Err(DbError::http(400, "bound_root_slot must be non-zero"));
        }

        let write_txn = self.raw_db().begin_write()?;
        let ticket = {
            let meta = write_txn.open_table(SERVER_META)?;
            // Enforce revocation inside the write transaction BEFORE `lock.enabled == false`
            // and before admitting any new ticket, avoiding HTTP-to-DB TOCTOU windows.
            if let Some(rev_guard) = meta.get("revocation")? {
                let notice: crate::crypto::RevocationNotice =
                    serde_json::from_slice(rev_guard.value())?;
                if notice.effective_at <= now_secs {
                    return Err(DbError::Revoked(Box::new(notice)));
                }
                if !cfg.lock.enabled {
                    return Err(DbError::http(404, "Lock channel is disabled"));
                }
                return Err(DbError::ServerDraining);
            }
            if !cfg.lock.enabled {
                return Err(DbError::http(404, "Lock channel is disabled"));
            }
            if is_quarter_retention_expired(req.retain_until_quarter, now_secs) {
                return Err(DbError::http(410, "retention_expired"));
            }
            let effective_max_q = cfg.lock.effective_max_retention_quarter(now_secs);
            if req.retain_until_quarter > effective_max_q {
                return Err(DbError::http(
                    422,
                    "Requested retain_until_quarter exceeds server lock.max_retention_quarter",
                ));
            }
            let mut nonces = write_txn.open_table(NONCES)?;
            let admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let buckets = write_txn.open_table(LOCK_BUCKETS)?;
            let mut ticket_quota = write_txn.open_table(LOCK_TICKET_QUOTA)?;

            // Authorize caller + replay protection
            let free_registered_pubkey = match caller {
                TicketCallerAuth::SignedMember {
                    pubkey_hex,
                    timestamp,
                    nonce,
                    sig,
                    raw_body,
                } => {
                    if !crate::crypto::check_timestamp_window(timestamp, now_secs) {
                        return Err(DbError::http(401, "Timestamp outside allowed window"));
                    }
                    let body_hash = sha256_hex(raw_body);
                    let msg = crate::crypto::parse_member_message(
                        "POST",
                        "lock_ticket",
                        timestamp,
                        nonce,
                        &body_hash,
                    );
                    if !verify_ed25519_hex(pubkey_hex, sig, msg.as_bytes()) {
                        return Err(DbError::http(401, "Invalid request signature"));
                    }

                    // Consume request nonce
                    if let Some(exp) = nonces.get(nonce)?.map(|g| g.value()) {
                        if exp >= now_secs {
                            return Err(DbError::http(409, "Nonce already used"));
                        }
                    }
                    nonces.insert(
                        nonce,
                        now_secs.saturating_add(crate::crypto::NONCE_TTL_SECS),
                    )?;

                    let is_server_admin =
                        self.effective_admin_pubkey(cfg).as_deref() == Some(pubkey_hex);
                    let reg_rec: Option<RegisteredUserRecord> = match reg_table.get(pubkey_hex)? {
                        Some(g) => Some(serde_json::from_slice(g.value())?),
                        None => None,
                    };
                    if reg_rec
                        .as_ref()
                        .is_some_and(|rec| rec.status == AccountStatus::Suspended)
                    {
                        return Err(DbError::http(403, "Account is suspended"));
                    }
                    let is_lock_admin_member = cfg.mode.enable_admin_app
                        && admin_table
                            .get(format!("lock:{}", pubkey_hex).as_str())?
                            .is_some();
                    let is_active_unrestricted_registered = cfg.mode.enable_public_registration
                        && reg_rec
                            .as_ref()
                            .is_some_and(|rec| rec.status == AccountStatus::Active);

                    if !is_server_admin
                        && !is_lock_admin_member
                        && !is_active_unrestricted_registered
                    {
                        return Err(DbError::http(
                            403,
                            "Account is not authorized for lock tickets",
                        ));
                    }
                    let is_free_pool = match reg_rec.as_ref() {
                        Some(rec) => {
                            Self::resolve_registered_profile(rec, cfg, now_secs)?
                                .1
                                .is_free_pool
                        }
                        None => false,
                    };
                    if !is_server_admin && !is_lock_admin_member && is_free_pool {
                        Some(pubkey_hex)
                    } else {
                        None
                    }
                }
                TicketCallerAuth::UnauthenticatedPow => {
                    if !cfg.lock.allow_pow_tickets {
                        return Err(DbError::http(
                            401,
                            "Authentication required for lock_ticket",
                        ));
                    }
                    let pow_ts = req
                        .pow_timestamp
                        .ok_or_else(|| DbError::http(400, "Missing pow_timestamp"))?;
                    let pow_nonce = req
                        .pow_nonce
                        .ok_or_else(|| DbError::http(400, "Missing pow_nonce"))?;
                    if now_secs.abs_diff(pow_ts) > TICKET_POW_WINDOW_SECS {
                        return Err(DbError::http(
                            401,
                            "Ticket PoW timestamp outside allowed 300s window",
                        ));
                    }
                    if !humoco_proto::verify_ticket_pow(
                        &req.anchor_id,
                        req.retain_until_quarter,
                        pow_ts,
                        pow_nonce,
                        cfg.lock.ticket_pow_bits,
                    ) {
                        return Err(DbError::http(422, "Insufficient lock_ticket proof-of-work"));
                    }
                    let tuple_key = format!(
                        "ticket_pow:{}:{}:{}:{}",
                        hex::encode(req.anchor_id),
                        req.retain_until_quarter,
                        pow_ts,
                        pow_nonce
                    );
                    if let Some(exp) = nonces.get(tuple_key.as_str())?.map(|g| g.value()) {
                        if exp >= now_secs {
                            return Err(DbError::http(409, "Ticket PoW replay rejected"));
                        }
                    }
                    nonces.insert(
                        tuple_key.as_str(),
                        now_secs.saturating_add(TICKET_POW_REPLAY_TTL_SECS),
                    )?;
                    None
                }
            };

            let lock_sk = load_lock_signing_key_read(&meta)?;
            let lock_pub = lock_sk.verifying_key().to_bytes();

            let bucket = derive_bucket(&req.anchor_id, &lock_pub);
            let bucket_hex = hex::encode(bucket);
            let bucket_exists = if let Some(g) = buckets.get(bucket_hex.as_str())? {
                let b: LockBucketRecord = serde_json::from_slice(g.value())?;
                if is_quarter_retention_expired(b.retain_until_quarter, now_secs) {
                    return Err(DbError::http(410, "retention_expired"));
                }
                if (b.ticket_admitted || b.bound_root_slot.is_some())
                    && b.bound_root_slot != req.bound_root_slot
                {
                    return Err(DbError::http(
                        409,
                        "bound_root_slot mismatch with existing bucket",
                    ));
                }
                match b.freeze_state {
                    BucketFreezeState::SelfFrozen { .. } => {
                        return Err(DbError::http(409, "bucket_self_frozen"));
                    }
                    BucketFreezeState::Active => {}
                }
                true
            } else {
                false
            };

            if !bucket_exists && buckets.len()? >= cfg.lock.max_buckets {
                return Err(DbError::http(507, "Lock bucket budget exhausted"));
            }
            let used_inodes = read_used_inodes(&meta)?;
            if used_inodes >= cfg.lock.max_inodes {
                return Err(DbError::http(507, "Lock inode budget exhausted"));
            }
            if !bucket_exists && cfg.lock.free_tickets_per_day > 0 {
                if let Some(free_pk) = free_registered_pubkey {
                    let utc_day = now_secs / 86_400;
                    let used_today = match ticket_quota.get(free_pk)? {
                        Some(g) => {
                            let (day, cnt) = g.value();
                            if day == utc_day {
                                cnt
                            } else {
                                0
                            }
                        }
                        None => 0,
                    };
                    if used_today >= cfg.lock.free_tickets_per_day {
                        return Err(DbError::http(
                            429,
                            "Daily lock ticket quota exceeded for free account",
                        ));
                    }
                    ticket_quota.insert(free_pk, (utc_day, used_today.saturating_add(1)))?;
                }
            }

            let mut ticket = GenesisTicket {
                anchor_id: req.anchor_id,
                retain_until_quarter: req.retain_until_quarter,
                issued_at: now_secs,
                lock_pub,
                bound_root_slot: req.bound_root_slot,
                sig: [0u8; 64],
            };
            ticket.sig = lock_sk.sign(&ticket.digest()).to_bytes();
            if let TicketCallerAuth::SignedMember { pubkey_hex, .. } = caller {
                Self::bump_registered_activity_in_txn(&mut reg_table, pubkey_hex, now_secs)?;
            }
            ticket
        };
        write_txn.commit()?;
        Ok(ticket)
    }

    pub fn process_lock_batch(
        &self,
        cfg: &Config,
        req: LockBatchRequest,
        now_secs: u64,
    ) -> Result<(u16, serde_json::Value), DbError> {
        let (code, body, _) = self.process_lock_batch_with_flags(cfg, req, now_secs)?;
        Ok((code, body))
    }

    /// Like `process_lock_batch`, but also returns `newly_frozen` (`true` strictly on the
    /// `Active -> SelfFrozen` transition or new rollback tombstone creation).
    pub fn process_lock_batch_with_flags(
        &self,
        cfg: &Config,
        req: LockBatchRequest,
        now_secs: u64,
    ) -> Result<(u16, serde_json::Value, bool), DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        if req.entries.is_empty() || req.entries.len() > MAX_LOCK_BATCH_ENTRIES {
            return Err(DbError::http(400, "Lock batch must contain 1..=64 entries"));
        }
        if req.recipient_nonce == [0u8; 32] {
            return Err(DbError::http(400, "recipient_nonce must be non-zero"));
        }

        let lock_pub = self.lock_pubkey_bytes()?;
        let expected_bucket = derive_bucket(&req.anchor_id, &lock_pub);
        if req.bucket != expected_bucket {
            return Err(DbError::http(
                400,
                "bucket does not match derive_bucket(anchor_id, lock_pub)",
            ));
        }

        let mut parsed_entries = Vec::with_capacity(req.entries.len());
        for raw_hex in &req.entries {
            if raw_hex.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(DbError::http(400, "Entry hex must be lowercase"));
            }
            let entry = LockEntry::from_wire_hex(raw_hex)
                .map_err(|e| DbError::http(400, format!("Invalid LockEntry wire bytes: {}", e)))?;
            parsed_entries.push(entry);
        }

        // Verify known_head_receipt BEFORE touching bucket freeze state (SPEC §6.6.4 step 1).
        if let Some(ref kr) = req.known_head_receipt {
            if kr.lock_pub != lock_pub || kr.bucket != req.bucket {
                return Err(DbError::http(
                    400,
                    "known_head_receipt lock_pub or bucket mismatch",
                ));
            }
            if decode_quarter(kr.retain_until_quarter).is_err() || !kr.verify_signature() {
                return Err(DbError::http(
                    401,
                    "Invalid signature on known_head_receipt",
                ));
            }
        }

        let bucket_hex = hex::encode(req.bucket);
        let write_txn = self.raw_db().begin_write()?;
        let outcome = Self::execute_lock_batch_in_txn(
            &write_txn,
            cfg,
            &req,
            &parsed_entries,
            lock_pub,
            &bucket_hex,
            now_secs,
        )?;

        match outcome {
            LockBatchTxOutcome::Frozen {
                status_code,
                body,
                newly_frozen,
            } => {
                write_txn.commit()?;
                Ok((status_code, body, newly_frozen))
            }
            LockBatchTxOutcome::OutputBranchClaimed {
                parent_slot,
                output_branch,
            } => {
                drop(write_txn);
                Ok((
                    409,
                    serde_json::json!({
                        "error": "output_branch_already_claimed",
                        "parent_slot": parent_slot,
                        "output_branch": output_branch,
                    }),
                    false,
                ))
            }
            LockBatchTxOutcome::BucketEntryLimitReached => {
                drop(write_txn);
                Ok((
                    507,
                    serde_json::json!({
                        "error": humoco_proto::LOCK_ERR_BUCKET_ENTRY_LIMIT_REACHED,
                    }),
                    false,
                ))
            }
            LockBatchTxOutcome::MissingParent => {
                drop(write_txn);
                Ok((
                    422,
                    serde_json::json!({
                        "error": humoco_proto::LOCK_ERR_MISSING_PARENT,
                        "detail": "Missing causal parent lock entry for spend depth >= 1",
                    }),
                    false,
                ))
            }
            LockBatchTxOutcome::ServerDraining => {
                drop(write_txn);
                Ok((
                    422,
                    serde_json::json!({
                        "error": "server_draining",
                    }),
                    false,
                ))
            }
            LockBatchTxOutcome::Committed {
                retain_until_quarter,
                pending_receipts,
                conflict,
            } => {
                // Commit before signing receipts, and NEVER commit on OutputBranchClaimed abort.
                write_txn.commit()?;
                // Sign receipts ONLY AFTER write_txn.commit() succeeded!
                let read_txn = self.raw_db().begin_read()?;
                let meta = read_txn.open_table(SERVER_META)?;
                let lock_sk = load_lock_signing_key_read(&meta)?;

                let signed_receipts: Vec<LockReceipt> = pending_receipts
                    .into_iter()
                    .map(|p| {
                        sign_lock_receipt(
                            &lock_sk,
                            req.bucket,
                            retain_until_quarter,
                            req.recipient_nonce,
                            p,
                        )
                    })
                    .collect();

                let (status, conflict_dto) = if let Some(pc) = conflict {
                    let c_receipt = sign_lock_receipt(
                        &lock_sk,
                        req.bucket,
                        retain_until_quarter,
                        req.recipient_nonce,
                        pc.receipt,
                    );
                    (
                        "conflict".to_string(),
                        Some(LockBatchConflict {
                            entry_index: pc.idx,
                            slot: hex::encode(pc.slot),
                            receipt: c_receipt,
                            competing_entry: pc.stored_hex,
                        }),
                    )
                } else {
                    ("ok".to_string(), None)
                };

                let resp = LockBatchResponse {
                    status,
                    bucket: bucket_hex,
                    retain_until_quarter,
                    receipts: signed_receipts,
                    conflict: conflict_dto,
                };
                Ok((200, serde_json::to_value(resp)?, false))
            }
        }
    }

    fn execute_lock_batch_in_txn(
        write_txn: &WriteTransaction,
        cfg: &Config,
        req: &LockBatchRequest,
        parsed_entries: &[LockEntry],
        lock_pub: LockPubKey,
        bucket_hex: &str,
        now_secs: u64,
    ) -> Result<LockBatchTxOutcome, DbError> {
        let mut meta = write_txn.open_table(SERVER_META)?;
        let mut buckets = write_txn.open_table(LOCK_BUCKETS)?;
        let mut entries_tbl = write_txn.open_table(LOCK_ENTRIES)?;
        let mut claims_tbl = write_txn.open_table(LOCK_OUTPUT_CLAIMS)?;
        let mut file_idx = write_txn.open_table(LOCK_FILE_INDEX)?;
        let mut quarter_idx = write_txn.open_table(LOCK_QUARTER_INDEX)?;

        let mut is_draining = false;
        if let Some(rev_guard) = meta.get("revocation")? {
            let notice: crate::crypto::RevocationNotice =
                serde_json::from_slice(rev_guard.value())?;
            if notice.effective_at <= now_secs {
                return Ok(LockBatchTxOutcome::Frozen {
                    status_code: 410,
                    body: serde_json::json!({
                        "error": "This sync service has been revoked",
                        "revocation": notice,
                    }),
                    newly_frozen: false,
                });
            }
            is_draining = true;
        }

        let mut existing_bucket: Option<LockBucketRecord> = match buckets.get(bucket_hex)? {
            Some(g) => Some(serde_json::from_slice(g.value())?),
            None => None,
        };

        // Step 1: Retention check BEFORE rollback tombstone + Rollback Self-Freeze Check (SPEC §6.6.4 step 1)
        if let Some(ref kr) = req.known_head_receipt {
            if is_quarter_retention_expired(kr.retain_until_quarter, now_secs) {
                return Ok(LockBatchTxOutcome::Frozen {
                    status_code: 410,
                    body: serde_json::json!({
                        "error": humoco_proto::LOCK_ERR_RETENTION_EXPIRED,
                    }),
                    newly_frozen: false,
                });
            }
            match existing_bucket {
                None => {
                    let tomb = LockBucketRecord {
                        anchor_id: req.anchor_id,
                        retain_until_quarter: kr.retain_until_quarter,
                        creator_root_pub: [0u8; 32],
                        write_seq: kr.write_seq,
                        bucket_head: kr.bucket_head,
                        bound_root_slot: None,
                        ticket_admitted: false,
                        entry_count: 0,
                        freeze_state: BucketFreezeState::SelfFrozen {
                            frozen_at: now_secs,
                            reason: "Rollback detected: client presented valid signed receipt for missing bucket".to_string(),
                        },
                    };
                    let bytes = serde_json::to_vec(&tomb)?;
                    buckets.insert(bucket_hex, bytes.as_slice())?;
                    quarter_idx.insert(
                        quarter_index_key(kr.retain_until_quarter, bucket_hex).as_str(),
                        &[] as &[u8],
                    )?;
                    return Ok(LockBatchTxOutcome::Frozen {
                        status_code: 409,
                        body: serde_json::json!({
                            "error": "bucket_self_frozen",
                            "bucket": bucket_hex,
                        }),
                        newly_frozen: true,
                    });
                }
                Some(ref mut b) => {
                    let was_frozen = matches!(b.freeze_state, BucketFreezeState::SelfFrozen { .. });
                    if kr.write_seq > b.write_seq
                        || (kr.write_seq == b.write_seq && kr.bucket_head != b.bucket_head)
                    {
                        b.freeze_state = BucketFreezeState::SelfFrozen {
                            frozen_at: now_secs,
                            reason: "Rollback detected: client head exceeds local bucket state"
                                .to_string(),
                        };
                        let bytes = serde_json::to_vec(&b)?;
                        buckets.insert(bucket_hex, bytes.as_slice())?;
                        return Ok(LockBatchTxOutcome::Frozen {
                            status_code: 409,
                            body: serde_json::json!({
                                "error": "bucket_self_frozen",
                                "bucket": bucket_hex,
                            }),
                            newly_frozen: !was_frozen,
                        });
                    }
                }
            }
        }

        // Step 2 & 3: Existing bucket checks or initial static bucket creation
        let mut bucket = match existing_bucket {
            Some(b) => {
                if is_quarter_retention_expired(b.retain_until_quarter, now_secs) {
                    return Ok(LockBatchTxOutcome::Frozen {
                        status_code: 410,
                        body: serde_json::json!({
                            "error": humoco_proto::LOCK_ERR_RETENTION_EXPIRED,
                        }),
                        newly_frozen: false,
                    });
                }
                match &b.freeze_state {
                    BucketFreezeState::SelfFrozen { .. } => {
                        return Ok(LockBatchTxOutcome::Frozen {
                            status_code: 409,
                            body: serde_json::json!({
                                "error": "bucket_self_frozen",
                                "bucket": bucket_hex,
                            }),
                            newly_frozen: false,
                        });
                    }
                    BucketFreezeState::Active => {
                        if let Some(ref m) = req.manifest {
                            m.verify_anchor_id(&b.anchor_id)
                                .map_err(|e| DbError::http(400, e))?;
                        }
                        b
                    }
                }
            }
            None => {
                if is_draining {
                    return Ok(LockBatchTxOutcome::ServerDraining);
                }
                let manifest = req.manifest.as_ref().ok_or_else(|| {
                    DbError::http(400, "Missing AnchorManifest for initial bucket creation")
                })?;
                let ticket = req.genesis_ticket.as_ref().ok_or_else(|| {
                    DbError::http(400, "Missing GenesisTicket for initial bucket creation")
                })?;

                manifest
                    .verify_anchor_id(&req.anchor_id)
                    .map_err(|e| DbError::http(400, e))?;
                check_manifest_not_future(manifest, now_secs)?;
                if manifest.server.lock_pub != lock_pub {
                    return Err(DbError::http(
                        400,
                        "This server\x27s lock_pub does not match manifest server",
                    ));
                }
                if ticket.anchor_id != req.anchor_id
                    || ticket.lock_pub != lock_pub
                    || ticket.retain_until_quarter != manifest.retain_until_quarter
                    || !ticket.verify()
                {
                    return Err(DbError::http(401, "Invalid or mismatched GenesisTicket"));
                }
                if is_quarter_retention_expired(manifest.retain_until_quarter, now_secs) {
                    return Ok(LockBatchTxOutcome::Frozen {
                        status_code: 410,
                        body: serde_json::json!({
                            "error": humoco_proto::LOCK_ERR_RETENTION_EXPIRED,
                        }),
                        newly_frozen: false,
                    });
                }
                if manifest.retain_until_quarter
                    > cfg.lock.effective_max_retention_quarter(now_secs)
                {
                    return Err(DbError::http(
                        422,
                        "Manifest retain_until_quarter exceeds server limit",
                    ));
                }
                if buckets.len()? >= cfg.lock.max_buckets {
                    return Err(DbError::http(507, "Lock bucket budget exhausted"));
                }
                let used_inodes = read_used_inodes(&meta)?;
                if used_inodes >= cfg.lock.max_inodes {
                    return Err(DbError::http(507, "Lock inode budget exhausted"));
                }

                let b = LockBucketRecord {
                    anchor_id: req.anchor_id,
                    retain_until_quarter: manifest.retain_until_quarter,
                    creator_root_pub: manifest.creator_root_pub,
                    write_seq: 0,
                    bucket_head: compute_bucket_init_head(
                        &req.bucket,
                        manifest.retain_until_quarter,
                    ),
                    bound_root_slot: ticket.bound_root_slot,
                    ticket_admitted: true,
                    entry_count: 0,
                    freeze_state: BucketFreezeState::Active,
                };
                let b_bytes = serde_json::to_vec(&b)?;
                buckets.insert(bucket_hex, b_bytes.as_slice())?;
                quarter_idx.insert(
                    quarter_index_key(b.retain_until_quarter, bucket_hex).as_str(),
                    &[] as &[u8],
                )?;
                b
            }
        };

        let quarter_str = format_quarter(bucket.retain_until_quarter)
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let max_bucket_entries = if bucket.bound_root_slot.is_some() {
            cfg.lock.max_entries_per_bound_bucket
        } else {
            cfg.lock.max_entries_per_bucket
        };
        let mut used_inodes = read_used_inodes(&meta)?;
        let mut batch_accepted: HashMap<[u8; 32], LockEntry> =
            HashMap::with_capacity(parsed_entries.len());
        let mut batch_claims: HashMap<([u8; 32], u8), [u8; 32]> =
            HashMap::with_capacity(parsed_entries.len());
        let mut pending_receipts = Vec::with_capacity(parsed_entries.len());
        let mut conflict = None;

        // Step 4: Pure Write-Once First-Write-Wins Entry Processing
        for (idx, entry) in parsed_entries.iter().enumerate() {
            let slot_hex = hex::encode(entry.slot);

            let req_bits = required_lock_pow_bits(cfg.lock.pow_base_bits, entry.depth);
            if !humoco_proto::verify_lock_pow(
                &entry.slot,
                &entry.child_lock,
                entry.depth,
                entry.pow_nonce,
                req_bits,
            ) {
                return Err(DbError::http(422, "Insufficient lock entry proof-of-work"));
            }

            if entry.depth == 0 {
                if let Some(allowed_root) = bucket.bound_root_slot {
                    if entry.slot != allowed_root {
                        return Err(DbError::http(403, "Bucket restricted to bound_root_slot"));
                    }
                }
            }

            let matched_parent_hash: Option<[u8; 32]> = if entry.depth == 0 {
                entry
                    .verify_entry(&bucket.anchor_id, &bucket.creator_root_pub, req_bits, None)
                    .map_err(|e| DbError::http(422, e))?;
                None
            } else {
                let parent = if let Some(p) = batch_accepted.get(&entry.parent_slot) {
                    p.clone()
                } else {
                    let p_key = bucket_slot_key(bucket_hex, &hex::encode(entry.parent_slot));
                    match entries_tbl.get(p_key.as_str())? {
                        Some(g) => LockEntry::from_wire_bytes(g.value()).map_err(|e| {
                            DbError::Backend(format!("Corrupted stored parent lock entry: {}", e))
                        })?,
                        None => return Ok(LockBatchTxOutcome::MissingParent),
                    }
                };
                entry
                    .verify_entry(
                        &bucket.anchor_id,
                        &bucket.creator_root_pub,
                        req_bits,
                        Some(&parent),
                    )
                    .map_err(|e| DbError::http(422, e))?;
                let parent_hash = parent
                    .entry_hash()
                    .map_err(|e| DbError::Backend(e.to_string()))?;

                // 1-Child-Per-Output rule
                let existing_claim: Option<[u8; 32]> = if let Some(&claimed_slot) =
                    batch_claims.get(&(parent_hash, entry.output_branch))
                {
                    Some(claimed_slot)
                } else {
                    let c_key = output_claim_key(
                        bucket_hex,
                        &hex::encode(parent_hash),
                        entry.output_branch,
                    );
                    match claims_tbl.get(c_key.as_str())? {
                        Some(g) if g.value().len() == 32 => {
                            let mut s = [0u8; 32];
                            s.copy_from_slice(g.value());
                            Some(s)
                        }
                        _ => None,
                    }
                };
                if let Some(claimed_slot) = existing_claim {
                    if claimed_slot != entry.slot {
                        return Ok(LockBatchTxOutcome::OutputBranchClaimed {
                            parent_slot: hex::encode(entry.parent_slot),
                            output_branch: entry.output_branch,
                        });
                    }
                }
                Some(parent_hash)
            };

            let incoming_wire = entry.to_wire_bytes().map_err(|e| DbError::http(400, e))?;
            let incoming_entry_hash = entry.entry_hash().map_err(|e| DbError::http(400, e))?;

            // Intra-batch Write-Once check
            if let Some(prev) = batch_accepted.get(&entry.slot) {
                let prev_wire = prev
                    .to_wire_bytes()
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                if prev_wire[..LOCK_ENTRY_IDENTITY_LEN] == incoming_wire[..LOCK_ENTRY_IDENTITY_LEN]
                {
                    if let Some(parent_hash) = matched_parent_hash {
                        batch_claims.insert((parent_hash, entry.output_branch), entry.slot);
                    }
                    pending_receipts.push(PendingReceipt {
                        kind: LockReceiptKind::FirstWrite,
                        slot: prev.slot,
                        child_lock: prev.child_lock,
                        entry_hash: incoming_entry_hash,
                        write_seq: bucket.write_seq,
                        bucket_head: bucket.bucket_head,
                    });
                    continue;
                }
                let prev_hash = prev
                    .entry_hash()
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                conflict = Some(Box::new(PendingConflict {
                    idx,
                    slot: entry.slot,
                    receipt: PendingReceipt {
                        kind: LockReceiptKind::ConflictSeen,
                        slot: prev.slot,
                        child_lock: prev.child_lock,
                        entry_hash: prev_hash,
                        write_seq: bucket.write_seq,
                        bucket_head: bucket.bucket_head,
                    },
                    stored_hex: hex::encode(prev_wire),
                }));
                break;
            }

            // Durable Write-Once check
            let e_key = bucket_slot_key(bucket_hex, &slot_hex);
            let stored_opt = entries_tbl.get(e_key.as_str())?.map(|g| g.value().to_vec());
            match stored_opt {
                None => {
                    if entry.depth == 0 && is_draining {
                        return Ok(LockBatchTxOutcome::ServerDraining);
                    }
                    if bucket.entry_count >= max_bucket_entries {
                        return Ok(LockBatchTxOutcome::BucketEntryLimitReached);
                    }
                    if used_inodes >= cfg.lock.max_inodes {
                        return Err(DbError::http(507, "Lock inode budget exhausted"));
                    }
                    entries_tbl.insert(e_key.as_str(), incoming_wire.as_slice())?;
                    let file_hex = hex::encode(derive_slot_file_id(&entry.slot, &lock_pub));
                    let f_key = file_index_key(&quarter_str, bucket_hex, &file_hex);
                    file_idx.insert(f_key.as_str(), e_key.as_bytes())?;
                    if let Some(parent_hash) = matched_parent_hash {
                        let c_key = output_claim_key(
                            bucket_hex,
                            &hex::encode(parent_hash),
                            entry.output_branch,
                        );
                        claims_tbl.insert(c_key.as_str(), entry.slot.as_slice())?;
                        batch_claims.insert((parent_hash, entry.output_branch), entry.slot);
                    }
                    bucket.write_seq = bucket.write_seq.saturating_add(1);
                    bucket.bucket_head = compute_bucket_step_head(
                        &bucket.bucket_head,
                        bucket.write_seq,
                        &entry.slot,
                        &incoming_entry_hash,
                    );
                    bucket.entry_count = bucket.entry_count.saturating_add(1);
                    used_inodes = used_inodes.saturating_add(1);

                    pending_receipts.push(PendingReceipt {
                        kind: LockReceiptKind::FirstWrite,
                        slot: entry.slot,
                        child_lock: entry.child_lock,
                        entry_hash: incoming_entry_hash,
                        write_seq: bucket.write_seq,
                        bucket_head: bucket.bucket_head,
                    });
                    batch_accepted.insert(entry.slot, entry.clone());
                }
                Some(stored_bytes) => {
                    if stored_bytes.len() != LOCK_ENTRY_WIRE_LEN {
                        return Err(DbError::Backend(
                            "Corrupted stored LockEntry length".to_string(),
                        ));
                    }
                    let stored_entry = LockEntry::from_wire_bytes(&stored_bytes)
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                    if stored_bytes[..LOCK_ENTRY_IDENTITY_LEN]
                        == incoming_wire[..LOCK_ENTRY_IDENTITY_LEN]
                    {
                        pending_receipts.push(PendingReceipt {
                            kind: LockReceiptKind::FirstWrite,
                            slot: stored_entry.slot,
                            child_lock: stored_entry.child_lock,
                            entry_hash: incoming_entry_hash,
                            write_seq: bucket.write_seq,
                            bucket_head: bucket.bucket_head,
                        });
                        if let Some(parent_hash) = matched_parent_hash {
                            batch_claims.insert(
                                (parent_hash, stored_entry.output_branch),
                                stored_entry.slot,
                            );
                        }
                        batch_accepted.insert(stored_entry.slot, stored_entry);
                    } else {
                        let stored_hash = stored_entry
                            .entry_hash()
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        conflict = Some(Box::new(PendingConflict {
                            idx,
                            slot: entry.slot,
                            receipt: PendingReceipt {
                                kind: LockReceiptKind::ConflictSeen,
                                slot: stored_entry.slot,
                                child_lock: stored_entry.child_lock,
                                entry_hash: stored_hash,
                                write_seq: bucket.write_seq,
                                bucket_head: bucket.bucket_head,
                            },
                            stored_hex: hex::encode(&stored_bytes),
                        }));
                        break;
                    }
                }
            }
        }

        // Persist updated bucket & inode counter
        let b_bytes = serde_json::to_vec(&bucket)?;
        buckets.insert(bucket_hex, b_bytes.as_slice())?;
        meta.insert(LOCK_USED_INODES_META, used_inodes.to_le_bytes().as_slice())?;

        Ok(LockBatchTxOutcome::Committed {
            retain_until_quarter: bucket.retain_until_quarter,
            pending_receipts,
            conflict,
        })
    }

    pub fn get_static_lock_entry(
        &self,
        quarter_str: &str,
        bucket_hex: &str,
        file_hex: &str,
    ) -> Result<Option<Vec<u8>>, DbError> {
        if !quarter_str.is_ascii() || parse_quarter(quarter_str).is_err() {
            return Ok(None);
        }
        if decode_hex_fixed::<32>(bucket_hex).is_err() || decode_hex_fixed::<32>(file_hex).is_err()
        {
            return Ok(None);
        }

        let read_txn = self.raw_db().begin_read()?;
        let file_idx = read_txn.open_table(LOCK_FILE_INDEX)?;
        let entries_tbl = read_txn.open_table(LOCK_ENTRIES)?;

        let f_key = file_index_key(quarter_str, bucket_hex, file_hex);
        let Some(slot_key_guard) = file_idx.get(f_key.as_str())? else {
            return Ok(None);
        };
        let slot_key = std::str::from_utf8(slot_key_guard.value())
            .map_err(|_| DbError::Backend("Corrupted LOCK_FILE_INDEX UTF-8".to_string()))?;
        Ok(entries_tbl.get(slot_key)?.map(|g| g.value().to_vec()))
    }

    /// Purges ONLY entire lock buckets whose immutable retention window + 30-day grace
    /// has strictly elapsed (`now_secs >= bucket_purge_after_secs(retain_until_quarter)`).
    pub fn run_lock_gc(&self, now_secs: u64) -> Result<(usize, u64), DbError> {
        let write_txn = self.raw_db().begin_write()?;
        let (purged_buckets, purged_entries) = {
            let mut meta = write_txn.open_table(SERVER_META)?;
            let mut buckets = write_txn.open_table(LOCK_BUCKETS)?;
            let mut entries_tbl = write_txn.open_table(LOCK_ENTRIES)?;
            let mut claims_tbl = write_txn.open_table(LOCK_OUTPUT_CLAIMS)?;
            let mut file_idx = write_txn.open_table(LOCK_FILE_INDEX)?;
            let mut quarter_idx = write_txn.open_table(LOCK_QUARTER_INDEX)?;

            let mut expired: Vec<(String, u16, String)> = Vec::new();
            for entry in quarter_idx.iter()? {
                let (k, _) = entry?;
                let ks = k.value();
                if let Some((q_str, bucket_hex)) = ks.split_once(':') {
                    if let Ok(q) = q_str.parse::<u16>() {
                        if let Ok(threshold) = bucket_purge_after_secs(q) {
                            if now_secs >= threshold {
                                expired.push((ks.to_string(), q, bucket_hex.to_string()));
                            }
                        }
                    }
                }
            }

            let mut removed_buckets = 0usize;
            let mut removed_entries = 0u64;
            let mut used_inodes = read_used_inodes(&meta)?;

            for (q_key, quarter, bucket_hex) in expired {
                let prefix = bucket_entry_prefix(&bucket_hex);
                let total_removed_inodes =
                    remove_keys_with_prefix(&mut entries_tbl, &prefix)? as u64;
                removed_entries = removed_entries.saturating_add(total_removed_inodes);
                let _ = remove_keys_with_prefix(&mut claims_tbl, &prefix)?;

                if let Ok(quarter_label) = format_quarter(quarter) {
                    let f_prefix = format!("{}/{}/", quarter_label, bucket_hex);
                    let _ = remove_keys_with_prefix(&mut file_idx, &f_prefix)?;
                }

                let _ = buckets.remove(bucket_hex.as_str())?;
                let _ = quarter_idx.remove(q_key.as_str())?;
                used_inodes = used_inodes.saturating_sub(total_removed_inodes);
                removed_buckets += 1;
            }

            meta.insert(LOCK_USED_INODES_META, used_inodes.to_le_bytes().as_slice())?;
            (removed_buckets, removed_entries)
        };
        write_txn.commit()?;
        Ok((purged_buckets, purged_entries))
    }

    pub fn lock_bucket_count_and_inodes(&self) -> Result<(usize, u64), DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let buckets = read_txn.open_table(LOCK_BUCKETS)?;
        let meta = read_txn.open_table(SERVER_META)?;
        let mut count = 0usize;
        for _ in buckets.iter()? {
            count += 1;
        }
        Ok((count, read_used_inodes(&meta)?))
    }

    pub fn get_lock_selftest_cached(&self) -> Result<Option<SelftestReport>, DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        match meta.get(LOCK_SELFTEST_META)? {
            Some(g) => Ok(Some(serde_json::from_slice::<SelftestReport>(g.value())?)),
            None => Ok(None),
        }
    }

    /// Lists active slot wire hexes for diagnostics/testing without exposing private storage internals.
    pub fn lock_entries_in_bucket(
        &self,
        bucket_hex: &str,
    ) -> Result<BTreeMap<String, Vec<u8>>, DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let entries_tbl = read_txn.open_table(LOCK_ENTRIES)?;
        let prefix = bucket_entry_prefix(bucket_hex);
        let mut out = BTreeMap::new();
        for entry in entries_tbl.iter()? {
            let (k, v) = entry?;
            if let Some(slot_hex) = k.value().strip_prefix(&prefix) {
                out.insert(slot_hex.to_string(), v.value().to_vec());
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_anti_amnesia_fails_when_lock_key_deleted_with_active_buckets() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("sync.redb");
        {
            let db = SyncDb::open(&db_path, "").unwrap();
            let write_txn = db.raw_db().begin_write().unwrap();
            {
                let mut buckets = write_txn.open_table(LOCK_BUCKETS).unwrap();
                buckets
                    .insert("aa".repeat(32).as_str(), b"dummy".as_slice())
                    .unwrap();
                let mut meta = write_txn.open_table(SERVER_META).unwrap();
                meta.remove(LOCK_KEY_META).unwrap();
            }
            write_txn.commit().unwrap();
        }
        let err = match SyncDb::open(&db_path, "") {
            Ok(_) => panic!("expected anti-amnesia open failure"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("Anti-amnesia halt"));
    }

    #[test]
    fn test_s01_ticket_pow_extreme_timestamp_no_panic_or_bypass() {
        let dir = TempDir::new().unwrap();
        let db = SyncDb::open(&dir.path().join("sync.redb"), "").unwrap();
        let mut cfg = Config::default();
        cfg.lock.allow_pow_tickets = true;
        cfg.lock.ticket_pow_bits = 8;

        let anchor_id = [0x44; 32];
        let quarter = humoco_proto::encode_quarter(2031, 2).unwrap();
        let now = 1_795_000_000u64;

        for extreme_ts in [1u64 << 63, now.wrapping_add(1u64 << 63), u64::MAX] {
            let err = db
                .issue_genesis_ticket(
                    &cfg,
                    TicketCallerAuth::UnauthenticatedPow,
                    LockTicketRequest {
                        anchor_id,
                        retain_until_quarter: quarter,
                        pow_timestamp: Some(extreme_ts),
                        pow_nonce: Some(0),
                        bound_root_slot: None,
                    },
                    now,
                )
                .unwrap_err();
            assert!(matches!(err, DbError::Http { status: 401, .. }));
        }
    }

    #[test]
    fn test_s01_max_buckets_does_not_suppress_rollback_self_freeze_tombstone() {
        let dir = TempDir::new().unwrap();
        let db = SyncDb::open(&dir.path().join("sync.redb"), "").unwrap();
        let mut cfg = Config::default();
        cfg.lock.max_buckets = 1;

        let quarter = humoco_proto::encode_quarter(2031, 3).unwrap();
        let now = 1_795_000_000u64;

        {
            let write_txn = db.raw_db().begin_write().unwrap();
            {
                let mut buckets = write_txn.open_table(LOCK_BUCKETS).unwrap();
                let b1 = LockBucketRecord {
                    anchor_id: [0x11; 32],
                    retain_until_quarter: quarter,
                    creator_root_pub: [0x22; 32],
                    write_seq: 1,
                    bucket_head: [0x33; 32],
                    bound_root_slot: None,
                    ticket_admitted: true,
                    entry_count: 0,
                    freeze_state: BucketFreezeState::Active,
                };
                buckets
                    .insert(
                        "aa".repeat(32).as_str(),
                        serde_json::to_vec(&b1).unwrap().as_slice(),
                    )
                    .unwrap();
            }
            write_txn.commit().unwrap();
        }

        let lock_sk = {
            let rt = db.raw_db().begin_read().unwrap();
            let meta = rt.open_table(SERVER_META).unwrap();
            load_lock_signing_key_read(&meta).unwrap()
        };
        let lock_pub = lock_sk.verifying_key().to_bytes();
        let aid2 = [0x44; 32];
        let b2 = derive_bucket(&aid2, &lock_pub);
        let mut kr = LockReceipt {
            kind: LockReceiptKind::FirstWrite,
            lock_pub,
            bucket: b2,
            slot: [0x55; 32],
            child_lock: [0x66; 32],
            entry_hash: [0x77; 32],
            retain_until_quarter: quarter,
            write_seq: 1,
            bucket_head: [0x88; 32],
            recipient_nonce: [0x99; 32],
            sig: [0u8; 64],
        };
        kr.sig = lock_sk.sign(&kr.digest()).to_bytes();

        let dummy_sk = SigningKey::from_bytes(&[99u8; 32]);
        let slot = humoco_proto::derive_slot(&aid2, &[0x01; 32]);
        let pow = humoco_proto::solve_lock_pow(&slot, &[0x02; 32], 0, 8, 0, 100_000).unwrap();
        let entry = LockEntry {
            slot,
            parent_slot: [0u8; 32],
            output_branch: 0,
            depth: 0,
            child_lock: [0x02; 32],
            sender_pubkey: dummy_sk.verifying_key().to_bytes(),
            receiver_pubkey_hash: [0x03; 32],
            change_pubkey_hash: None,
            causal_sig: [0u8; 64],
            root_mig_sig: Some([0u8; 64]),
            encrypted_payload: [0u8; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN],
            pow_nonce: pow,
        };

        let (code, body) = db
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid2,
                    bucket: b2,
                    recipient_nonce: [0xAB; 32],
                    entries: vec![entry.to_wire_hex().unwrap()],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: Some(kr),
                },
                now,
            )
            .unwrap();
        assert_eq!(code, 409);
        assert_eq!(body["error"], "bucket_self_frozen");
    }

    #[test]
    fn test_s09_f2_get_static_lock_entry_non_ascii_quarter_no_panic() {
        let dir = TempDir::new().unwrap();
        let db = SyncDb::open(&dir.path().join("sync.redb"), "").unwrap();
        let dummy_hex = "00".repeat(32);

        let res = db.get_static_lock_entry("aäää", &dummy_hex, &dummy_hex);
        assert!(matches!(res, Ok(None)));

        let res2 = db.get_static_lock_entry("äääa", &dummy_hex, &dummy_hex);
        assert!(matches!(res2, Ok(None)));
    }

    #[test]
    fn test_s09_f2_conflict_seen_write_seq_zero_triggers_rollback_tombstone() {
        let dir = TempDir::new().unwrap();
        let db = SyncDb::open(&dir.path().join("sync.redb"), "").unwrap();
        let cfg = Config::default();
        let quarter = humoco_proto::encode_quarter(2031, 3).unwrap();
        let now = 1_795_000_000u64;

        let lock_sk = {
            let rt = db.raw_db().begin_read().unwrap();
            let meta = rt.open_table(SERVER_META).unwrap();
            load_lock_signing_key_read(&meta).unwrap()
        };
        let lock_pub = lock_sk.verifying_key().to_bytes();
        let aid = [0x61; 32];
        let bkt = derive_bucket(&aid, &lock_pub);
        let mut kr = LockReceipt {
            kind: LockReceiptKind::ConflictSeen,
            lock_pub,
            bucket: bkt,
            slot: [0x62; 32],
            child_lock: [0x63; 32],
            entry_hash: [0x64; 32],
            retain_until_quarter: quarter,
            write_seq: 0,
            bucket_head: compute_bucket_init_head(&bkt, quarter),
            recipient_nonce: [0x65; 32],
            sig: [0u8; 64],
        };
        kr.sig = lock_sk.sign(&kr.digest()).to_bytes();

        let dummy_sk = SigningKey::from_bytes(&[77u8; 32]);
        let slot = humoco_proto::derive_slot(&aid, &[0x66; 32]);
        let pow = humoco_proto::solve_lock_pow(&slot, &[0x67; 32], 0, 8, 0, 100_000).unwrap();
        let entry = LockEntry {
            slot,
            parent_slot: [0u8; 32],
            output_branch: 0,
            depth: 0,
            child_lock: [0x67; 32],
            sender_pubkey: dummy_sk.verifying_key().to_bytes(),
            receiver_pubkey_hash: [0x68; 32],
            change_pubkey_hash: None,
            causal_sig: [0u8; 64],
            root_mig_sig: Some([0u8; 64]),
            encrypted_payload: [0u8; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN],
            pow_nonce: pow,
        };

        let (code, body) = db
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt,
                    recipient_nonce: [0xCD; 32],
                    entries: vec![entry.to_wire_hex().unwrap()],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: Some(kr),
                },
                now,
            )
            .unwrap();
        assert_eq!(code, 409);
        assert_eq!(body["error"], "bucket_self_frozen");
    }
}
