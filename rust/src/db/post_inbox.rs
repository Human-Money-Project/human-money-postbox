use std::collections::BTreeSet;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use redb::ReadableTable;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::*;
use crate::config::Config;
use crate::crypto::sha256_hex;
use crate::sync_routes::parse_json_strict;

pub const POST_INBOX_TTL_DAYS: u32 = 90;
pub const POST_INBOX_MAX_ENTRIES: usize = 128;
pub const POST_INBOX_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
pub const POST_INBOX_MAX_ENTRY_BYTES: usize = 524_288;
pub const POST_INBOX_PERSONAL_MAX_ENTRIES: usize = 16;
pub const POST_INBOX_PERSONAL_MAX_BYTES: usize = 2 * 1024 * 1024;
pub const POST_INBOX_OPEN_TOKEN_MAX_ENTRIES: usize = 16;
pub const POST_INBOX_OPEN_TOKEN_PER_IP_MAX_ENTRIES: usize = 8;
pub const POST_INBOX_OPEN_TOKEN_MAX_BYTES: usize = 1_048_576;
pub const POST_ACL_MAX_TICKET_HASHES: usize = 2_000;
pub const POST_ACL_MAX_OPEN_TOKEN_HASHES: usize = 2;
pub const POST_ACL_MAX_BODY_BYTES: usize = 256 * 1024;
pub const POST_ACK_MAX_TAGS: usize = 64;

pub const POST_SLOT_MAGIC: &[u8; 8] = b"HMPOST02";
pub const POST_DB_MAGIC: &[u8; 10] = b"HMPOSTDB1\0";
pub const POST_SLOT_HEADER_BYTES: usize = 10;
pub const POST_ENTRY_HEADER_BYTES: usize = 76;
pub const POST_BOX_MAX_TIER_BYTES: usize =
    POST_INBOX_MAX_ENTRY_BYTES - POST_SLOT_HEADER_BYTES - POST_ENTRY_HEADER_BYTES; // 524_202
pub const POST_BOX_TIERS: [usize; 5] = [4_096, 16_384, 65_536, 262_144, POST_BOX_MAX_TIER_BYTES];

pub const POST_SOURCE_PERSONAL: u8 = 0;
pub const POST_SOURCE_OPEN_TOKEN: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPostAcl {
    pub salt: [u8; 16],
    pub ticket_hashes: Vec<[u8; 16]>,
    pub open_token_hashes: Vec<[u8; 16]>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPostInboxEntry {
    pub received_at: u64,
    pub source_kind: u8,
    pub source_hash16: [u8; 16],
    pub tag16: [u8; 16],
    pub raw_entry: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredPostInbox {
    pub entries: Vec<StoredPostInboxEntry>,
}

impl StoredPostInbox {
    pub fn total_payload_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.raw_entry.len()).sum()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PutPostAclRequest {
    salt_b64: String,
    ticket_hashes_hex: Vec<String>,
    open_token_hashes_hex: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PostSaltResponse {
    pub salt_b64: String,
    pub max_entry_bytes: usize,
}

#[derive(Debug, Serialize)]
pub struct PostDepositOutcome {
    pub tag_hex: String,
    pub idempotent: bool,
    pub space_low: bool,
}

fn is_inbox_space_low(
    entry_count: usize,
    total_bytes: usize,
    max_entries: usize,
    max_total_bytes: usize,
) -> bool {
    entry_count.saturating_mul(4) >= max_entries.saturating_mul(3)
        || total_bytes.saturating_mul(4) >= max_total_bytes.saturating_mul(3)
}

fn resolve_post_inbox_limits(profile: &crate::config::ProfileConfig) -> (usize, usize) {
    let q = profile.channels.get("post");
    let max_entries = q
        .and_then(|c| c.max_user_count)
        .filter(|&v| v > 0)
        .unwrap_or(POST_INBOX_MAX_ENTRIES);
    let max_total_bytes = q
        .and_then(|c| c.max_user_bytes)
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| v > 0)
        .unwrap_or(POST_INBOX_MAX_TOTAL_BYTES);
    (max_entries, max_total_bytes)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PostAckRequest {
    tags: Vec<String>,
}

fn decode_hex_exact<const N: usize>(raw: &str) -> Result<[u8; N], DbError> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DbError::http(400, "Invalid hex identifier length or chars"));
    }
    let bytes = hex::decode(trimmed).map_err(|_| DbError::http(400, "Invalid hex encoding"))?;
    bytes
        .try_into()
        .map_err(|_| DbError::http(400, "Invalid hex byte length"))
}

fn decode_salt_b64_16(raw: &str) -> Result<[u8; 16], DbError> {
    if raw.len() != 22 {
        return Err(DbError::http(
            400,
            "salt_b64 must be 22-char unpadded base64url",
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(raw.as_bytes())
        .map_err(|_| DbError::http(400, "Invalid salt_b64 base64url"))?;
    decoded
        .try_into()
        .map_err(|_| DbError::http(400, "salt_b64 must decode to 16 bytes"))
}

pub fn decode_post_ticket_raw(raw_header: &str) -> Result<Vec<u8>, ()> {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return Err(());
    }
    let bytes = if (trimmed.len() == 32 || trimmed.len() == 64)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        hex::decode(trimmed).map_err(|_| ())?
    } else {
        URL_SAFE_NO_PAD.decode(trimmed.as_bytes()).map_err(|_| ())?
    };
    if !(16..=64).contains(&bytes.len()) {
        return Err(());
    }
    Ok(bytes)
}

pub fn validate_post_entry_wire(raw: &[u8]) -> Result<[u8; 16], DbError> {
    if raw.len() < POST_ENTRY_HEADER_BYTES {
        return Err(DbError::http(
            400,
            "PostBoxEntry shorter than 76-byte header",
        ));
    }
    let ct_len = u32::from_be_bytes([raw[72], raw[73], raw[74], raw[75]]) as usize;
    if !POST_BOX_TIERS.contains(&ct_len) {
        return Err(DbError::http(
            400,
            "PostBoxEntry ct_len not in allowed tiers",
        ));
    }
    if raw.len() != POST_ENTRY_HEADER_BYTES + ct_len {
        return Err(DbError::http(400, "PostBoxEntry length mismatch"));
    }
    let mut tag16 = [0u8; 16];
    tag16.copy_from_slice(&raw[56..72]);
    Ok(tag16)
}

fn match_ticket_in_acl(acl: &StoredPostAcl, raw_ticket: &[u8]) -> Option<(u8, [u8; 16])> {
    let digest = Sha256::digest(raw_ticket);
    let mut hash16 = [0u8; 16];
    hash16.copy_from_slice(&digest[..16]);

    let mut matched_personal = false;
    for candidate in &acl.ticket_hashes {
        if bool::from(candidate.ct_eq(&hash16)) {
            matched_personal = true;
        }
    }
    let mut matched_open = false;
    for candidate in &acl.open_token_hashes {
        if bool::from(candidate.ct_eq(&hash16)) {
            matched_open = true;
        }
    }
    if matched_personal {
        Some((POST_SOURCE_PERSONAL, hash16))
    } else if matched_open {
        Some((POST_SOURCE_OPEN_TOKEN, hash16))
    } else {
        None
    }
}

pub(crate) fn resolve_post_ttl_secs(profile: &crate::config::ProfileConfig) -> u64 {
    let days = profile
        .channels
        .get("post")
        .map(|q| q.ttl_days)
        .unwrap_or(90);
    let effective_days = if days == 0 { 90 } else { days };
    (effective_days as u64).saturating_mul(86_400)
}

pub(crate) fn prune_expired_post_entries(
    entries: &mut Vec<StoredPostInboxEntry>,
    now_secs: u64,
    ttl_secs: u64,
) -> bool {
    let before = entries.len();
    entries.retain(|e| now_secs.saturating_sub(e.received_at) < ttl_secs);
    entries.len() != before
}

pub(crate) fn encode_stored_post_inbox(inbox: &StoredPostInbox) -> Result<Vec<u8>, DbError> {
    let count = u16::try_from(inbox.entries.len())
        .map_err(|_| DbError::Backend("Inbox entry count overflow".to_string()))?;
    let payload_total: usize = inbox
        .entries
        .iter()
        .map(|e| 29usize.saturating_add(e.raw_entry.len()))
        .sum();
    let mut out = Vec::with_capacity(12 + payload_total);
    out.extend_from_slice(POST_DB_MAGIC);
    out.extend_from_slice(&count.to_be_bytes());
    for entry in &inbox.entries {
        let raw_len = u32::try_from(entry.raw_entry.len())
            .map_err(|_| DbError::Backend("Inbox entry size overflow".to_string()))?;
        out.extend_from_slice(&entry.received_at.to_be_bytes());
        out.push(entry.source_kind);
        out.extend_from_slice(&entry.source_hash16);
        out.extend_from_slice(&raw_len.to_be_bytes());
        out.extend_from_slice(&entry.raw_entry);
    }
    Ok(out)
}

pub(crate) fn decode_stored_post_inbox(raw: &[u8]) -> Result<StoredPostInbox, DbError> {
    if raw.len() < 12 || &raw[..10] != POST_DB_MAGIC {
        return Err(DbError::Backend(
            "Corrupt stored post inbox header".to_string(),
        ));
    }
    let count = u16::from_be_bytes([raw[10], raw[11]]) as usize;
    let mut pos = 12usize;
    let mut entries = Vec::with_capacity(count.min(POST_INBOX_MAX_ENTRIES));
    for _ in 0..count {
        if pos.saturating_add(29) > raw.len() {
            return Err(DbError::Backend(
                "Truncated stored post inbox entry header".to_string(),
            ));
        }
        let received_at = u64::from_be_bytes(
            raw[pos..pos + 8]
                .try_into()
                .map_err(|_| DbError::Backend("Corrupt post inbox timestamp".to_string()))?,
        );
        let source_kind = raw[pos + 8];
        let mut source_hash16 = [0u8; 16];
        source_hash16.copy_from_slice(&raw[pos + 9..pos + 25]);
        let raw_len =
            u32::from_be_bytes([raw[pos + 25], raw[pos + 26], raw[pos + 27], raw[pos + 28]])
                as usize;
        pos += 29;
        if raw_len < POST_ENTRY_HEADER_BYTES || pos.saturating_add(raw_len) > raw.len() {
            return Err(DbError::Backend(
                "Truncated or invalid stored post inbox entry payload".to_string(),
            ));
        }
        let raw_entry = raw[pos..pos + raw_len].to_vec();
        pos += raw_len;
        let mut tag16 = [0u8; 16];
        tag16.copy_from_slice(&raw_entry[56..72]);
        entries.push(StoredPostInboxEntry {
            received_at,
            source_kind,
            source_hash16,
            tag16,
            raw_entry,
        });
    }
    if pos != raw.len() {
        return Err(DbError::Backend(
            "Trailing bytes in stored post inbox".to_string(),
        ));
    }
    Ok(StoredPostInbox { entries })
}

pub(crate) fn encode_hmpost02_inbox(entries: &[&StoredPostInboxEntry]) -> Result<Vec<u8>, DbError> {
    let count = u16::try_from(entries.len())
        .map_err(|_| DbError::Backend("Inbox count overflow".to_string()))?;
    let total_payload: usize = entries.iter().map(|e| e.raw_entry.len()).sum();
    let mut out = Vec::with_capacity(POST_SLOT_HEADER_BYTES + total_payload);
    out.extend_from_slice(POST_SLOT_MAGIC);
    out.extend_from_slice(&count.to_be_bytes());
    for entry in entries {
        out.extend_from_slice(&entry.raw_entry);
    }
    Ok(out)
}

impl SyncDb {
    pub fn put_post_acl(
        &self,
        cfg: &Config,
        pubkey: &str,
        raw_body: &[u8],
        now_secs: u64,
    ) -> Result<(usize, usize), DbError> {
        let req: PutPostAclRequest =
            parse_json_strict(raw_body).map_err(|_| DbError::http(400, "Invalid post_acl JSON"))?;
        let salt = decode_salt_b64_16(&req.salt_b64)?;
        if req.ticket_hashes_hex.len() > POST_ACL_MAX_TICKET_HASHES {
            return Err(DbError::http(400, "Too many ticket_hashes_hex (max 2000)"));
        }
        if req.open_token_hashes_hex.len() > POST_ACL_MAX_OPEN_TOKEN_HASHES {
            return Err(DbError::http(400, "Too many open_token_hashes_hex (max 2)"));
        }

        let mut ticket_set = BTreeSet::new();
        for h in &req.ticket_hashes_hex {
            ticket_set.insert(decode_hex_exact::<16>(h)?);
        }
        let ticket_hashes: Vec<[u8; 16]> = ticket_set.into_iter().collect();

        let mut open_set = BTreeSet::new();
        let mut open_token_hashes = Vec::with_capacity(req.open_token_hashes_hex.len());
        for h in &req.open_token_hashes_hex {
            let parsed = decode_hex_exact::<16>(h)?;
            if open_set.insert(parsed) {
                open_token_hashes.push(parsed);
            }
        }

        let acl = StoredPostAcl {
            salt,
            ticket_hashes,
            open_token_hashes,
            updated_at: now_secs,
        };
        let acl_bytes = serde_json::to_vec(&acl)?;

        let write_txn = self.db.begin_write()?;
        let counts = {
            let server_meta = write_txn.open_table(SERVER_META)?;
            let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
            let cfg = effective_cfg.as_ref();
            let admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let slot_meta = write_txn.open_table(SLOT_META)?;
            let mut media_meta = write_txn.open_table(MEDIA_META)?;
            let mut media_data = write_txn.open_table(MEDIA_DATA)?;
            let mut post_acl = write_txn.open_table(POST_ACL)?;
            let post_inboxes = write_txn.open_table(POST_INBOXES)?;

            let access = Self::resolve_member_access_in_txn(
                &admin_table,
                &reg_table,
                cfg,
                pubkey,
                now_secs,
            )?
            .ok_or_else(|| DbError::http(403, "Forbidden"))?;
            if !access.allowed_channels.contains("post") {
                return Err(DbError::http(403, "Pubkey not authorized for post channel"));
            }

            let old_len = post_acl
                .get(pubkey)?
                .map_or(0u64, |g| g.value().len() as u64);
            let new_len = acl_bytes.len() as u64;
            let delta = new_len.saturating_sub(old_len);
            if delta > 0 {
                super::quota::ensure_quota_with_media_eviction(
                    cfg,
                    &admin_table,
                    &reg_table,
                    &slot_meta,
                    &post_acl,
                    &post_inboxes,
                    &mut media_meta,
                    &mut media_data,
                    pubkey,
                    &access,
                    delta,
                    None,
                    false,
                    now_secs,
                )?;
            }

            post_acl.insert(pubkey, acl_bytes.as_slice())?;
            Self::bump_registered_activity_in_txn(&mut reg_table, pubkey, now_secs)?;
            (acl.ticket_hashes.len(), acl.open_token_hashes.len())
        };
        write_txn.commit()?;
        Ok(counts)
    }

    pub fn get_post_salt(
        &self,
        cfg: &Config,
        pubkey: &str,
        now_secs: u64,
    ) -> Result<Option<PostSaltResponse>, DbError> {
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        let Some(access) =
            Self::resolve_member_access_in_txn(&admin_table, &reg_table, cfg, pubkey, now_secs)?
        else {
            return Ok(None);
        };
        if !access.allowed_channels.contains("post") {
            return Ok(None);
        }
        let post_acl = read_txn.open_table(POST_ACL)?;
        let Some(acl_guard) = post_acl.get(pubkey)? else {
            return Ok(None);
        };
        let acl: StoredPostAcl = serde_json::from_slice(acl_guard.value())?;
        Ok(Some(PostSaltResponse {
            salt_b64: URL_SAFE_NO_PAD.encode(acl.salt),
            max_entry_bytes: POST_INBOX_MAX_ENTRY_BYTES,
        }))
    }

    pub fn deposit_post_entry(
        &self,
        cfg: &Config,
        slot_pubkey: &str,
        raw_ticket_hdr: Option<&str>,
        client_ip: std::net::IpAddr,
        raw_entry: &[u8],
        now_secs: u64,
    ) -> Result<PostDepositOutcome, DbError> {
        if raw_entry.len() > POST_INBOX_MAX_ENTRY_BYTES {
            return Err(DbError::http(413, "Payload too large"));
        }
        if raw_entry.is_empty() {
            return Err(DbError::http(400, "Empty payload"));
        }

        let write_txn = self.db.begin_write()?;
        let outcome = {
            let server_meta = write_txn.open_table(SERVER_META)?;
            let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
            let cfg = effective_cfg.as_ref();
            let admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let slot_meta = write_txn.open_table(SLOT_META)?;
            let mut media_meta = write_txn.open_table(MEDIA_META)?;
            let mut media_data = write_txn.open_table(MEDIA_DATA)?;
            let post_acl = write_txn.open_table(POST_ACL)?;
            let mut post_inboxes = write_txn.open_table(POST_INBOXES)?;

            let access = Self::resolve_member_access_in_txn(
                &admin_table,
                &reg_table,
                cfg,
                slot_pubkey,
                now_secs,
            )?
            .ok_or_else(|| DbError::http(403, "Forbidden"))?;
            if !access.allowed_channels.contains("post") {
                return Err(DbError::http(403, "Forbidden"));
            }
            let Some(acl_guard) = post_acl.get(slot_pubkey)? else {
                return Err(DbError::http(403, "Forbidden"));
            };
            let acl: StoredPostAcl = serde_json::from_slice(acl_guard.value())?;
            let raw_ticket = raw_ticket_hdr
                .and_then(|h| decode_post_ticket_raw(h).ok())
                .ok_or_else(|| DbError::http(403, "Forbidden"))?;
            let (source_kind, mut source_hash16) = match_ticket_in_acl(&acl, &raw_ticket)
                .ok_or_else(|| DbError::http(403, "Forbidden"))?;
            if source_kind == POST_SOURCE_OPEN_TOKEN {
                let norm_ip = crate::ratelimit::rate_limit_ip_key(client_ip).to_string();
                let mut h = Sha256::new();
                h.update(b"HUMOCO_OPEN_IP_V1\0");
                h.update(acl.salt);
                h.update(norm_ip.as_bytes());
                let digest = h.finalize();
                source_hash16.copy_from_slice(&digest[..16]);
            }

            let tag16 = validate_post_entry_wire(raw_entry)?;

            let post_ttl_secs = resolve_post_ttl_secs(&access.profile);
            let mut inbox: StoredPostInbox = match post_inboxes.get(slot_pubkey)? {
                Some(g) => decode_stored_post_inbox(g.value())?,
                None => StoredPostInbox::default(),
            };
            let pruned = prune_expired_post_entries(&mut inbox.entries, now_secs, post_ttl_secs);

            let (max_entries, max_total_bytes) = resolve_post_inbox_limits(&access.profile);

            if inbox.entries.iter().any(|e| e.tag16 == tag16) {
                if pruned {
                    if inbox.entries.is_empty() {
                        post_inboxes.remove(slot_pubkey)?;
                    } else {
                        let bytes = encode_stored_post_inbox(&inbox)?;
                        post_inboxes.insert(slot_pubkey, bytes.as_slice())?;
                    }
                }
                let space_low = source_kind == POST_SOURCE_PERSONAL
                    && is_inbox_space_low(
                        inbox.entries.len(),
                        inbox.total_payload_bytes(),
                        max_entries,
                        max_total_bytes,
                    );
                PostDepositOutcome {
                    tag_hex: hex::encode(tag16),
                    idempotent: true,
                    space_low,
                }
            } else {
                let cur_total_bytes = inbox.total_payload_bytes();
                if inbox.entries.len() >= max_entries {
                    return Err(DbError::http(507, "inbox_full:count"));
                }
                if cur_total_bytes.saturating_add(raw_entry.len()) > max_total_bytes {
                    return Err(DbError::http(507, "inbox_full:bytes"));
                }

                if source_kind == POST_SOURCE_PERSONAL {
                    let mut p_count = 0usize;
                    let mut p_bytes = 0usize;
                    for e in &inbox.entries {
                        if e.source_kind == POST_SOURCE_PERSONAL && e.source_hash16 == source_hash16
                        {
                            p_count += 1;
                            p_bytes = p_bytes.saturating_add(e.raw_entry.len());
                        }
                    }
                    if p_count >= POST_INBOX_PERSONAL_MAX_ENTRIES {
                        return Err(DbError::http(507, "ticket_quota_exceeded:count"));
                    }
                    if p_bytes.saturating_add(raw_entry.len()) > POST_INBOX_PERSONAL_MAX_BYTES {
                        return Err(DbError::http(507, "ticket_quota_exceeded:bytes"));
                    }
                } else {
                    let mut o_count = 0usize;
                    let mut o_bytes = 0usize;
                    let mut o_ip_count = 0usize;
                    for e in &inbox.entries {
                        if e.source_kind == POST_SOURCE_OPEN_TOKEN {
                            o_count += 1;
                            o_bytes = o_bytes.saturating_add(e.raw_entry.len());
                            if e.source_hash16 == source_hash16 {
                                o_ip_count += 1;
                            }
                        }
                    }
                    if o_ip_count >= POST_INBOX_OPEN_TOKEN_PER_IP_MAX_ENTRIES {
                        return Err(DbError::http(429, "open_token_ip_quota_exceeded"));
                    }
                    if o_count >= POST_INBOX_OPEN_TOKEN_MAX_ENTRIES {
                        return Err(DbError::http(507, "open_token_quota_exceeded:count"));
                    }
                    if o_bytes.saturating_add(raw_entry.len()) > POST_INBOX_OPEN_TOKEN_MAX_BYTES {
                        return Err(DbError::http(507, "open_token_quota_exceeded:bytes"));
                    }
                }

                if pruned {
                    if inbox.entries.is_empty() {
                        post_inboxes.remove(slot_pubkey)?;
                    } else {
                        let pruned_bytes = encode_stored_post_inbox(&inbox)?;
                        post_inboxes.insert(slot_pubkey, pruned_bytes.as_slice())?;
                    }
                }
                let old_encoded_len = post_inboxes
                    .get(slot_pubkey)?
                    .map(|g| g.value().len())
                    .unwrap_or(0);
                inbox.entries.push(StoredPostInboxEntry {
                    received_at: now_secs,
                    source_kind,
                    source_hash16,
                    tag16,
                    raw_entry: raw_entry.to_vec(),
                });
                let encoded = encode_stored_post_inbox(&inbox)?;
                let delta_bytes = encoded.len().saturating_sub(old_encoded_len) as u64;

                let is_free_pool = super::quota::is_owner_free_pool(
                    cfg,
                    &admin_table,
                    &reg_table,
                    &mut std::collections::BTreeMap::new(),
                    slot_pubkey,
                    now_secs,
                )?;
                if is_free_pool {
                    if let Err(err) = super::quota::ensure_free_pool_quota_with_media_eviction(
                        cfg,
                        &admin_table,
                        &reg_table,
                        &slot_meta,
                        &post_acl,
                        &post_inboxes,
                        &mut media_meta,
                        &mut media_data,
                        delta_bytes,
                        None,
                        now_secs,
                    ) {
                        return match err {
                            DbError::Http { status: 507, .. } => {
                                Err(DbError::http(507, "inbox_full:bytes"))
                            }
                            other => Err(other),
                        };
                    }
                }
                if let Err(err) = super::quota::ensure_global_storage_quota_with_media_eviction(
                    cfg,
                    &admin_table,
                    &reg_table,
                    &slot_meta,
                    &post_acl,
                    &post_inboxes,
                    &mut media_meta,
                    &mut media_data,
                    is_free_pool,
                    delta_bytes,
                    None,
                    now_secs,
                ) {
                    return match err {
                        DbError::Http { status: 507, .. } => {
                            Err(DbError::http(507, "inbox_full:bytes"))
                        }
                        other => Err(other),
                    };
                }

                post_inboxes.insert(slot_pubkey, encoded.as_slice())?;
                let new_total_bytes = cur_total_bytes.saturating_add(raw_entry.len());
                let space_low = source_kind == POST_SOURCE_PERSONAL
                    && is_inbox_space_low(
                        inbox.entries.len(),
                        new_total_bytes,
                        max_entries,
                        max_total_bytes,
                    );
                PostDepositOutcome {
                    tag_hex: hex::encode(tag16),
                    idempotent: false,
                    space_low,
                }
            }
        };
        write_txn.commit()?;
        Ok(outcome)
    }

    pub fn get_post_inbox(
        &self,
        cfg: &Config,
        pubkey: &str,
        now_secs: u64,
    ) -> Result<(Vec<u8>, String), DbError> {
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        let post_inboxes = read_txn.open_table(POST_INBOXES)?;

        let access =
            Self::resolve_member_access_in_txn(&admin_table, &reg_table, cfg, pubkey, now_secs)?
                .ok_or_else(|| DbError::http(403, "Forbidden"))?;
        if !access.allowed_channels.contains("post") {
            return Err(DbError::http(403, "Pubkey not authorized for post channel"));
        }

        let inbox: StoredPostInbox = match post_inboxes.get(pubkey)? {
            Some(g) => decode_stored_post_inbox(g.value())?,
            None => StoredPostInbox::default(),
        };
        let post_ttl_secs = resolve_post_ttl_secs(&access.profile);
        let valid_entries: Vec<&StoredPostInboxEntry> = inbox
            .entries
            .iter()
            .filter(|e| now_secs.saturating_sub(e.received_at) < post_ttl_secs)
            .collect();
        let hmpost02 = encode_hmpost02_inbox(&valid_entries)?;
        let etag = sha256_hex(&hmpost02);
        Ok((hmpost02, etag))
    }

    pub fn ack_post_entries(
        &self,
        cfg: &Config,
        pubkey: &str,
        raw_body: &[u8],
        now_secs: u64,
    ) -> Result<usize, DbError> {
        let req: PostAckRequest =
            parse_json_strict(raw_body).map_err(|_| DbError::http(400, "Invalid post_ack JSON"))?;
        if req.tags.len() > POST_ACK_MAX_TAGS {
            return Err(DbError::http(400, "Too many tags in post_ack (max 64)"));
        }
        let mut ack_set = BTreeSet::new();
        for t in &req.tags {
            ack_set.insert(decode_hex_exact::<16>(t)?);
        }

        let write_txn = self.db.begin_write()?;
        let acked = {
            let server_meta = write_txn.open_table(SERVER_META)?;
            let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
            let cfg = effective_cfg.as_ref();
            let admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let mut post_inboxes = write_txn.open_table(POST_INBOXES)?;

            let access = Self::resolve_member_access_in_txn(
                &admin_table,
                &reg_table,
                cfg,
                pubkey,
                now_secs,
            )?
            .ok_or_else(|| DbError::http(403, "Forbidden"))?;
            if !access.allowed_channels.contains("post") {
                return Err(DbError::http(403, "Pubkey not authorized for post channel"));
            }

            let existing_inbox = post_inboxes
                .get(pubkey)?
                .map(|g| decode_stored_post_inbox(g.value()))
                .transpose()?;
            let post_ttl_secs = resolve_post_ttl_secs(&access.profile);
            let mut acked_count = 0usize;
            if let Some(mut inbox) = existing_inbox {
                let pruned =
                    prune_expired_post_entries(&mut inbox.entries, now_secs, post_ttl_secs);
                let before = inbox.entries.len();
                inbox.entries.retain(|e| !ack_set.contains(&e.tag16));
                acked_count = before - inbox.entries.len();
                if inbox.entries.is_empty() {
                    post_inboxes.remove(pubkey)?;
                } else if acked_count > 0 || pruned {
                    let encoded = encode_stored_post_inbox(&inbox)?;
                    post_inboxes.insert(pubkey, encoded.as_slice())?;
                }
            }
            Self::bump_registered_activity_in_txn(&mut reg_table, pubkey, now_secs)?;
            acked_count
        };
        write_txn.commit()?;
        Ok(acked)
    }
}
