use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rand::rngs::OsRng;
use rand::RngCore;
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use zeroize::{Zeroize, Zeroizing};

use crate::config::Config;
use crate::crypto::{RevocationNotice, NONCE_TTL_SECS};

mod admin;
mod config_access;
mod maintenance;
mod media;
pub(crate) mod post_inbox;
mod quota;
mod slots;
mod types;
mod users_redeem;

pub use types::*;

pub(crate) const SERVER_META: TableDefinition<&str, &[u8]> = TableDefinition::new("server_meta");
pub(crate) const ADMIN_LABEL_SALT_META: &str = "admin_label_salt";
pub(crate) const BOOTSTRAPPED_ADMIN_PUBKEY_META: &str = "bootstrapped_admin_pubkey";
pub(crate) const NOTIFICATIONS_STATE_META: &str = "notifications_state";
pub(crate) const RELEASE_UPDATE_STATE_META: &str = "release_update_state";
pub(crate) const AUDIT_LOG_META: &str = "audit_log";
const AUDIT_LOG_MAX_ENTRIES: usize = 100;
pub(crate) const NONCES: TableDefinition<&str, u64> = TableDefinition::new("nonces");
pub(crate) const ADMIN_MEMBERS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("admin_members");
pub(super) const ADMIN_MEDIA_CONFIGURED_KEY: &str = "media:__configured__";
pub(crate) const REGISTERED_USERS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("registered_users");
pub(super) const EMAIL_INDEX: TableDefinition<&str, &str> = TableDefinition::new("email_index");
pub(super) const SLOT_META: TableDefinition<&str, &[u8]> = TableDefinition::new("slot_meta");
pub(super) const SLOT_DATA: TableDefinition<&str, &[u8]> = TableDefinition::new("slot_data");
pub(super) const MEDIA_META: TableDefinition<&str, &[u8]> = TableDefinition::new("media_meta");
pub(super) const MEDIA_DATA: TableDefinition<&str, &[u8]> = TableDefinition::new("media_data");
pub(super) const POST_ACL: TableDefinition<&str, &[u8]> = TableDefinition::new("post_acl");
pub(super) const POST_INBOXES: TableDefinition<&str, &[u8]> = TableDefinition::new("post_inboxes");
pub(super) const REDEEM_CODES: TableDefinition<&str, &[u8]> = TableDefinition::new("redeem_codes");
pub(super) const USED_ACTION_JTIS: TableDefinition<&str, u64> =
    TableDefinition::new("used_action_jtis");

pub(crate) const LOCK_BUCKETS: TableDefinition<&str, &[u8]> = TableDefinition::new("lock_buckets");
pub(crate) const LOCK_ENTRIES: TableDefinition<&str, &[u8]> = TableDefinition::new("lock_entries");
pub(crate) const LOCK_OUTPUT_CLAIMS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("lock_output_claims");
pub(crate) const LOCK_FILE_INDEX: TableDefinition<&str, &[u8]> =
    TableDefinition::new("lock_file_index");
pub(crate) const LOCK_QUARTER_INDEX: TableDefinition<&str, &[u8]> =
    TableDefinition::new("lock_quarter_index");
pub(crate) const LOCK_TICKET_QUOTA: TableDefinition<&str, (u64, u32)> =
    TableDefinition::new("lock_ticket_quota");

pub struct SyncDb {
    db: Database,
    pepper: [u8; 32],
    fallback_drop_pub: String,
    bootstrapped_admin_pubkey: parking_lot::RwLock<Option<String>>,
}

impl Drop for SyncDb {
    fn drop(&mut self) {
        self.pepper.zeroize();
    }
}

impl SyncDb {
    pub fn open(db_path: &Path, config_pepper_hex: &str) -> Result<Self, DbError> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                let parent_existed = parent.exists();
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                if !parent_existed {
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
                }
            }
        }
        let db = Database::create(db_path)?;
        #[cfg(unix)]
        fs::set_permissions(db_path, fs::Permissions::from_mode(0o600))?;

        let write_txn = db.begin_write()?;
        let mut pepper = [0u8; 32];
        let mut bootstrapped_admin_pubkey: Option<String> = None;
        {
            let mut server_meta = write_txn.open_table(SERVER_META)?;
            let _ = write_txn.open_table(NONCES)?;
            let _ = write_txn.open_table(ADMIN_MEMBERS)?;
            let _ = write_txn.open_table(REGISTERED_USERS)?;
            let _ = write_txn.open_table(EMAIL_INDEX)?;
            let _ = write_txn.open_table(SLOT_META)?;
            let _ = write_txn.open_table(SLOT_DATA)?;
            let _ = write_txn.open_table(MEDIA_META)?;
            let _ = write_txn.open_table(MEDIA_DATA)?;
            let _ = write_txn.open_table(POST_ACL)?;
            let _ = write_txn.open_table(POST_INBOXES)?;
            let _ = write_txn.open_table(REDEEM_CODES)?;
            let _ = write_txn.open_table(USED_ACTION_JTIS)?;
            let lock_buckets = write_txn.open_table(LOCK_BUCKETS)?;
            let _ = write_txn.open_table(LOCK_ENTRIES)?;
            let _ = write_txn.open_table(LOCK_OUTPUT_CLAIMS)?;
            let _ = write_txn.open_table(LOCK_FILE_INDEX)?;
            let _ = write_txn.open_table(LOCK_QUARTER_INDEX)?;
            let _ = write_txn.open_table(LOCK_TICKET_QUOTA)?;

            // Anti-Amnesia guard (SPEC Section 6.1): if lock buckets exist, the persistent
            // lock signing keypair MUST already exist inside redb.
            let lock_key_len = server_meta.get("lock_key")?.map(|g| g.value().len());
            match lock_key_len {
                Some(len) => {
                    if len != 32 {
                        return Err(DbError::Backend(
                            "Corrupted SERVER_META['lock_key'] length".to_string(),
                        ));
                    }
                }
                None => {
                    if !lock_buckets.is_empty()? {
                        return Err(DbError::Backend(
                            "Anti-amnesia halt: lock buckets exist in DB but lock_key is missing"
                                .to_string(),
                        ));
                    }
                    let mut sk_bytes = Zeroizing::new([0u8; 32]);
                    OsRng.fill_bytes(sk_bytes.as_mut());
                    server_meta.insert("lock_key", sk_bytes.as_slice())?;
                }
            }

            if !config_pepper_hex.is_empty() {
                let bytes = Zeroizing::new(
                    hex::decode(config_pepper_hex)
                        .map_err(|_| DbError::http(500, "Invalid configured server_pepper_hex"))?,
                );
                let hash = blake3::hash(&bytes);
                pepper.copy_from_slice(hash.as_bytes());
            } else {
                let existing = server_meta
                    .get("pepper")?
                    .map(|g| Zeroizing::new(g.value().to_vec()));
                if let Some(raw) = existing {
                    if raw.len() == 32 {
                        pepper.copy_from_slice(&raw);
                    } else {
                        let hash = blake3::hash(&raw);
                        pepper.copy_from_slice(hash.as_bytes());
                    }
                } else {
                    OsRng.fill_bytes(&mut pepper);
                    server_meta.insert("pepper", pepper.as_slice())?;
                }
            }

            if server_meta.get(ADMIN_LABEL_SALT_META)?.is_none() {
                let mut salt_bytes = [0u8; 16];
                OsRng.fill_bytes(&mut salt_bytes);
                let salt_hex = hex::encode(salt_bytes);
                server_meta.insert(ADMIN_LABEL_SALT_META, salt_hex.as_bytes())?;
            }

            if let Some(raw) = server_meta.get(BOOTSTRAPPED_ADMIN_PUBKEY_META)? {
                let s = std::str::from_utf8(raw.value()).map_err(|_| {
                    DbError::Backend(
                        "Corrupted SERVER_META['bootstrapped_admin_pubkey']".to_string(),
                    )
                })?;
                let pk = s.trim().to_ascii_lowercase();
                if !crate::config::is_hex_exact(&pk, 64) {
                    return Err(DbError::Backend(
                        "Corrupted SERVER_META['bootstrapped_admin_pubkey']".to_string(),
                    ));
                }
                let decoded = hex::decode(&pk).map_err(|_| {
                    DbError::Backend(
                        "Corrupted SERVER_META['bootstrapped_admin_pubkey']".to_string(),
                    )
                })?;
                let arr: [u8; 32] = decoded.try_into().map_err(|_| {
                    DbError::Backend(
                        "Corrupted SERVER_META['bootstrapped_admin_pubkey']".to_string(),
                    )
                })?;
                ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|_| {
                    DbError::Backend(
                        "Corrupted SERVER_META['bootstrapped_admin_pubkey']".to_string(),
                    )
                })?;
                bootstrapped_admin_pubkey = Some(pk);
            };
        }
        write_txn.commit()?;

        let derived_sk_bytes = Zeroizing::new(blake3::derive_key(
            "humoco-sync server-drop-pub v1",
            &pepper,
        ));
        let derived_vk = ed25519_dalek::SigningKey::from_bytes(&derived_sk_bytes).verifying_key();
        let fallback_drop_pub = hex::encode(derived_vk.as_bytes());

        Ok(Self {
            db,
            pepper,
            fallback_drop_pub,
            bootstrapped_admin_pubkey: parking_lot::RwLock::new(bootstrapped_admin_pubkey),
        })
    }

    pub fn pepper(&self) -> &[u8; 32] {
        &self.pepper
    }

    pub(crate) fn raw_db(&self) -> &Database {
        &self.db
    }

    /// Returns the effective operator pubkey (`config.toml` always takes precedence over
    /// the write-once DB-bootstrapped pubkey saved via `/admin`).
    pub fn effective_admin_pubkey(&self, cfg: &Config) -> Option<String> {
        if !cfg.server.admin_pubkey.is_empty() {
            Some(cfg.server.admin_pubkey.clone())
        } else {
            self.bootstrapped_admin_pubkey.read().clone()
        }
    }

    pub fn has_bootstrapped_admin_pubkey(&self) -> bool {
        self.bootstrapped_admin_pubkey.read().is_some()
    }

    pub(crate) fn set_cached_bootstrapped_admin_pubkey(&self, pubkey_hex: String) {
        *self.bootstrapped_admin_pubkey.write() = Some(pubkey_hex);
    }

    pub fn effective_drop_pub(&self, cfg: &Config) -> String {
        self.effective_admin_pubkey(cfg)
            .unwrap_or_else(|| self.fallback_drop_pub.clone())
    }

    pub fn check_and_consume_nonce(&self, nonce_hex: &str, now_secs: u64) -> Result<bool, DbError> {
        let write_txn = self.db.begin_write()?;
        let inserted = {
            let mut table = write_txn.open_table(NONCES)?;
            let existing = table.get(nonce_hex)?.map(|g| g.value());
            if let Some(exp) = existing {
                if exp >= now_secs {
                    false
                } else {
                    table.insert(nonce_hex, now_secs.saturating_add(NONCE_TTL_SECS))?;
                    true
                }
            } else {
                table.insert(nonce_hex, now_secs.saturating_add(NONCE_TTL_SECS))?;
                true
            }
        };
        write_txn.commit()?;
        Ok(inserted)
    }

    pub fn is_action_jti_used(&self, jti: &str, now_secs: u64) -> Result<bool, DbError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(USED_ACTION_JTIS)?;
        Ok(table.get(jti)?.is_some_and(|g| g.value() >= now_secs))
    }

    pub fn consume_action_jti(&self, jti: &str, exp: u64, now_secs: u64) -> Result<bool, DbError> {
        let write_txn = self.db.begin_write()?;
        let fresh = {
            let mut table = write_txn.open_table(USED_ACTION_JTIS)?;
            let prev_opt = table.get(jti)?.map(|g| g.value());
            if let Some(prev_exp) = prev_opt {
                if prev_exp >= now_secs {
                    false
                } else {
                    table.insert(jti, exp)?;
                    true
                }
            } else {
                table.insert(jti, exp)?;
                true
            }
        };
        write_txn.commit()?;
        Ok(fresh)
    }

    pub fn get_revocation(&self) -> Result<Option<RevocationNotice>, DbError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SERVER_META)?;
        if let Some(guard) = table.get("revocation")? {
            let notice: RevocationNotice = serde_json::from_slice(guard.value())?;
            Ok(Some(notice))
        } else {
            Ok(None)
        }
    }

    pub fn set_revocation(&self, notice: Option<&RevocationNotice>) -> Result<(), DbError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(SERVER_META)?;
            match notice {
                Some(n) => {
                    let json = serde_json::to_vec(n)?;
                    table.insert("revocation", json.as_slice())?;
                }
                None => {
                    let _ = table.remove("revocation")?;
                }
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn admin_label_salt(&self) -> Result<String, DbError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SERVER_META)?;
        match table.get(ADMIN_LABEL_SALT_META)? {
            Some(g) => String::from_utf8(g.value().to_vec())
                .map_err(|_| DbError::Backend("Invalid admin_label_salt encoding".to_string())),
            None => Err(DbError::Backend(
                "Missing admin_label_salt in SERVER_META".to_string(),
            )),
        }
    }

    pub(crate) fn append_audit_log_in_txn(
        server_meta: &mut redb::Table<&'static str, &'static [u8]>,
        actor: &str,
        action: &str,
        target: &str,
        detail: &str,
        now_secs: u64,
    ) -> Result<(), DbError> {
        let mut entries: Vec<AuditLogEntry> = match server_meta.get(AUDIT_LOG_META)? {
            Some(g) => serde_json::from_slice(g.value()).unwrap_or_default(),
            None => Vec::new(),
        };
        let next_id = entries.last().map(|e| e.id.saturating_add(1)).unwrap_or(1);
        entries.push(AuditLogEntry {
            id: next_id,
            timestamp: now_secs,
            actor: actor.chars().take(32).collect(),
            action: action.chars().take(64).collect(),
            target: target.chars().take(64).collect(),
            detail: detail.chars().take(240).collect(),
        });
        if entries.len() > AUDIT_LOG_MAX_ENTRIES {
            let drain_count = entries.len() - AUDIT_LOG_MAX_ENTRIES;
            entries.drain(0..drain_count);
        }
        let encoded = serde_json::to_vec(&entries)?;
        server_meta.insert(AUDIT_LOG_META, encoded.as_slice())?;
        Ok(())
    }

    pub fn append_audit_log(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: &str,
        now_secs: u64,
    ) -> Result<(), DbError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut server_meta = write_txn.open_table(SERVER_META)?;
            Self::append_audit_log_in_txn(
                &mut server_meta,
                actor,
                action,
                target,
                detail,
                now_secs,
            )?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn list_audit_log(&self) -> Result<Vec<AuditLogEntry>, DbError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(SERVER_META)?;
        let mut entries: Vec<AuditLogEntry> = match table.get(AUDIT_LOG_META)? {
            Some(g) => serde_json::from_slice(g.value())?,
            None => Vec::new(),
        };
        entries.reverse();
        Ok(entries)
    }
}
