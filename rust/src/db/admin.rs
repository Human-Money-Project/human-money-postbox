use std::collections::{BTreeMap, BTreeSet};

use redb::{ReadableTable, ReadableTableMetadata};

use super::maintenance::{admin_member_key, is_ttl_expired};
use super::quota::is_owner_free_pool;
use super::*;
use crate::config::Config;
use crate::crypto::sha256_hex;

impl SyncDb {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn delete_account_in_txn(
        admin_table: &mut redb::Table<&'static str, &'static [u8]>,
        reg_table: &mut redb::Table<&'static str, &'static [u8]>,
        email_idx: &mut redb::Table<&'static str, &'static str>,
        slot_meta: &mut redb::Table<&'static str, &'static [u8]>,
        slot_data: &mut redb::Table<&'static str, &'static [u8]>,
        media_meta: &mut redb::Table<&'static str, &'static [u8]>,
        media_data: &mut redb::Table<&'static str, &'static [u8]>,
        post_acl: &mut redb::Table<&'static str, &'static [u8]>,
        post_inboxes: &mut redb::Table<&'static str, &'static [u8]>,
        pubkey: &str,
        now_secs: u64,
        is_admin_delete: bool,
    ) -> Result<DeleteAccountOutcome, DbError> {
        let reg_rec: Option<RegisteredUserRecord> = match reg_table.get(pubkey)? {
            Some(g) => Some(serde_json::from_slice(g.value())?),
            None => None,
        };

        let mut deleted_account = false;
        let mut retained_suspension = false;
        if let Some(mut rec) = reg_rec {
            if !is_admin_delete && rec.status == AccountStatus::Suspended {
                // Honor GDPR PII/data erasure while keeping an empty Suspended marker + email index
                // to block immediate re-registration under the same pubkey or email.
                rec.encrypted_contact_email = None;
                rec.encrypted_admin_label = None;
                rec.updated_at = now_secs;
                reg_table.insert(pubkey, serde_json::to_vec(&rec)?.as_slice())?;
                retained_suspension = true;
            } else {
                if let Some(ref hmac) = rec.email_hmac {
                    let idx_key = super::users_redeem::email_index_key(hmac, pubkey);
                    let _ = email_idx.remove(idx_key.as_str())?;
                }
                reg_table.remove(pubkey)?;
                deleted_account = true;
            }
        }

        let mut deleted_admin_members = 0usize;
        if is_admin_delete {
            let mut admin_keys = Vec::new();
            for entry in admin_table.iter()? {
                let (k, _) = entry?;
                let ks = k.value();
                if ks == ADMIN_MEDIA_CONFIGURED_KEY {
                    continue;
                }
                if let Some((_, pk)) = ks.split_once(':') {
                    if pk == pubkey {
                        admin_keys.push(ks.to_string());
                    }
                }
            }
            deleted_admin_members = admin_keys.len();
            for ak in admin_keys {
                admin_table.remove(ak.as_str())?;
            }
        }

        let mut slot_keys = Vec::new();
        for entry in slot_meta.iter()? {
            let (k, v) = entry?;
            let meta: SlotMetaRecord = serde_json::from_slice(v.value())?;
            if meta.owner_pubkey == pubkey {
                slot_keys.push(k.value().to_string());
            }
        }
        let deleted_slots = slot_keys.len();
        for k in slot_keys {
            slot_meta.remove(k.as_str())?;
            slot_data.remove(k.as_str())?;
        }

        let mut media_ids = Vec::new();
        for entry in media_meta.iter()? {
            let (k, v) = entry?;
            let meta: MediaMetaRecord = serde_json::from_slice(v.value())?;
            if meta.owner_pubkey == pubkey {
                media_ids.push(k.value().to_string());
            }
        }
        let deleted_media = media_ids.len();
        for mid in media_ids {
            media_meta.remove(mid.as_str())?;
            media_data.remove(mid.as_str())?;
        }
        let had_post_inbox = post_inboxes.remove(pubkey)?.is_some();
        let _ = post_acl.remove(pubkey)?;

        Ok(DeleteAccountOutcome {
            deleted_slots: deleted_slots + usize::from(had_post_inbox),
            deleted_media,
            deleted_account,
            deleted_admin_members,
            retained_suspension,
        })
    }

    fn delete_account_with_mode(
        &self,
        pubkey: &str,
        now_secs: u64,
        is_admin_delete: bool,
    ) -> Result<DeleteAccountOutcome, DbError> {
        let write_txn = self.db.begin_write()?;
        let outcome = {
            let mut admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let mut email_idx = write_txn.open_table(EMAIL_INDEX)?;
            let mut slot_meta = write_txn.open_table(SLOT_META)?;
            let mut slot_data = write_txn.open_table(SLOT_DATA)?;
            let mut media_meta = write_txn.open_table(MEDIA_META)?;
            let mut media_data = write_txn.open_table(MEDIA_DATA)?;
            let mut post_acl = write_txn.open_table(POST_ACL)?;
            let mut post_inboxes = write_txn.open_table(POST_INBOXES)?;
            Self::delete_account_in_txn(
                &mut admin_table,
                &mut reg_table,
                &mut email_idx,
                &mut slot_meta,
                &mut slot_data,
                &mut media_meta,
                &mut media_data,
                &mut post_acl,
                &mut post_inboxes,
                pubkey,
                now_secs,
                is_admin_delete,
            )?
        };
        write_txn.commit()?;
        Ok(outcome)
    }

    /// Cheap read-only check whether a pubkey has any membership, registration, slot, media,
    /// or post mailbox footprint. Used to avoid burning write txns/fsyncs for random unknown keys.
    pub fn has_pubkey_footprint(&self, pubkey: &str) -> Result<bool, DbError> {
        let read_txn = self.db.begin_read()?;
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        if Self::has_any_raw_admin_membership(&admin_table, pubkey)? {
            return Ok(true);
        }
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        if reg_table.get(pubkey)?.is_some() {
            return Ok(true);
        }
        let post_acl = read_txn.open_table(POST_ACL)?;
        if post_acl.get(pubkey)?.is_some() {
            return Ok(true);
        }
        let post_inboxes = read_txn.open_table(POST_INBOXES)?;
        if post_inboxes.get(pubkey)?.is_some() {
            return Ok(true);
        }
        let slot_meta = read_txn.open_table(SLOT_META)?;
        for entry in slot_meta.iter()? {
            let (_, v) = entry?;
            let meta: SlotMetaRecord = serde_json::from_slice(v.value())?;
            if meta.owner_pubkey == pubkey {
                return Ok(true);
            }
        }
        let media_meta = read_txn.open_table(MEDIA_META)?;
        for entry in media_meta.iter()? {
            let (_, v) = entry?;
            let meta: MediaMetaRecord = serde_json::from_slice(v.value())?;
            if meta.owner_pubkey == pubkey {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Read-only authorization/ownership pre-check for `DELETE` slot/media so unauthenticated
    /// random keypairs do not force `NONCES` write txns/fsyncs, while ex-members who still own
    /// leftover data remain allowed to delete it.
    pub fn can_attempt_delete(
        &self,
        cfg: &Config,
        pubkey: &str,
        channel: &str,
        media_id: Option<&str>,
        now_secs: u64,
    ) -> Result<bool, DbError> {
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        if Self::resolve_member_access_in_txn(&admin_table, &reg_table, cfg, pubkey, now_secs)?
            .is_some_and(|a| a.allowed_channels.contains(channel))
        {
            return Ok(true);
        }
        if channel == "media" {
            let media_meta = read_txn.open_table(MEDIA_META)?;
            if let Some(mid) = media_id {
                if let Some(g) = media_meta.get(mid)? {
                    let meta: MediaMetaRecord = serde_json::from_slice(g.value())?;
                    return Ok(meta.owner_pubkey == pubkey);
                }
                return Ok(false);
            }
            for entry in media_meta.iter()? {
                let (_, v) = entry?;
                let meta: MediaMetaRecord = serde_json::from_slice(v.value())?;
                if meta.owner_pubkey == pubkey {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let slot_meta = read_txn.open_table(SLOT_META)?;
        let key = super::maintenance::slot_key(channel, pubkey);
        if let Some(g) = slot_meta.get(key.as_str())? {
            let meta: SlotMetaRecord = serde_json::from_slice(g.value())?;
            return Ok(meta.owner_pubkey == pubkey);
        }
        Ok(false)
    }

    /// Read-only check whether a pubkey may access `post` (`?post_acl`, `?post_inbox`, `?post_ack`),
    /// optionally allowing drain of a pre-existing inbox even if membership was removed.
    pub fn can_access_post_channel(
        &self,
        cfg: &Config,
        pubkey: &str,
        allow_existing_inbox: bool,
        now_secs: u64,
    ) -> Result<bool, DbError> {
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        if Self::resolve_member_access_in_txn(&admin_table, &reg_table, cfg, pubkey, now_secs)?
            .is_some_and(|a| a.allowed_channels.contains("post"))
        {
            return Ok(true);
        }
        if allow_existing_inbox {
            let post_inboxes = read_txn.open_table(POST_INBOXES)?;
            return Ok(post_inboxes.get(pubkey)?.is_some());
        }
        Ok(false)
    }

    /// Self-service deletion: wipes all blobs and PII, but retains an empty Suspended marker
    /// if the account was suspended so self-deletion cannot bypass an operator ban.
    pub fn delete_account_as_self(
        &self,
        pubkey: &str,
        now_secs: u64,
    ) -> Result<DeleteAccountOutcome, DbError> {
        self.delete_account_with_mode(pubkey, now_secs, false)
    }

    /// Admin deletion: removes all blobs, registered account, email index, and ADMIN_MEMBERS entries.
    pub fn delete_account_as_admin(&self, pubkey: &str) -> Result<DeleteAccountOutcome, DbError> {
        self.delete_account_with_mode(pubkey, 0, true)
    }

    /// Replaces `ADMIN_MEMBERS` for `channel` ONLY.
    /// Hybrid Invariant: Never modifies or deletes `REGISTERED_USERS` or slots owned by registered users!
    pub fn put_admin_members(
        &self,
        cfg: &Config,
        channel: &str,
        pubkeys: &[String],
        now_secs: u64,
    ) -> Result<usize, DbError> {
        if !cfg.mode.enable_admin_app {
            return Err(DbError::http(403, "Admin app member management disabled"));
        }
        let target_set: BTreeSet<String> = pubkeys.iter().cloned().collect();

        let write_txn = self.db.begin_write()?;
        {
            let server_meta = write_txn.open_table(SERVER_META)?;
            let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
            let cfg = effective_cfg.as_ref();
            if target_set.len() > cfg.mode.max_admin_members {
                return Err(DbError::http(
                    507,
                    "Insufficient Storage: Exceeds max_members limit",
                ));
            }
            let mut admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let mut slot_meta = write_txn.open_table(SLOT_META)?;
            let mut slot_data = write_txn.open_table(SLOT_DATA)?;
            let mut media_meta = write_txn.open_table(MEDIA_META)?;
            let mut media_data = write_txn.open_table(MEDIA_DATA)?;
            let mut post_acl = write_txn.open_table(POST_ACL)?;
            let mut post_inboxes = write_txn.open_table(POST_INBOXES)?;

            let prefix = format!("{}:", channel);
            let mut old_pubkeys = Vec::new();
            for entry in admin_table.iter()? {
                let (k, _) = entry?;
                let ks = k.value();
                if let Some(pk) = ks.strip_prefix(&prefix) {
                    if pk != "__configured__" {
                        old_pubkeys.push(pk.to_string());
                    }
                }
            }

            let mut removed_pubkeys = Vec::new();
            for old_pk in old_pubkeys {
                if !target_set.contains(&old_pk) {
                    admin_table.remove(admin_member_key(channel, &old_pk).as_str())?;
                    removed_pubkeys.push(old_pk);
                }
            }

            if channel == "media" {
                admin_table.insert(ADMIN_MEDIA_CONFIGURED_KEY, b"1".as_slice())?;
            }

            let record_bytes = serde_json::to_vec(&AdminMemberRecord {
                created_at: now_secs,
            })?;
            for pk in &target_set {
                let key = admin_member_key(channel, pk);
                if admin_table.get(key.as_str())?.is_none() {
                    admin_table.insert(key.as_str(), record_bytes.as_slice())?;
                }
            }

            // Prune orphaned slots in `channel` (and inherited delta channels) ONLY for removed pubkeys NOT present in REGISTERED_USERS
            let removed_set: BTreeSet<String> = removed_pubkeys.into_iter().collect();
            if !removed_set.is_empty() {
                let matches_pruned_channel = |slot_channel: &str| -> bool {
                    match channel {
                        "card" => slot_channel == "card" || slot_channel == "card_delta",
                        "backup" => slot_channel == "backup" || slot_channel == "backup_delta",
                        other => slot_channel == other,
                    }
                };
                let mut slots_to_delete = Vec::new();
                for entry in slot_meta.iter()? {
                    let (k, v) = entry?;
                    let meta: SlotMetaRecord = serde_json::from_slice(v.value())?;
                    if matches_pruned_channel(&meta.channel)
                        && removed_set.contains(&meta.owner_pubkey)
                    {
                        if reg_table.get(meta.owner_pubkey.as_str())?.is_some() {
                            continue;
                        }
                        let still_authorized = Self::resolve_member_access_in_txn(
                            &admin_table,
                            &reg_table,
                            cfg,
                            &meta.owner_pubkey,
                            now_secs,
                        )?
                        .is_some_and(|a| a.allowed_channels.contains(&meta.channel));
                        if !still_authorized {
                            slots_to_delete.push(k.value().to_string());
                        }
                    }
                }
                for sk in slots_to_delete {
                    slot_meta.remove(sk.as_str())?;
                    slot_data.remove(sk.as_str())?;
                }
                if channel == "post" {
                    for rm_pk in &removed_set {
                        if reg_table.get(rm_pk.as_str())?.is_some() {
                            continue;
                        }
                        let still_authorized = Self::resolve_member_access_in_txn(
                            &admin_table,
                            &reg_table,
                            cfg,
                            rm_pk,
                            now_secs,
                        )?
                        .is_some_and(|a| a.allowed_channels.contains("post"));
                        if !still_authorized {
                            post_acl.remove(rm_pk.as_str())?;
                            post_inboxes.remove(rm_pk.as_str())?;
                        }
                    }
                }
                // Option B: prune `seal` slot ONLY when removed admin_app pubkey has ZERO
                // remaining memberships across all regular channels (and is not registered).
                for rm_pk in &removed_set {
                    if reg_table.get(rm_pk.as_str())?.is_some() {
                        continue;
                    }
                    let still_has_seal = Self::resolve_member_access_in_txn(
                        &admin_table,
                        &reg_table,
                        cfg,
                        rm_pk,
                        now_secs,
                    )?
                    .is_some_and(|a| a.allowed_channels.contains("seal"));
                    if !still_has_seal {
                        let seal_skey = super::maintenance::slot_key("seal", rm_pk);
                        slot_meta.remove(seal_skey.as_str())?;
                        slot_data.remove(seal_skey.as_str())?;
                    }
                }
            }

            // Prune orphaned media when `card` or `media` membership changes (matching PHP sync.php)
            if channel == "card" || channel == "media" {
                let mut media_auth_cache: BTreeMap<String, bool> = BTreeMap::new();
                let mut media_to_del = Vec::new();
                for entry in media_meta.iter()? {
                    let (k, v) = entry?;
                    let m: MediaMetaRecord = serde_json::from_slice(v.value())?;
                    let allowed = if let Some(&cached) = media_auth_cache.get(&m.owner_pubkey) {
                        cached
                    } else {
                        let ok = if reg_table.get(m.owner_pubkey.as_str())?.is_some() {
                            true
                        } else {
                            Self::resolve_member_access_in_txn(
                                &admin_table,
                                &reg_table,
                                cfg,
                                &m.owner_pubkey,
                                now_secs,
                            )?
                            .is_some_and(|a| a.allowed_channels.contains("media"))
                        };
                        media_auth_cache.insert(m.owner_pubkey.clone(), ok);
                        ok
                    };
                    if !allowed {
                        media_to_del.push(k.value().to_string());
                    }
                }
                for mid in media_to_del {
                    media_meta.remove(mid.as_str())?;
                    media_data.remove(mid.as_str())?;
                }
            }
        }
        write_txn.commit()?;
        Ok(target_set.len())
    }

    pub fn build_admin_index(
        &self,
        cfg: &Config,
    ) -> Result<(Vec<SyncIndexEntry>, String), DbError> {
        let now_secs = crate::crypto::unix_now();
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        let slot_meta = read_txn.open_table(SLOT_META)?;

        let mut entries = Vec::new();
        if cfg.mode.enable_admin_app {
            let mut owner_access_cache: BTreeMap<String, Option<EffectiveAccess>> = BTreeMap::new();
            for entry in slot_meta.iter()? {
                let (_, v) = entry?;
                let meta: SlotMetaRecord = serde_json::from_slice(v.value())?;
                if !matches!(meta.channel.as_str(), "card" | "card_delta" | "wot") {
                    continue;
                }
                // Hybrid invariant: ONLY admin_app member slots appear in index.json!
                let auth_channel = if meta.channel == "card_delta" {
                    "card"
                } else {
                    meta.channel.as_str()
                };
                let key = admin_member_key(auth_channel, &meta.owner_pubkey);
                if admin_table.get(key.as_str())?.is_some() {
                    if !owner_access_cache.contains_key(&meta.owner_pubkey) {
                        let resolved = Self::resolve_member_access_in_txn(
                            &admin_table,
                            &reg_table,
                            cfg,
                            &meta.owner_pubkey,
                            now_secs,
                        )?;
                        owner_access_cache.insert(meta.owner_pubkey.clone(), resolved);
                    }
                    let Some(resolved) = owner_access_cache
                        .get(&meta.owner_pubkey)
                        .and_then(|opt| opt.as_ref())
                    else {
                        continue;
                    };
                    let ttl_days = resolved
                        .profile
                        .channels
                        .get(&meta.channel)
                        .map(|q| q.ttl_days)
                        .unwrap_or(0);
                    if is_ttl_expired(meta.mtime, ttl_days, now_secs) {
                        continue;
                    }
                    entries.push(SyncIndexEntry {
                        id: meta.owner_pubkey,
                        channel: meta.channel,
                        mtime: meta.mtime,
                        size: meta.size,
                        etag: Some(meta.etag),
                    });
                }
            }
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id).then(a.channel.cmp(&b.channel)));
        let json_bytes = serde_json::to_vec(&entries)?;
        let etag = sha256_hex(&json_bytes);
        Ok((entries, etag))
    }

    pub fn admin_status(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<AdminStatusResponse, DbError> {
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        let slot_meta = read_txn.open_table(SLOT_META)?;
        let media_meta = read_txn.open_table(MEDIA_META)?;
        let post_acl = read_txn.open_table(POST_ACL)?;
        let post_inboxes = read_txn.open_table(POST_INBOXES)?;
        let quarter_idx = read_txn.open_table(LOCK_QUARTER_INDEX)?;
        let lock_buckets = read_txn.open_table(LOCK_BUCKETS)?;
        let lock_entries = read_txn.open_table(LOCK_ENTRIES)?;

        let mut admin_unique_pks = BTreeSet::new();
        for entry in admin_table.iter()? {
            let (k, _) = entry?;
            if k.value() == ADMIN_MEDIA_CONFIGURED_KEY {
                continue;
            }
            if let Some((_, pk)) = k.value().split_once(':') {
                admin_unique_pks.insert(pk.to_string());
            }
        }
        let registered_users_count = reg_table.len()? as usize;

        let mut used_bytes = 0u64;
        let mut free_pool_used_bytes = 0u64;
        let mut slot_count = 0usize;
        let mut channel_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut channel_bytes: BTreeMap<String, u64> = BTreeMap::new();
        let mut owner_free_cache: BTreeMap<String, bool> = BTreeMap::new();

        for entry in slot_meta.iter()? {
            let (_, v) = entry?;
            let meta: SlotMetaRecord = serde_json::from_slice(v.value())?;
            let sz = meta.size as u64;
            slot_count += 1;
            used_bytes = used_bytes.saturating_add(sz);
            *channel_counts.entry(meta.channel.clone()).or_insert(0) += 1;
            *channel_bytes.entry(meta.channel.clone()).or_insert(0) = channel_bytes
                .get(&meta.channel)
                .copied()
                .unwrap_or(0)
                .saturating_add(sz);
            if is_owner_free_pool(
                cfg,
                &admin_table,
                &reg_table,
                &mut owner_free_cache,
                &meta.owner_pubkey,
                now_secs,
            )? {
                free_pool_used_bytes = free_pool_used_bytes.saturating_add(sz);
            }
        }

        for entry in media_meta.iter()? {
            let (_, v) = entry?;
            let m: MediaMetaRecord = serde_json::from_slice(v.value())?;
            let sz = m.size as u64;
            slot_count += 1;
            used_bytes = used_bytes.saturating_add(sz);
            *channel_counts.entry("media".to_string()).or_insert(0) += 1;
            *channel_bytes.entry("media".to_string()).or_insert(0) = channel_bytes
                .get("media")
                .copied()
                .unwrap_or(0)
                .saturating_add(sz);
            if is_owner_free_pool(
                cfg,
                &admin_table,
                &reg_table,
                &mut owner_free_cache,
                &m.owner_pubkey,
                now_secs,
            )? {
                free_pool_used_bytes = free_pool_used_bytes.saturating_add(sz);
            }
        }
        for entry in post_acl.iter()? {
            let (k, v) = entry?;
            let sz = v.value().len() as u64;
            used_bytes = used_bytes.saturating_add(sz);
            *channel_bytes.entry("post".to_string()).or_insert(0) = channel_bytes
                .get("post")
                .copied()
                .unwrap_or(0)
                .saturating_add(sz);
            if is_owner_free_pool(
                cfg,
                &admin_table,
                &reg_table,
                &mut owner_free_cache,
                k.value(),
                now_secs,
            )? {
                free_pool_used_bytes = free_pool_used_bytes.saturating_add(sz);
            }
        }
        for entry in post_inboxes.iter()? {
            let (k, v) = entry?;
            let sz = v.value().len() as u64;
            used_bytes = used_bytes.saturating_add(sz);
            slot_count += 1;
            *channel_counts.entry("post".to_string()).or_insert(0) += 1;
            *channel_bytes.entry("post".to_string()).or_insert(0) = channel_bytes
                .get("post")
                .copied()
                .unwrap_or(0)
                .saturating_add(sz);
            if is_owner_free_pool(
                cfg,
                &admin_table,
                &reg_table,
                &mut owner_free_cache,
                k.value(),
                now_secs,
            )? {
                free_pool_used_bytes = free_pool_used_bytes.saturating_add(sz);
            }
        }

        let max_bytes = cfg.max_total_bytes();
        let soft_limit_bytes = cfg.soft_limit_bytes();
        let max_user_bytes = cfg
            .profiles
            .get(&cfg.mode.admin_app_profile)
            .map(|p| p.max_total_bytes)
            .unwrap_or(25 * 1024 * 1024);

        let max_active_lock_quarter = quarter_idx
            .last()?
            .and_then(|(k, _)| {
                k.value()
                    .split(':')
                    .next()
                    .and_then(|q| q.parse::<u16>().ok())
            })
            .filter(|&q| !crate::locks::is_quarter_retention_expired(q, now_secs));

        let mut lock_used_buckets = 0u64;
        let mut lock_frozen_buckets = 0u64;
        for entry in lock_buckets.iter()? {
            let (_, v) = entry?;
            lock_used_buckets = lock_used_buckets.saturating_add(1);
            if let Ok(rec) = serde_json::from_slice::<crate::locks::LockBucketRecord>(v.value()) {
                if matches!(
                    rec.freeze_state,
                    crate::locks::BucketFreezeState::SelfFrozen { .. }
                ) {
                    lock_frozen_buckets = lock_frozen_buckets.saturating_add(1);
                }
            }
        }
        let lock_used_inodes = lock_entries.len()?;
        let lock_selftest_passed = if cfg.lock.enabled {
            server_meta
                .get(crate::locks::LOCK_SELFTEST_META)?
                .and_then(|g| {
                    serde_json::from_slice::<crate::locks::SelftestReport>(g.value()).ok()
                })
                .map(|r| r.all_passed)
        } else {
            None
        };

        Ok(AdminStatusResponse {
            used_bytes,
            max_bytes,
            soft_limit_bytes,
            soft_warning: used_bytes >= soft_limit_bytes,
            slot_count,
            channel_counts,
            channel_bytes,
            admin_pubkey: self.effective_admin_pubkey(cfg).unwrap_or_default(),
            max_members: cfg.mode.max_admin_members,
            max_user_bytes,
            admin_members_count: admin_unique_pks.len(),
            registered_users_count,
            free_pool_used_bytes,
            free_pool_max_bytes: cfg.max_free_pool_bytes(),
            protocol_version: crate::SYNC_PROTOCOL_VERSION,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            runtime: "rust".to_string(),
            max_active_lock_quarter,
            lock_used_inodes,
            lock_max_inodes: cfg.lock.max_inodes,
            lock_used_buckets,
            lock_max_buckets: cfg.lock.max_buckets,
            lock_frozen_buckets,
            lock_selftest_passed,
            ops: None,
        })
    }

    pub fn user_pool_breakdown(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<UserPoolBreakdown, DbError> {
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        let grace_secs = (cfg.storage.downgrade_grace_days as u64).saturating_mul(86_400);

        let mut free_users_count = 0usize;
        let mut profile_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();

        for entry in reg_table.iter()? {
            let (_, v) = entry?;
            let rec: RegisteredUserRecord = serde_json::from_slice(v.value())?;
            let in_grace = rec
                .valid_until
                .is_some_and(|exp| now_secs > exp && now_secs <= exp.saturating_add(grace_secs));
            let eff_profile = if rec
                .valid_until
                .is_some_and(|exp| now_secs > exp.saturating_add(grace_secs))
            {
                &cfg.mode.default_public_profile
            } else {
                &rec.profile
            };
            *profile_counts.entry(eff_profile.clone()).or_insert(0) += 1;
            if rec.status == AccountStatus::Suspended {
                *status_counts.entry("suspended".to_string()).or_insert(0) += 1;
            } else if in_grace {
                *status_counts.entry("grace".to_string()).or_insert(0) += 1;
            } else {
                *status_counts.entry("active".to_string()).or_insert(0) += 1;
            }
            if rec.status == AccountStatus::Active
                && cfg
                    .profiles
                    .get(eff_profile)
                    .is_some_and(|p| p.is_free_pool)
            {
                free_users_count += 1;
            }
        }

        Ok(UserPoolBreakdown {
            free_users_count,
            max_free_users: cfg.storage.max_free_users,
            profile_counts,
            status_counts,
        })
    }

    pub fn load_notification_state(&self) -> Result<NotificationState, DbError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        match meta.get(NOTIFICATIONS_STATE_META)? {
            Some(g) => Ok(serde_json::from_slice(g.value())?),
            None => Ok(NotificationState::default()),
        }
    }

    pub fn save_notification_state(&self, state: &NotificationState) -> Result<(), DbError> {
        let encoded = serde_json::to_vec(state)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut meta = write_txn.open_table(SERVER_META)?;
            meta.insert(NOTIFICATIONS_STATE_META, encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn load_release_update_state(&self) -> Result<crate::update::ReleaseUpdateState, DbError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        match meta.get(RELEASE_UPDATE_STATE_META)? {
            Some(g) => Ok(serde_json::from_slice(g.value())?),
            None => Ok(crate::update::ReleaseUpdateState::default()),
        }
    }

    pub fn save_release_update_state(
        &self,
        state: &crate::update::ReleaseUpdateState,
    ) -> Result<(), DbError> {
        let encoded = serde_json::to_vec(state)?;
        let write_txn = self.db.begin_write()?;
        {
            let mut meta = write_txn.open_table(SERVER_META)?;
            meta.insert(RELEASE_UPDATE_STATE_META, encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn list_admin_members_summary(&self) -> Result<Vec<AdminMemberSummary>, DbError> {
        let read_txn = self.db.begin_read()?;
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        let slot_meta = read_txn.open_table(SLOT_META)?;
        let media_meta = read_txn.open_table(MEDIA_META)?;
        let post_acl = read_txn.open_table(POST_ACL)?;
        let post_inboxes = read_txn.open_table(POST_INBOXES)?;

        let mut member_channels: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for entry in admin_table.iter()? {
            let (k, _) = entry?;
            let ks = k.value();
            if ks == ADMIN_MEDIA_CONFIGURED_KEY {
                continue;
            }
            if let Some((ch, pk)) = ks.split_once(':') {
                member_channels
                    .entry(pk.to_string())
                    .or_default()
                    .insert(ch.to_string());
            }
        }
        if member_channels.is_empty() {
            return Ok(Vec::new());
        }

        let owners: BTreeSet<String> = member_channels.keys().cloned().collect();
        let usage = quota::collect_storage_usage_by_owner(
            &slot_meta,
            &media_meta,
            &post_acl,
            &post_inboxes,
            Some(&owners),
        )?;

        let mut out = Vec::with_capacity(member_channels.len());
        for (pk, channels) in member_channels {
            let reg_rec: Option<RegisteredUserRecord> = match reg_table.get(pk.as_str())? {
                Some(g) => Some(serde_json::from_slice(g.value())?),
                None => None,
            };
            let is_registered = reg_rec.is_some();
            let is_suspended = reg_rec
                .as_ref()
                .is_some_and(|r| r.status == AccountStatus::Suspended);
            let stats = usage.get(&pk).copied().unwrap_or_default();
            out.push(AdminMemberSummary {
                pubkey: pk,
                channels: channels.into_iter().collect(),
                used_bytes: stats.used_bytes,
                slot_count: stats.slot_count,
                media_count: stats.media_count,
                is_registered,
                is_suspended,
            });
        }
        out.sort_by(|a, b| {
            b.used_bytes
                .cmp(&a.used_bytes)
                .then_with(|| a.pubkey.cmp(&b.pubkey))
        });
        Ok(out)
    }
}
