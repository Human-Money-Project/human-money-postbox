use std::collections::HashMap;

use redb::ReadableTable;

use super::*;
use crate::config::Config;

impl SyncDb {
    /// Background maintenance: prunes expired nonces, expired JTIs, expired TTL slots/media,
    /// completes overdue paid -> free downgrades past `downgrade_grace_days`, and purges
    /// inactive active free-pool accounts together with their remaining slots and media blobs.
    pub fn run_maintenance(&self, cfg: &Config, now_secs: u64) -> Result<(), DbError> {
        let write_txn = self.db.begin_write()?;
        {
            let server_meta = write_txn.open_table(SERVER_META)?;
            let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
            let cfg = effective_cfg.as_ref();
            let admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let mut email_idx = write_txn.open_table(EMAIL_INDEX)?;
            let mut nonces = write_txn.open_table(NONCES)?;
            let mut jtis = write_txn.open_table(USED_ACTION_JTIS)?;
            let mut slot_meta = write_txn.open_table(SLOT_META)?;
            let mut slot_data = write_txn.open_table(SLOT_DATA)?;
            let mut media_meta = write_txn.open_table(MEDIA_META)?;
            let mut media_data = write_txn.open_table(MEDIA_DATA)?;

            // 1. Expired nonces
            let mut expired_nonces = Vec::new();
            for entry in nonces.iter()? {
                let (k, v) = entry?;
                if v.value() < now_secs {
                    expired_nonces.push(k.value().to_string());
                }
            }
            for k in expired_nonces {
                nonces.remove(k.as_str())?;
            }

            // 2. Expired action JTIs
            let mut expired_jtis = Vec::new();
            for entry in jtis.iter()? {
                let (k, v) = entry?;
                if v.value() < now_secs {
                    expired_jtis.push(k.value().to_string());
                }
            }
            for k in expired_jtis {
                jtis.remove(k.as_str())?;
            }

            // 3. Finalize overdue downgrades after grace period
            let default_prof = &cfg.mode.default_public_profile;
            let default_stores_email = cfg
                .profiles
                .get(default_prof)
                .ok_or_else(|| {
                    DbError::http(
                        500,
                        format!("Missing configured default profile '{}'", default_prof),
                    )
                })?
                .store_contact_email;
            let grace_secs = (cfg.storage.downgrade_grace_days as u64).saturating_mul(86_400);
            let mut updates = Vec::new();
            for entry in reg_table.iter()? {
                let (k, v) = entry?;
                let mut rec: RegisteredUserRecord = serde_json::from_slice(v.value())?;
                if let Some(exp) = rec.valid_until {
                    if rec.profile != *default_prof && now_secs > exp.saturating_add(grace_secs) {
                        rec.profile = default_prof.clone();
                        rec.valid_until = None;
                        rec.updated_at = now_secs;
                        if !default_stores_email {
                            rec.encrypted_contact_email = None;
                        }
                        updates.push((k.value().to_string(), serde_json::to_vec(&rec)?));
                    }
                }
            }
            for (k, v) in updates {
                reg_table.insert(k.as_str(), v.as_slice())?;
            }

            // 4. Prune expired slots & media by TTL
            let mut exp_slots = Vec::new();
            for entry in slot_meta.iter()? {
                let (k, v) = entry?;
                let m: SlotMetaRecord = serde_json::from_slice(v.value())?;
                let ttl_days = Self::effective_channel_ttl_days_in_txn(
                    &admin_table,
                    &reg_table,
                    cfg,
                    &m.owner_pubkey,
                    &m.channel,
                    now_secs,
                )?;
                if is_ttl_expired(m.mtime, ttl_days, now_secs) {
                    exp_slots.push(k.value().to_string());
                }
            }
            for k in exp_slots {
                slot_meta.remove(k.as_str())?;
                slot_data.remove(k.as_str())?;
            }

            let mut exp_media = Vec::new();
            for entry in media_meta.iter()? {
                let (k, v) = entry?;
                let m: MediaMetaRecord = serde_json::from_slice(v.value())?;
                let ttl_days = Self::effective_channel_ttl_days_in_txn(
                    &admin_table,
                    &reg_table,
                    cfg,
                    &m.owner_pubkey,
                    "media",
                    now_secs,
                )?;
                if is_ttl_expired(m.created_at, ttl_days, now_secs) {
                    exp_media.push(k.value().to_string());
                }
            }
            for k in exp_media {
                media_meta.remove(k.as_str())?;
                media_data.remove(k.as_str())?;
            }

            // 5. Prune inactive active free-pool accounts (including remaining slots & media)
            //    after inactive_free_account_days
            if cfg.storage.inactive_free_account_days > 0 {
                let inactive_secs =
                    (cfg.storage.inactive_free_account_days as u64).saturating_mul(86_400);
                #[derive(Default)]
                struct OwnerAssets {
                    slot_keys: Vec<String>,
                    media_ids: Vec<String>,
                    latest_write_ts: u64,
                }
                let mut owner_assets: HashMap<String, OwnerAssets> = HashMap::new();
                for entry in slot_meta.iter()? {
                    let (k, v) = entry?;
                    let m: SlotMetaRecord = serde_json::from_slice(v.value())?;
                    let assets = owner_assets.entry(m.owner_pubkey).or_default();
                    assets.slot_keys.push(k.value().to_string());
                    assets.latest_write_ts = assets.latest_write_ts.max(m.mtime);
                }
                for entry in media_meta.iter()? {
                    let (k, v) = entry?;
                    let m: MediaMetaRecord = serde_json::from_slice(v.value())?;
                    let assets = owner_assets.entry(m.owner_pubkey).or_default();
                    assets.media_ids.push(k.value().to_string());
                    // Intentionally exclude last_access_at so foreign reads never keep dead accounts alive.
                    assets.latest_write_ts = assets.latest_write_ts.max(m.created_at);
                }

                let mut to_remove: Vec<(String, Option<String>)> = Vec::new();
                for entry in reg_table.iter()? {
                    let (_, v) = entry?;
                    let rec: RegisteredUserRecord = serde_json::from_slice(v.value())?;
                    if rec.status != AccountStatus::Active {
                        continue;
                    }
                    if rec.valid_until.is_some() {
                        continue;
                    }
                    if !cfg
                        .profiles
                        .get(&rec.profile)
                        .is_some_and(|p| p.is_free_pool)
                    {
                        continue;
                    }
                    if Self::has_any_raw_admin_membership(&admin_table, &rec.pubkey)? {
                        continue;
                    }
                    let latest_write_ts = owner_assets
                        .get(&rec.pubkey)
                        .map_or(0, |a| a.latest_write_ts);
                    let last_seen = rec
                        .last_activity_at
                        .max(rec.updated_at)
                        .max(rec.created_at)
                        .max(latest_write_ts);
                    if now_secs >= last_seen.saturating_add(inactive_secs) {
                        to_remove.push((rec.pubkey, rec.email_hmac));
                    }
                }
                for (pk, email_hmac) in to_remove {
                    reg_table.remove(pk.as_str())?;
                    if let Some(hmac) = email_hmac {
                        let matches = email_idx
                            .get(hmac.as_str())?
                            .is_some_and(|g| g.value() == pk.as_str());
                        if matches {
                            email_idx.remove(hmac.as_str())?;
                        }
                    }
                    if let Some(assets) = owner_assets.remove(&pk) {
                        for skey in assets.slot_keys {
                            slot_meta.remove(skey.as_str())?;
                            slot_data.remove(skey.as_str())?;
                        }
                        for mid in assets.media_ids {
                            media_meta.remove(mid.as_str())?;
                            media_data.remove(mid.as_str())?;
                        }
                    }
                }
            }
        }
        write_txn.commit()?;
        let _ = self.run_lock_gc(now_secs)?;
        Ok(())
    }
}

pub(super) fn is_ttl_expired(ts: u64, ttl_days: u32, now_secs: u64) -> bool {
    ttl_days > 0 && ts.saturating_add((ttl_days as u64).saturating_mul(86_400)) < now_secs
}

pub(super) fn admin_member_key(channel: &str, pubkey: &str) -> String {
    format!("{}:{}", channel, pubkey)
}

pub(super) fn slot_key(channel: &str, slot_id: &str) -> String {
    format!("{}:{}", channel, slot_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn open_test_db() -> (TempDir, SyncDb, Config) {
        let dir = TempDir::new().expect("create temp dir");
        let mut cfg = Config::default();
        cfg.server.db_path = dir.path().join("maint.redb");
        cfg.server.admin_pubkey = "a".repeat(64);
        cfg.normalize();
        let db =
            SyncDb::open(&cfg.server.db_path, &cfg.server.server_pepper_hex).expect("open sync db");
        (dir, db, cfg)
    }

    #[test]
    fn inactive_free_account_days_zero_disables_pruning() {
        let (_dir, db, mut cfg) = open_test_db();
        cfg.storage.inactive_free_account_days = 0;
        let pk = "1".repeat(64);
        let t0 = 1_700_000_000u64;
        db.register_or_upgrade_user(&cfg, &pk, "free", None, None, "pow", t0)
            .unwrap();

        db.run_maintenance(&cfg, t0 + 365 * 86_400).unwrap();
        assert!(db.get_registered_user(&pk).unwrap().is_some());
    }

    #[test]
    fn maintenance_removes_only_matching_email_index_entry() {
        let (_dir, db, cfg) = open_test_db();
        let stale_pk = "2".repeat(64);
        let other_pk = "3".repeat(64);
        let shared_hmac = "f".repeat(64);
        let t0 = 1_700_000_000u64;

        db.register_or_upgrade_user(
            &cfg,
            &stale_pk,
            "free",
            Some("stale-idx@example.org"),
            None,
            "email",
            t0,
        )
        .unwrap();
        db.register_or_upgrade_user(&cfg, &other_pk, "free", None, None, "pow", t0 + 80 * 86_400)
            .unwrap();

        // Point a separate stale record's email_hmac at an EMAIL_INDEX row owned by `other_pk`.
        let conflict_stale_pk = "4".repeat(64);
        db.register_or_upgrade_user(&cfg, &conflict_stale_pk, "free", None, None, "email", t0)
            .unwrap();
        {
            let write_txn = db.db.begin_write().unwrap();
            {
                let mut reg = write_txn.open_table(REGISTERED_USERS).unwrap();
                let mut rec: RegisteredUserRecord = serde_json::from_slice(
                    reg.get(conflict_stale_pk.as_str())
                        .unwrap()
                        .unwrap()
                        .value(),
                )
                .unwrap();
                rec.email_hmac = Some(shared_hmac.clone());
                reg.insert(
                    conflict_stale_pk.as_str(),
                    serde_json::to_vec(&rec).unwrap().as_slice(),
                )
                .unwrap();

                let mut idx = write_txn.open_table(EMAIL_INDEX).unwrap();
                idx.insert(shared_hmac.as_str(), other_pk.as_str()).unwrap();
            }
            write_txn.commit().unwrap();
        }

        let stale_hmac = crate::crypto::hmac_email(db.pepper(), "stale-idx@example.org");
        db.run_maintenance(&cfg, t0 + 90 * 86_400).unwrap();

        assert!(db.get_registered_user(&stale_pk).unwrap().is_none());
        assert!(db
            .get_registered_user(&conflict_stale_pk)
            .unwrap()
            .is_none());
        let read_txn = db.db.begin_read().unwrap();
        let idx = read_txn.open_table(EMAIL_INDEX).unwrap();
        assert!(
            idx.get(stale_hmac.as_str()).unwrap().is_none(),
            "matching EMAIL_INDEX entry for purged user must be removed"
        );
        assert_eq!(
            idx.get(shared_hmac.as_str())
                .unwrap()
                .map(|g| g.value().to_string()),
            Some(other_pk),
            "EMAIL_INDEX entry owned by another pubkey must be preserved"
        );
    }
}
