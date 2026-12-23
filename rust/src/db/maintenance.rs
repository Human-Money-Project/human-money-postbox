use std::collections::HashMap;

use redb::ReadableTable;

use super::*;
use crate::config::Config;

const REDEEM_CODE_PRUNE_AGE_SECS: u64 = 30 * 86_400;

impl SyncDb {
    /// Lightweight read-only check used by `GET /health`.
    pub fn health_check(&self) -> Result<(), DbError> {
        let read_txn = self.db.begin_read()?;
        let _ = read_txn.open_table(SERVER_META)?;
        Ok(())
    }

    /// Background maintenance: prunes expired nonces, expired JTIs, expired TTL slots/media/post,
    /// completes overdue paid -> free downgrades past `downgrade_grace_days`, normalizes any
    /// legacy `valid_until` on the default public profile, prunes old expired/exhausted redeem
    /// codes, and purges inactive active free-pool accounts together with their remaining assets.
    ///
    /// Uses single-pass scans for `SLOT_META` and `MEDIA_META`, skips `write_txn.commit()` when
    /// nothing changed (zero unnecessary SSD fsync), and skips `run_lock_gc()` unless the earliest
    /// indexed quarter is actually retention-expired.
    pub fn run_maintenance(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<MaintenanceReport, DbError> {
        let mut report = MaintenanceReport::default();
        let needs_lock_gc: bool;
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
            let mut post_acl = write_txn.open_table(POST_ACL)?;
            let mut post_inboxes = write_txn.open_table(POST_INBOXES)?;
            let mut redeem_codes = write_txn.open_table(REDEEM_CODES)?;
            let mut ticket_quota = write_txn.open_table(LOCK_TICKET_QUOTA)?;
            let quarter_idx = write_txn.open_table(LOCK_QUARTER_INDEX)?;

            needs_lock_gc = quarter_idx
                .first()?
                .and_then(|(k, _)| {
                    k.value()
                        .split(':')
                        .next()
                        .and_then(|q| q.parse::<u16>().ok())
                })
                .is_some_and(|q| crate::locks::is_quarter_retention_expired(q, now_secs));

            // 1. Expired nonces
            let mut expired_nonces = Vec::new();
            for entry in nonces.iter()? {
                let (k, v) = entry?;
                if v.value() < now_secs {
                    expired_nonces.push(k.value().to_string());
                }
            }
            report.pruned_nonces = expired_nonces.len();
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
            report.pruned_jtis = expired_jtis.len();
            for k in expired_jtis {
                jtis.remove(k.as_str())?;
            }

            // 3. Finalize overdue downgrades after grace period + normalize default-profile expiry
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
                    if rec.profile == *default_prof {
                        rec.valid_until = None;
                        rec.updated_at = now_secs;
                        if !default_stores_email {
                            rec.encrypted_contact_email = None;
                        }
                        report.normalized_free_expiries += 1;
                        updates.push((k.value().to_string(), serde_json::to_vec(&rec)?));
                    } else if now_secs > exp.saturating_add(grace_secs) {
                        rec.profile = default_prof.clone();
                        rec.valid_until = None;
                        rec.updated_at = now_secs;
                        if !default_stores_email {
                            rec.encrypted_contact_email = None;
                        }
                        report.finalized_downgrades += 1;
                        updates.push((k.value().to_string(), serde_json::to_vec(&rec)?));
                    }
                }
            }
            for (k, v) in updates {
                reg_table.insert(k.as_str(), v.as_slice())?;
            }

            // 4. Single-pass scan for SLOT_META & MEDIA_META: TTL pruning + owner asset index
            #[derive(Default)]
            struct OwnerAssets {
                slot_keys: Vec<String>,
                media_ids: Vec<String>,
                latest_write_ts: u64,
            }
            let track_inactive = cfg.storage.inactive_free_account_days > 0;
            let mut owner_assets: HashMap<String, OwnerAssets> = HashMap::new();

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
                } else if track_inactive {
                    let assets = owner_assets.entry(m.owner_pubkey).or_default();
                    assets.slot_keys.push(k.value().to_string());
                    assets.latest_write_ts = assets.latest_write_ts.max(m.mtime);
                }
            }
            report.pruned_slots = exp_slots.len();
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
                } else if track_inactive {
                    let assets = owner_assets.entry(m.owner_pubkey).or_default();
                    assets.media_ids.push(k.value().to_string());
                    // Intentionally exclude last_access_at so foreign reads never keep dead accounts alive.
                    assets.latest_write_ts = assets.latest_write_ts.max(m.created_at);
                }
            }
            report.pruned_media = exp_media.len();
            for k in exp_media {
                media_meta.remove(k.as_str())?;
                media_data.remove(k.as_str())?;
            }

            // 4b. Prune expired post inbox entries using profile TTL (floor 90d, preserving
            //     longer TTL for temporarily suspended or disabled-gate non-default profiles).
            let mut post_updates: Vec<(String, Option<Vec<u8>>)> = Vec::new();
            for entry in post_inboxes.iter()? {
                let (k, v) = entry?;
                let owner_pk = k.value();
                let ttl_days = Self::effective_channel_ttl_days_in_txn(
                    &admin_table,
                    &reg_table,
                    cfg,
                    owner_pk,
                    "post",
                    now_secs,
                )?;
                let post_ttl_secs = (if ttl_days == 0 {
                    super::post_inbox::POST_INBOX_TTL_DAYS
                } else {
                    ttl_days
                } as u64)
                    .saturating_mul(86_400);
                let mut inbox = super::post_inbox::decode_stored_post_inbox(v.value())?;
                if super::post_inbox::prune_expired_post_entries(
                    &mut inbox.entries,
                    now_secs,
                    post_ttl_secs,
                ) {
                    if inbox.entries.is_empty() {
                        post_updates.push((k.value().to_string(), None));
                    } else {
                        post_updates.push((
                            k.value().to_string(),
                            Some(super::post_inbox::encode_stored_post_inbox(&inbox)?),
                        ));
                    }
                }
            }
            report.pruned_post_inboxes = post_updates.len();
            for (k, next_opt) in post_updates {
                match next_opt {
                    Some(bytes) => {
                        post_inboxes.insert(k.as_str(), bytes.as_slice())?;
                    }
                    None => {
                        post_inboxes.remove(k.as_str())?;
                    }
                }
            }

            // 5. Prune inactive active free-pool accounts (including remaining slots & media)
            //    after inactive_free_account_days
            if track_inactive {
                let mut to_remove: Vec<(String, Option<String>)> = Vec::new();
                for entry in reg_table.iter()? {
                    let (_, v) = entry?;
                    let rec: RegisteredUserRecord = serde_json::from_slice(v.value())?;
                    if rec.status != AccountStatus::Active
                        || rec.valid_until.is_some()
                        || !cfg
                            .profiles
                            .get(&rec.profile)
                            .is_some_and(|p| p.is_free_pool)
                    {
                        continue;
                    }
                    let has_raw_admin =
                        Self::has_any_raw_admin_membership(&admin_table, &rec.pubkey)?;
                    let latest_write_ts = owner_assets
                        .get(&rec.pubkey)
                        .map_or(0, |a| a.latest_write_ts);
                    if let Some(delete_at) =
                        compute_inactive_delete_at(&rec, cfg, has_raw_admin, latest_write_ts)
                    {
                        if now_secs >= delete_at {
                            to_remove.push((rec.pubkey, rec.email_hmac));
                        }
                    }
                }
                report.pruned_inactive_free = to_remove.len();
                for (pk, email_hmac) in to_remove {
                    reg_table.remove(pk.as_str())?;
                    if let Some(hmac) = email_hmac {
                        let idx_key = super::users_redeem::email_index_key(&hmac, &pk);
                        let _ = email_idx.remove(idx_key.as_str())?;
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
                    let _ = post_acl.remove(pk.as_str())?;
                    let _ = post_inboxes.remove(pk.as_str())?;
                }
            }

            // 6. Prune expired/exhausted redeem codes older than 30 days
            let mut dead_codes = Vec::new();
            for entry in redeem_codes.iter()? {
                let (k, v) = entry?;
                let rec: RedeemCodeRecord = serde_json::from_slice(v.value())?;
                let expired_old = rec
                    .expires_at
                    .is_some_and(|exp| now_secs >= exp.saturating_add(REDEEM_CODE_PRUNE_AGE_SECS));
                let exhausted_old = rec.used_count >= rec.max_uses
                    && now_secs >= rec.created_at.saturating_add(REDEEM_CODE_PRUNE_AGE_SECS);
                if expired_old || exhausted_old {
                    dead_codes.push(k.value().to_string());
                }
            }
            report.pruned_redeem_codes = dead_codes.len();
            for code in dead_codes {
                redeem_codes.remove(code.as_str())?;
            }

            // 7. Prune stale daily ticket-quota rows (strictly `< today_utc` so today's limit holds).
            let today_utc = now_secs / 86_400;
            let mut stale_ticket_keys = Vec::new();
            for entry in ticket_quota.iter()? {
                let (k, v) = entry?;
                if v.value().0 < today_utc {
                    stale_ticket_keys.push(k.value().to_string());
                }
            }
            report.pruned_ticket_quotas = stale_ticket_keys.len();
            for k in stale_ticket_keys {
                ticket_quota.remove(k.as_str())?;
            }
        }
        if report.db_changed() {
            write_txn.commit()?;
        } else {
            drop(write_txn);
        }
        if needs_lock_gc {
            let (purged_buckets, purged_entries) = self.run_lock_gc(now_secs)?;
            report.purged_lock_buckets = purged_buckets;
            report.purged_lock_entries = purged_entries;
        }
        if report.has_audit_changes() {
            let _ = self.append_audit_log(
                "maintenance",
                "cleanup",
                "system",
                &report.summary(),
                now_secs,
            );
        }
        Ok(report)
    }
}

/// Computes the timestamp when an active free-pool account will be purged for inactivity,
/// returning `None` for accounts exempt from auto-deletion (disabled config, suspended,
/// fixed `valid_until`, non-free-pool profile, or raw `ADMIN_MEMBERS` entry).
pub(super) fn compute_inactive_delete_at(
    rec: &RegisteredUserRecord,
    cfg: &Config,
    has_raw_admin_membership: bool,
    latest_write_ts: u64,
) -> Option<u64> {
    if cfg.storage.inactive_free_account_days == 0
        || rec.status != AccountStatus::Active
        || rec.valid_until.is_some()
        || !cfg
            .profiles
            .get(&rec.profile)
            .is_some_and(|p| p.is_free_pool)
        || has_raw_admin_membership
    {
        return None;
    }
    let inactive_secs = (cfg.storage.inactive_free_account_days as u64).saturating_mul(86_400);
    let last_seen = rec
        .last_activity_at
        .max(rec.updated_at)
        .max(rec.created_at)
        .max(latest_write_ts);
    Some(last_seen.saturating_add(inactive_secs))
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
        let sibling_pk = "3".repeat(64);
        let orphan_pk = "4".repeat(64);
        let t0 = 1_700_000_000u64;

        db.register_or_upgrade_user(
            &cfg,
            &stale_pk,
            "free",
            Some("shared-idx@example.org"),
            None,
            "email",
            t0,
        )
        .unwrap();
        db.register_or_upgrade_user(
            &cfg,
            &sibling_pk,
            "free",
            Some("shared-idx@example.org"),
            None,
            "email",
            t0 + 80 * 86_400,
        )
        .unwrap();

        let shared_hmac = crate::crypto::hmac_email(db.pepper(), "shared-idx@example.org");
        let stale_key = super::users_redeem::email_index_key(&shared_hmac, &stale_pk);
        let sibling_key = super::users_redeem::email_index_key(&shared_hmac, &sibling_pk);
        let orphan_key = super::users_redeem::email_index_key(&shared_hmac, &orphan_pk);

        // Insert a stale orphan index entry under the same hmac pointing to an unregistered key.
        {
            let write_txn = db.db.begin_write().unwrap();
            {
                let mut idx = write_txn.open_table(EMAIL_INDEX).unwrap();
                idx.insert(orphan_key.as_str(), orphan_pk.as_str()).unwrap();
            }
            write_txn.commit().unwrap();
        }

        db.run_maintenance(&cfg, t0 + 90 * 86_400).unwrap();

        assert!(db.get_registered_user(&stale_pk).unwrap().is_none());
        assert!(db.get_registered_user(&sibling_pk).unwrap().is_some());
        let read_txn = db.db.begin_read().unwrap();
        let idx = read_txn.open_table(EMAIL_INDEX).unwrap();
        assert!(
            idx.get(stale_key.as_str()).unwrap().is_none(),
            "matching EMAIL_INDEX entry for purged user must be removed"
        );
        assert_eq!(
            idx.get(sibling_key.as_str())
                .unwrap()
                .map(|g| g.value().to_string()),
            Some(sibling_pk),
            "sibling EMAIL_INDEX entry under same email must be preserved"
        );
        assert_eq!(
            idx.get(orphan_key.as_str())
                .unwrap()
                .map(|g| g.value().to_string()),
            Some(orphan_pk),
            "unrelated EMAIL_INDEX entry must not be removed by purging stale_pk"
        );
    }
}
