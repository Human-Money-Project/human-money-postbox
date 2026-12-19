use std::collections::BTreeMap;

use redb::ReadableTable;

use super::maintenance::is_ttl_expired;
use super::quota::{
    ensure_quota_with_media_eviction, evict_media_single_pass, is_owner_free_pool, EvictCandidate,
};
use super::*;
use crate::config::Config;
use crate::crypto::sha256_hex;

impl SyncDb {
    pub fn put_media(
        &self,
        cfg: &Config,
        pubkey: &str,
        media_id: &str,
        data: &[u8],
        precondition: &ConditionalPrecondition,
        now_secs: u64,
    ) -> Result<PutOutcome, DbError> {
        if data.is_empty() {
            return Err(DbError::http(400, "Empty payload"));
        }
        let write_txn = self.db.begin_write()?;
        let outcome = {
            let server_meta = write_txn.open_table(SERVER_META)?;
            let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
            let cfg = effective_cfg.as_ref();
            let admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let slot_meta = write_txn.open_table(SLOT_META)?;
            let mut media_meta = write_txn.open_table(MEDIA_META)?;
            let mut media_data = write_txn.open_table(MEDIA_DATA)?;
            let post_acl = write_txn.open_table(POST_ACL)?;
            let post_inboxes = write_txn.open_table(POST_INBOXES)?;

            let access = Self::resolve_member_access_in_txn(
                &admin_table,
                &reg_table,
                cfg,
                pubkey,
                now_secs,
            )?
            .filter(|a| a.allowed_channels.contains("media"))
            .ok_or_else(|| DbError::http(403, "Pubkey not authorized for media channel"))?;

            let media_q = access.profile.channels.get("media");
            let max_blob_bytes = media_q.map(|q| q.max_bytes).unwrap_or(cfg.media.max_bytes);
            let max_user_count = media_q
                .and_then(|q| q.max_user_count)
                .unwrap_or(cfg.media.max_user_count);
            let max_user_bytes = media_q
                .and_then(|q| q.max_user_bytes)
                .unwrap_or(cfg.media.max_user_bytes);

            if data.len() > max_blob_bytes {
                return Err(DbError::http(413, "Media blob exceeds per-blob limit"));
            }

            let existing: Option<MediaMetaRecord> = match media_meta.get(media_id)? {
                Some(g) => Some(serde_json::from_slice(g.value())?),
                None => None,
            };
            if let Some(ref em) = existing {
                if em.owner_pubkey != pubkey {
                    return Err(DbError::http(403, "Media blob owned by another pubkey"));
                }
            }

            let media_ttl_days = media_q.map(|q| q.ttl_days).unwrap_or(cfg.media.ttl_days);
            let live_existing = existing
                .as_ref()
                .filter(|em| !is_ttl_expired(em.created_at, media_ttl_days, now_secs));

            precondition.evaluate(live_existing.map(|em| em.etag.as_str()))?;

            if max_user_count == 0 || max_user_bytes == 0 || (data.len() as u64) > max_user_bytes {
                return Err(DbError::http(507, "Media user quota exceeded"));
            }
            let max_channel_bytes = cfg.media_channel_max_bytes();
            if max_channel_bytes == 0 || (data.len() as u64) > max_channel_bytes {
                return Err(DbError::http(
                    507,
                    "Media exceeds total media channel capacity",
                ));
            }

            let mut evicted = 0usize;
            // Single-pass scan for both per-user and media channel global caps (no O(E*N) loop).
            let mut free_cache: BTreeMap<String, bool> = BTreeMap::new();
            let mut user_media: Vec<EvictCandidate> = Vec::new();
            let mut user_bytes = 0u64;
            let mut all_media: Vec<EvictCandidate> = Vec::new();
            let mut total_media_bytes = 0u64;
            for entry in media_meta.iter()? {
                let (_, val) = entry?;
                let m: MediaMetaRecord = serde_json::from_slice(val.value())?;
                if m.media_id == media_id {
                    continue;
                }
                let sz = m.size as u64;
                total_media_bytes = total_media_bytes.saturating_add(sz);
                let is_user = m.owner_pubkey == pubkey;
                if is_user {
                    user_bytes = user_bytes.saturating_add(sz);
                    user_media.push(EvictCandidate {
                        priority: false,
                        last_access_at: m.last_access_at,
                        created_at: m.created_at,
                        media_id: m.media_id.clone(),
                        size: sz,
                    });
                }
                let is_free = is_owner_free_pool(
                    cfg,
                    &admin_table,
                    &reg_table,
                    &mut free_cache,
                    &m.owner_pubkey,
                    now_secs,
                )?;
                if !access.profile.is_free_pool || is_free {
                    all_media.push(EvictCandidate {
                        priority: !is_free,
                        last_access_at: m.last_access_at,
                        created_at: m.created_at,
                        media_id: m.media_id,
                        size: sz,
                    });
                }
            }

            let incoming_bytes = data.len() as u64;
            let needed_user_count = (user_media.len() + 1).saturating_sub(max_user_count);
            let needed_user_bytes = user_bytes
                .saturating_add(incoming_bytes)
                .saturating_sub(max_user_bytes);
            if needed_user_count > 0 || needed_user_bytes > 0 {
                let mut user_removed = BTreeMap::<String, u64>::new();
                // Pre-check & evict user's own oldest media first, tracking evicted bytes/ids.
                if user_media.len() < needed_user_count
                    || user_media
                        .iter()
                        .fold(0u64, |acc, c| acc.saturating_add(c.size))
                        < needed_user_bytes
                {
                    return Err(DbError::http(507, "Media user quota exceeded"));
                }
                user_media.sort_by(|a, b| {
                    (a.last_access_at, a.created_at, a.media_id.as_str()).cmp(&(
                        b.last_access_at,
                        b.created_at,
                        b.media_id.as_str(),
                    ))
                });
                let mut freed_user = 0u64;
                for v in user_media {
                    if freed_user >= needed_user_bytes && user_removed.len() >= needed_user_count {
                        break;
                    }
                    media_meta.remove(v.media_id.as_str())?;
                    media_data.remove(v.media_id.as_str())?;
                    freed_user = freed_user.saturating_add(v.size);
                    user_removed.insert(v.media_id, v.size);
                }
                evicted += user_removed.len();
                total_media_bytes = total_media_bytes.saturating_sub(freed_user);
                all_media.retain(|c| !user_removed.contains_key(&c.media_id));
            }

            let needed_global = total_media_bytes
                .saturating_add(incoming_bytes)
                .saturating_sub(max_channel_bytes);
            let global_err = if access.profile.is_free_pool {
                "Free media pool exhausted"
            } else {
                "Media channel quota exceeded"
            };
            evicted += evict_media_single_pass(
                all_media,
                needed_global,
                0,
                &mut media_meta,
                &mut media_data,
                global_err,
            )?;

            let old_size = existing.as_ref().map(|m| m.size).unwrap_or(0);
            if data.len() > old_size {
                evicted += ensure_quota_with_media_eviction(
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
                    (data.len() - old_size) as u64,
                    Some(media_id),
                    false,
                    now_secs,
                )?;
            }

            let etag = sha256_hex(data);
            let meta = MediaMetaRecord {
                owner_pubkey: pubkey.to_string(),
                media_id: media_id.to_string(),
                size: data.len(),
                etag: etag.clone(),
                created_at: live_existing.map(|m| m.created_at).unwrap_or(now_secs),
                last_access_at: now_secs,
            };
            media_meta.insert(media_id, serde_json::to_vec(&meta)?.as_slice())?;
            media_data.insert(media_id, data)?;
            Self::bump_registered_activity_in_txn(&mut reg_table, pubkey, now_secs)?;

            PutOutcome {
                channel: "media".to_string(),
                bytes: data.len(),
                etag,
                evicted_media: evicted,
                companion_cleared: false,
            }
        };
        write_txn.commit()?;
        Ok(outcome)
    }

    pub fn delete_media(
        &self,
        cfg: &Config,
        pubkey: &str,
        media_id: Option<&str>,
        now_secs: u64,
    ) -> Result<usize, DbError> {
        let write_txn = self.db.begin_write()?;
        let deleted_count = {
            let server_meta = write_txn.open_table(SERVER_META)?;
            let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
            let cfg = effective_cfg.as_ref();
            let admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let mut media_meta = write_txn.open_table(MEDIA_META)?;
            let mut media_data = write_txn.open_table(MEDIA_DATA)?;

            let access = Self::resolve_member_access_in_txn(
                &admin_table,
                &reg_table,
                cfg,
                pubkey,
                now_secs,
            )?;
            let authorized = access
                .as_ref()
                .is_some_and(|a| a.allowed_channels.contains("media"));

            if let Some(mid) = media_id {
                let existing: Option<MediaMetaRecord> = match media_meta.get(mid)? {
                    Some(g) => Some(serde_json::from_slice(g.value())?),
                    None => None,
                };
                if let Some(meta) = existing {
                    if meta.owner_pubkey != pubkey {
                        return Err(DbError::http(403, "Media blob owned by another pubkey"));
                    }
                    media_meta.remove(mid)?;
                    media_data.remove(mid)?;
                    1
                } else if !authorized {
                    return Err(DbError::http(403, "Not authorized"));
                } else {
                    0
                }
            } else {
                let mut to_remove = Vec::new();
                for entry in media_meta.iter()? {
                    let (k, v) = entry?;
                    let meta: MediaMetaRecord = serde_json::from_slice(v.value())?;
                    if meta.owner_pubkey == pubkey {
                        to_remove.push(k.value().to_string());
                    }
                }
                if to_remove.is_empty() && !authorized {
                    return Err(DbError::http(403, "Not authorized"));
                }
                let n = to_remove.len();
                for mid in to_remove {
                    media_meta.remove(mid.as_str())?;
                    media_data.remove(mid.as_str())?;
                }
                n
            }
        };
        write_txn.commit()?;
        Ok(deleted_count)
    }

    pub fn get_media_blob(
        &self,
        cfg: &Config,
        media_id: &str,
        now_secs: u64,
    ) -> Result<Option<(MediaMetaRecord, Vec<u8>)>, DbError> {
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        let media_meta = read_txn.open_table(MEDIA_META)?;
        let media_data = read_txn.open_table(MEDIA_DATA)?;

        let Some(meta_guard) = media_meta.get(media_id)? else {
            return Ok(None);
        };
        let meta: MediaMetaRecord = serde_json::from_slice(meta_guard.value())?;

        if let Some(reg_guard) = reg_table.get(meta.owner_pubkey.as_str())? {
            let reg: RegisteredUserRecord = serde_json::from_slice(reg_guard.value())?;
            if reg.status == AccountStatus::Suspended {
                return Ok(None);
            }
        }

        let ttl_days = Self::effective_channel_ttl_days_in_txn(
            &admin_table,
            &reg_table,
            cfg,
            &meta.owner_pubkey,
            "media",
            now_secs,
        )?;
        if is_ttl_expired(meta.created_at, ttl_days, now_secs) {
            return Ok(None);
        }

        let Some(data_guard) = media_data.get(media_id)? else {
            return Ok(None);
        };
        Ok(Some((meta, data_guard.value().to_vec())))
    }

    pub fn touch_media_access(&self, media_id: &str, now_secs: u64) -> Result<(), DbError> {
        let write_txn = self.db.begin_write()?;
        let changed = {
            let mut media_meta = write_txn.open_table(MEDIA_META)?;
            let updated = if let Some(g) = media_meta.get(media_id)? {
                let mut m: MediaMetaRecord = serde_json::from_slice(g.value())?;
                if now_secs.saturating_sub(m.last_access_at) >= 60 {
                    m.last_access_at = now_secs;
                    Some(serde_json::to_vec(&m)?)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(bytes) = updated {
                media_meta.insert(media_id, bytes.as_slice())?;
                true
            } else {
                false
            }
        };
        if changed {
            write_txn.commit()?;
        }
        Ok(())
    }
}
