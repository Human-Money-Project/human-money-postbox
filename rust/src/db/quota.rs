use std::collections::{BTreeMap, BTreeSet};

use redb::ReadableTable;

use super::*;
use crate::config::Config;

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct OwnerStorageStats {
    pub(super) used_bytes: u64,
    pub(super) slot_count: usize,
    pub(super) media_count: usize,
    /// Latest write timestamp across slots (`mtime`) and media (`created_at`).
    /// Intentionally excludes `media.last_access_at` so foreign reads never keep dead accounts alive.
    pub(super) latest_write_ts: u64,
}

/// Aggregates storage usage and latest write timestamp per owner across slots, media, `POST_ACL`,
/// and `POST_INBOXES` for consistent quota, inactivity-expiry & Admin accounting across all views.
pub(super) fn collect_storage_usage_by_owner<
    R1: ReadableTable<&'static str, &'static [u8]>,
    R2: ReadableTable<&'static str, &'static [u8]>,
    R3: ReadableTable<&'static str, &'static [u8]>,
    R4: ReadableTable<&'static str, &'static [u8]>,
>(
    slot_meta: &R1,
    media_meta: &R2,
    post_acl: &R3,
    post_inboxes: &R4,
    only_owners: Option<&BTreeSet<String>>,
) -> Result<BTreeMap<String, OwnerStorageStats>, DbError> {
    let mut usage: BTreeMap<String, OwnerStorageStats> = BTreeMap::new();
    let wanted = |pk: &str| only_owners.is_none_or(|set| set.contains(pk));

    for entry in slot_meta.iter()? {
        let (_, v) = entry?;
        let m: SlotMetaRecord = serde_json::from_slice(v.value())?;
        if wanted(&m.owner_pubkey) {
            let u = usage.entry(m.owner_pubkey).or_default();
            u.used_bytes = u.used_bytes.saturating_add(m.size as u64);
            u.slot_count += 1;
            u.latest_write_ts = u.latest_write_ts.max(m.mtime);
        }
    }
    for entry in media_meta.iter()? {
        let (_, v) = entry?;
        let m: MediaMetaRecord = serde_json::from_slice(v.value())?;
        if wanted(&m.owner_pubkey) {
            let u = usage.entry(m.owner_pubkey).or_default();
            u.used_bytes = u.used_bytes.saturating_add(m.size as u64);
            u.media_count += 1;
            u.latest_write_ts = u.latest_write_ts.max(m.created_at);
        }
    }
    for entry in post_acl.iter()? {
        let (k, v) = entry?;
        let pk = k.value();
        if wanted(pk) {
            let u = usage.entry(pk.to_string()).or_default();
            u.used_bytes = u.used_bytes.saturating_add(v.value().len() as u64);
        }
    }
    for entry in post_inboxes.iter()? {
        let (k, v) = entry?;
        let pk = k.value();
        if wanted(pk) {
            let u = usage.entry(pk.to_string()).or_default();
            u.used_bytes = u.used_bytes.saturating_add(v.value().len() as u64);
            u.slot_count += 1;
        }
    }

    Ok(usage)
}

pub(super) fn collect_owner_storage_usage<
    R1: ReadableTable<&'static str, &'static [u8]>,
    R2: ReadableTable<&'static str, &'static [u8]>,
    R3: ReadableTable<&'static str, &'static [u8]>,
    R4: ReadableTable<&'static str, &'static [u8]>,
>(
    slot_meta: &R1,
    media_meta: &R2,
    post_acl: &R3,
    post_inboxes: &R4,
    pubkey: &str,
) -> Result<OwnerStorageStats, DbError> {
    let only: BTreeSet<String> = [pubkey.to_string()].into_iter().collect();
    let map =
        collect_storage_usage_by_owner(slot_meta, media_meta, post_acl, post_inboxes, Some(&only))?;
    Ok(map.get(pubkey).copied().unwrap_or_default())
}

pub(super) struct EvictCandidate {
    pub(super) priority: bool,
    pub(super) last_access_at: u64,
    pub(super) created_at: u64,
    pub(super) media_id: String,
    pub(super) size: u64,
}

/// Pre-checks whether eligible media can satisfy both `needed_bytes` and `needed_count`
/// before mutating any table, then sorts once and evicts in a single linear pass (`O(N log N)`).
pub(super) fn evict_media_single_pass(
    mut candidates: Vec<EvictCandidate>,
    needed_bytes: u64,
    needed_count: usize,
    media_meta: &mut redb::Table<&str, &[u8]>,
    media_data: &mut redb::Table<&str, &[u8]>,
    err_msg: &'static str,
) -> Result<usize, DbError> {
    if needed_bytes == 0 && needed_count == 0 {
        return Ok(0);
    }
    if candidates.len() < needed_count {
        return Err(DbError::http(507, err_msg));
    }
    let total_evictable: u64 = candidates
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.size));
    if total_evictable < needed_bytes {
        return Err(DbError::http(507, err_msg));
    }
    candidates.sort_by(|a, b| {
        (
            a.priority,
            a.last_access_at,
            a.created_at,
            a.media_id.as_str(),
        )
            .cmp(&(
                b.priority,
                b.last_access_at,
                b.created_at,
                b.media_id.as_str(),
            ))
    });
    let mut freed_bytes = 0u64;
    let mut removed = 0usize;
    for victim in candidates {
        if freed_bytes >= needed_bytes && removed >= needed_count {
            break;
        }
        media_meta.remove(victim.media_id.as_str())?;
        media_data.remove(victim.media_id.as_str())?;
        freed_bytes = freed_bytes.saturating_add(victim.size);
        removed += 1;
    }
    if freed_bytes < needed_bytes || removed < needed_count {
        return Err(DbError::http(507, err_msg));
    }
    Ok(removed)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn ensure_quota_with_media_eviction<
    R1: ReadableTable<&'static str, &'static [u8]>,
    R2: ReadableTable<&'static str, &'static [u8]>,
    R3: ReadableTable<&'static str, &'static [u8]>,
    R4: ReadableTable<&'static str, &'static [u8]>,
    R5: ReadableTable<&'static str, &'static [u8]>,
>(
    cfg: &Config,
    admin_table: &R1,
    reg_table: &R2,
    slot_meta: &R3,
    post_acl: &R4,
    post_inboxes: &R5,
    media_meta: &mut redb::Table<&str, &[u8]>,
    media_data: &mut redb::Table<&str, &[u8]>,
    pubkey: &str,
    access: &EffectiveAccess,
    delta_bytes: u64,
    skip_media_id: Option<&str>,
    skip_user_cap: bool,
    now_secs: u64,
) -> Result<usize, DbError> {
    let mut evicted = 0usize;

    // 1. Account total bytes budget (`profile.max_total_bytes` — owner-uploaded slots + media + post_acl)
    //    Skipped for lightweight `seal` channel (Option B) so full backups never block safety signals.
    if !skip_user_cap {
        let mut acct_used = 0u64;
        for entry in slot_meta.iter()? {
            let (_, v) = entry?;
            let m: SlotMetaRecord = serde_json::from_slice(v.value())?;
            if m.owner_pubkey == pubkey && m.channel != "seal" {
                acct_used = acct_used.saturating_add(m.size as u64);
            }
        }
        if let Some(acl_g) = post_acl.get(pubkey)? {
            acct_used = acct_used.saturating_add(acl_g.value().len() as u64);
        }
        let mut acct_media = Vec::new();
        for entry in media_meta.iter()? {
            let (_, v) = entry?;
            let m: MediaMetaRecord = serde_json::from_slice(v.value())?;
            if m.owner_pubkey == pubkey {
                acct_used = acct_used.saturating_add(m.size as u64);
                if Some(m.media_id.as_str()) != skip_media_id {
                    acct_media.push(EvictCandidate {
                        priority: false,
                        last_access_at: m.last_access_at,
                        created_at: m.created_at,
                        media_id: m.media_id,
                        size: m.size as u64,
                    });
                }
            }
        }
        let needed = acct_used
            .saturating_add(delta_bytes)
            .saturating_sub(access.profile.max_total_bytes);
        evicted += evict_media_single_pass(
            acct_media,
            needed,
            0,
            media_meta,
            media_data,
            "Account total quota exceeded",
        )?;
    }

    // 2. Free pool isolation budget (`storage.max_free_pool_mb`)
    if access.profile.is_free_pool {
        evicted += ensure_free_pool_quota_with_media_eviction(
            cfg,
            admin_table,
            reg_table,
            slot_meta,
            post_acl,
            post_inboxes,
            media_meta,
            media_data,
            delta_bytes,
            skip_media_id,
            now_secs,
        )?;
    }

    // 3. Global total storage limit (`storage.max_total_storage_mb`)
    evicted += ensure_global_storage_quota_with_media_eviction(
        cfg,
        admin_table,
        reg_table,
        slot_meta,
        post_acl,
        post_inboxes,
        media_meta,
        media_data,
        access.profile.is_free_pool,
        delta_bytes,
        skip_media_id,
        now_secs,
    )?;

    Ok(evicted)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn ensure_free_pool_quota_with_media_eviction<
    R1: ReadableTable<&'static str, &'static [u8]>,
    R2: ReadableTable<&'static str, &'static [u8]>,
    R3: ReadableTable<&'static str, &'static [u8]>,
    R4: ReadableTable<&'static str, &'static [u8]>,
    R5: ReadableTable<&'static str, &'static [u8]>,
>(
    cfg: &Config,
    admin_table: &R1,
    reg_table: &R2,
    slot_meta: &R3,
    post_acl: &R4,
    post_inboxes: &R5,
    media_meta: &mut redb::Table<&str, &[u8]>,
    media_data: &mut redb::Table<&str, &[u8]>,
    delta_bytes: u64,
    skip_media_id: Option<&str>,
    now_secs: u64,
) -> Result<usize, DbError> {
    let free_cap = cfg.max_free_pool_bytes();
    let mut free_used = 0u64;
    let mut free_media = Vec::new();
    let mut free_cache: BTreeMap<String, bool> = BTreeMap::new();

    for entry in slot_meta.iter()? {
        let (_, v) = entry?;
        let m: SlotMetaRecord = serde_json::from_slice(v.value())?;
        if is_owner_free_pool(
            cfg,
            admin_table,
            reg_table,
            &mut free_cache,
            &m.owner_pubkey,
            now_secs,
        )? {
            free_used = free_used.saturating_add(m.size as u64);
        }
    }
    for entry in post_acl.iter()? {
        let (k, v) = entry?;
        if is_owner_free_pool(
            cfg,
            admin_table,
            reg_table,
            &mut free_cache,
            k.value(),
            now_secs,
        )? {
            free_used = free_used.saturating_add(v.value().len() as u64);
        }
    }
    for entry in post_inboxes.iter()? {
        let (k, v) = entry?;
        if is_owner_free_pool(
            cfg,
            admin_table,
            reg_table,
            &mut free_cache,
            k.value(),
            now_secs,
        )? {
            free_used = free_used.saturating_add(v.value().len() as u64);
        }
    }
    for entry in media_meta.iter()? {
        let (_, v) = entry?;
        let m: MediaMetaRecord = serde_json::from_slice(v.value())?;
        if is_owner_free_pool(
            cfg,
            admin_table,
            reg_table,
            &mut free_cache,
            &m.owner_pubkey,
            now_secs,
        )? {
            free_used = free_used.saturating_add(m.size as u64);
            if Some(m.media_id.as_str()) != skip_media_id {
                free_media.push(EvictCandidate {
                    priority: false,
                    last_access_at: m.last_access_at,
                    created_at: m.created_at,
                    media_id: m.media_id,
                    size: m.size as u64,
                });
            }
        }
    }
    let needed = free_used
        .saturating_add(delta_bytes)
        .saturating_sub(free_cap);
    evict_media_single_pass(
        free_media,
        needed,
        0,
        media_meta,
        media_data,
        "Free storage pool capacity reached",
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn ensure_global_storage_quota_with_media_eviction<
    R1: ReadableTable<&'static str, &'static [u8]>,
    R2: ReadableTable<&'static str, &'static [u8]>,
    R3: ReadableTable<&'static str, &'static [u8]>,
    R4: ReadableTable<&'static str, &'static [u8]>,
    R5: ReadableTable<&'static str, &'static [u8]>,
>(
    cfg: &Config,
    admin_table: &R1,
    reg_table: &R2,
    slot_meta: &R3,
    post_acl: &R4,
    post_inboxes: &R5,
    media_meta: &mut redb::Table<&str, &[u8]>,
    media_data: &mut redb::Table<&str, &[u8]>,
    caller_is_free_pool: bool,
    delta_bytes: u64,
    skip_media_id: Option<&str>,
    now_secs: u64,
) -> Result<usize, DbError> {
    let global_cap = cfg.max_total_bytes();
    let mut total_used = 0u64;
    let mut candidates = Vec::new();
    let mut free_cache: BTreeMap<String, bool> = BTreeMap::new();

    for entry in slot_meta.iter()? {
        let (_, v) = entry?;
        let m: SlotMetaRecord = serde_json::from_slice(v.value())?;
        total_used = total_used.saturating_add(m.size as u64);
    }
    for entry in post_acl.iter()? {
        let (_, v) = entry?;
        total_used = total_used.saturating_add(v.value().len() as u64);
    }
    for entry in post_inboxes.iter()? {
        let (_, v) = entry?;
        total_used = total_used.saturating_add(v.value().len() as u64);
    }
    for entry in media_meta.iter()? {
        let (_, v) = entry?;
        let m: MediaMetaRecord = serde_json::from_slice(v.value())?;
        total_used = total_used.saturating_add(m.size as u64);
        if Some(m.media_id.as_str()) != skip_media_id {
            let is_free = is_owner_free_pool(
                cfg,
                admin_table,
                reg_table,
                &mut free_cache,
                &m.owner_pubkey,
                now_secs,
            )?;
            // Free-pool accounts must NEVER evict paid/friends media!
            if caller_is_free_pool && !is_free {
                continue;
            }
            candidates.push(EvictCandidate {
                priority: !is_free,
                last_access_at: m.last_access_at,
                created_at: m.created_at,
                media_id: m.media_id,
                size: m.size as u64,
            });
        }
    }
    let needed = total_used
        .saturating_add(delta_bytes)
        .saturating_sub(global_cap);
    evict_media_single_pass(
        candidates,
        needed,
        0,
        media_meta,
        media_data,
        "Server storage limit reached",
    )
}

pub(super) fn is_owner_free_pool<
    R1: ReadableTable<&'static str, &'static [u8]>,
    R2: ReadableTable<&'static str, &'static [u8]>,
>(
    cfg: &Config,
    admin_table: &R1,
    reg_table: &R2,
    cache: &mut BTreeMap<String, bool>,
    owner_pubkey: &str,
    now_secs: u64,
) -> Result<bool, DbError> {
    if let Some(&b) = cache.get(owner_pubkey) {
        return Ok(b);
    }
    let is_free = if let Some(access) =
        SyncDb::resolve_member_access_in_txn(admin_table, reg_table, cfg, owner_pubkey, now_secs)?
    {
        access.profile.is_free_pool
    } else if let Some(g) = reg_table.get(owner_pubkey)? {
        // Suspended or disabled-gate registered users keep their resolved profile's pool
        // classification so non-free accounts never pollute or starve the free pool.
        let rec: RegisteredUserRecord = serde_json::from_slice(g.value())?;
        SyncDb::resolve_registered_profile(&rec, cfg, now_secs)?
            .1
            .is_free_pool
    } else if SyncDb::has_any_raw_admin_membership(admin_table, owner_pubkey)? {
        cfg.profiles
            .get(&cfg.mode.admin_app_profile)
            .is_none_or(|p| p.is_free_pool)
    } else {
        true
    };
    cache.insert(owner_pubkey.to_string(), is_free);
    Ok(is_free)
}
