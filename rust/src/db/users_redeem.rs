use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use redb::ReadableTable;

use super::*;
use crate::config::Config;
use crate::crypto::{
    canonicalize_email, decrypt_contact_email, encrypt_contact_email, hmac_email, random_hex,
};

const ACTIVITY_BUMP_INTERVAL_SECS: u64 = 3600;
const MAX_ENCRYPTED_ADMIN_LABEL_LEN: usize = 1024;
const MIN_ENCRYPTED_ADMIN_LABEL_DECODED_BYTES: usize = 12 + 16; // 12B AES-GCM nonce + 16B tag
const MAX_REDEEM_NOTE_LEN: usize = 200;

pub(super) fn email_index_key(hmac: &str, pubkey: &str) -> String {
    format!("{hmac}:{pubkey}")
}

pub(super) fn email_index_prefix_range(hmac: &str) -> (String, String) {
    (format!("{hmac}:"), format!("{hmac};"))
}

/// Inspects all composite `EMAIL_INDEX` bindings (`<hmac>:<pubkey> -> <pubkey>`) for `hmac`
/// and enforces the operator's `max_accounts` limit plus the ban-evasion check.
/// Returns `(live_count, target_already_bound, orphan_keys)`.
pub(super) fn inspect_email_bindings_in_txn<
    R1: ReadableTable<&'static str, &'static str>,
    R2: ReadableTable<&'static str, &'static [u8]>,
>(
    email_idx: &R1,
    reg_table: &R2,
    hmac: &str,
    target_pubkey: &str,
    max_accounts: u32,
    gate: &str,
) -> Result<(u32, bool, Vec<String>), DbError> {
    let (start, end) = email_index_prefix_range(hmac);
    let mut live_count = 0u32;
    let mut target_already_bound = false;
    let mut orphan_keys = Vec::new();

    for entry in email_idx.range(start.as_str()..end.as_str())? {
        let (k, v) = entry?;
        let bound_pk = v.value();
        let Some(bound_g) = reg_table.get(bound_pk)? else {
            orphan_keys.push(k.value().to_string());
            continue;
        };
        let bound_rec: RegisteredUserRecord = serde_json::from_slice(bound_g.value())?;
        if gate != "admin" && bound_rec.status == AccountStatus::Suspended {
            return Err(DbError::http(403, "Account is suspended"));
        }
        live_count = live_count.saturating_add(1);
        if bound_pk == target_pubkey {
            target_already_bound = true;
        }
    }

    if !target_already_bound && live_count >= max_accounts {
        let msg = if max_accounts == 1 {
            "This email address is already linked to another registered key".to_string()
        } else {
            format!(
                "This email address has already reached the maximum of {} registered keys",
                max_accounts
            )
        };
        return Err(DbError::http(409, msg));
    }

    Ok((live_count, target_already_bound, orphan_keys))
}

pub fn validate_encrypted_admin_label(raw: &str) -> Result<String, DbError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_ENCRYPTED_ADMIN_LABEL_LEN {
        return Err(DbError::http(
            400,
            "Encrypted admin label exceeds 1024-byte limit",
        ));
    }
    let Some(payload) = trimmed.strip_prefix("v1:") else {
        return Err(DbError::http(
            400,
            "Encrypted admin label must use v1:<base64url> format",
        ));
    };
    if payload.is_empty()
        || !payload
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DbError::http(400, "Invalid encrypted admin label encoding"));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| DbError::http(400, "Invalid encrypted admin label base64url"))?;
    if decoded.len() < MIN_ENCRYPTED_ADMIN_LABEL_DECODED_BYTES {
        return Err(DbError::http(
            400,
            "Encrypted admin label ciphertext too short",
        ));
    }
    Ok(trimmed.to_string())
}

impl SyncDb {
    pub(super) fn count_free_pool_users_in_txn<R: ReadableTable<&'static str, &'static [u8]>>(
        reg_table: &R,
        cfg: &Config,
    ) -> Result<usize, DbError> {
        let mut count = 0usize;
        for entry in reg_table.iter()? {
            let (_, v) = entry?;
            let rec: RegisteredUserRecord = serde_json::from_slice(v.value())?;
            if rec.status == AccountStatus::Active
                && cfg
                    .profiles
                    .get(&rec.profile)
                    .is_some_and(|p| p.is_free_pool)
            {
                count += 1;
            }
        }
        Ok(count)
    }

    pub(crate) fn bump_registered_activity_in_txn(
        reg_table: &mut redb::Table<&'static str, &'static [u8]>,
        pubkey: &str,
        now_secs: u64,
    ) -> Result<(), DbError> {
        let existing = match reg_table.get(pubkey)? {
            Some(g) => Some(serde_json::from_slice::<RegisteredUserRecord>(g.value())?),
            None => None,
        };
        if let Some(mut rec) = existing {
            let prev = rec.last_activity_at.max(rec.updated_at).max(rec.created_at);
            if now_secs >= prev.saturating_add(ACTIVITY_BUMP_INTERVAL_SECS) {
                rec.last_activity_at = now_secs;
                reg_table.insert(pubkey, serde_json::to_vec(&rec)?.as_slice())?;
            }
        }
        Ok(())
    }

    pub fn check_pow_challenge_eligible(&self, cfg: &Config, pubkey: &str) -> Result<(), DbError> {
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        if let Some(g) = reg_table.get(pubkey)? {
            let rec: RegisteredUserRecord = serde_json::from_slice(g.value())?;
            if rec.status == AccountStatus::Suspended {
                return Err(DbError::http(403, "Account is suspended"));
            }
            return Err(DbError::http(409, "Public key is already registered"));
        }
        if cfg.storage.max_free_users > 0
            && cfg
                .profiles
                .get(&cfg.mode.default_public_profile)
                .is_some_and(|p| p.is_free_pool)
        {
            let free_count = Self::count_free_pool_users_in_txn(&reg_table, cfg)?;
            if free_count >= cfg.storage.max_free_users {
                return Err(DbError::http(503, "free_user_limit_reached"));
            }
        }
        Ok(())
    }

    pub fn register_pow_user_atomic(
        &self,
        cfg: &Config,
        pubkey: &str,
        pow_jti: &str,
        exp_secs: u64,
        now_secs: u64,
    ) -> Result<RegisteredUserRecord, DbError> {
        let profile_name = cfg.mode.default_public_profile.as_str();
        let Some(profile_cfg) = cfg.profiles.get(profile_name) else {
            return Err(DbError::http(
                400,
                format!("Unknown profile '{}'", profile_name),
            ));
        };

        let write_txn = self.db.begin_write()?;
        let rec = {
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let mut jtis = write_txn.open_table(USED_ACTION_JTIS)?;

            if let Some(g) = reg_table.get(pubkey)? {
                let existing: RegisteredUserRecord = serde_json::from_slice(g.value())?;
                if existing.status == AccountStatus::Suspended {
                    return Err(DbError::http(403, "Account is suspended"));
                }
                return Err(DbError::http(409, "Public key is already registered"));
            }

            if cfg.storage.max_free_users > 0 && profile_cfg.is_free_pool {
                let free_count = Self::count_free_pool_users_in_txn(&reg_table, cfg)?;
                if free_count >= cfg.storage.max_free_users {
                    return Err(DbError::http(503, "free_user_limit_reached"));
                }
            }

            if let Some(existing_exp) = jtis.get(pow_jti)?.map(|g| g.value()) {
                if existing_exp >= now_secs {
                    return Err(DbError::http(409, "PoW challenge already used"));
                }
            }
            jtis.insert(pow_jti, exp_secs)?;

            let rec = RegisteredUserRecord {
                pubkey: pubkey.to_string(),
                profile: profile_name.to_string(),
                email_hmac: None,
                encrypted_contact_email: None,
                encrypted_admin_label: None,
                status: AccountStatus::Active,
                valid_until: None,
                created_at: now_secs,
                updated_at: now_secs,
                last_activity_at: now_secs,
                registration_gate: "pow".to_string(),
            };
            reg_table.insert(pubkey, serde_json::to_vec(&rec)?.as_slice())?;
            rec
        };
        write_txn.commit()?;
        Ok(rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_or_upgrade_user_admin(
        &self,
        cfg: &Config,
        pubkey: &str,
        profile_name: &str,
        raw_email: Option<&str>,
        expiry: ExpiryUpdate,
        label_update: LabelUpdate,
        now_secs: u64,
    ) -> Result<RegisteredUserRecord, DbError> {
        let email_info = match raw_email.map(str::trim).filter(|s| !s.is_empty()) {
            Some(e) => {
                let canon = canonicalize_email(e)
                    .ok_or_else(|| DbError::http(400, "Invalid email address"))?;
                let hmac = hmac_email(&self.pepper, &canon);
                Some((canon, hmac))
            }
            None => None,
        };
        let (contact_email, hmac_ref) = match &email_info {
            Some((canon, hmac)) => (Some(canon.as_str()), Some(hmac.as_str())),
            None => (None, None),
        };
        self.register_or_upgrade_user_full(
            cfg,
            pubkey,
            profile_name,
            hmac_ref,
            contact_email,
            expiry,
            label_update,
            "admin",
            None,
            now_secs,
        )
        .map(|(rec, _)| rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_or_upgrade_user(
        &self,
        cfg: &Config,
        pubkey: &str,
        profile_name: &str,
        raw_email: Option<&str>,
        duration_days: Option<u32>,
        gate: &str,
        now_secs: u64,
    ) -> Result<RegisteredUserRecord, DbError> {
        let email_info = match raw_email {
            Some(e) => {
                let canon = canonicalize_email(e)
                    .ok_or_else(|| DbError::http(400, "Invalid email address"))?;
                let hmac = hmac_email(&self.pepper, &canon);
                Some((canon, hmac))
            }
            None => None,
        };
        let (contact_email, hmac_ref) = match &email_info {
            Some((canon, hmac)) => (Some(canon.as_str()), Some(hmac.as_str())),
            None => (None, None),
        };
        self.register_or_upgrade_user_by_hmac(
            cfg,
            pubkey,
            profile_name,
            hmac_ref,
            contact_email,
            duration_days,
            gate,
            now_secs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_or_upgrade_user_by_hmac(
        &self,
        cfg: &Config,
        pubkey: &str,
        profile_name: &str,
        email_hmac_opt: Option<&str>,
        contact_email_opt: Option<&str>,
        duration_days: Option<u32>,
        gate: &str,
        now_secs: u64,
    ) -> Result<RegisteredUserRecord, DbError> {
        let expiry = match duration_days {
            Some(days) => ExpiryUpdate::ExtendOrSetDays(days),
            None => ExpiryUpdate::SetPermanent,
        };
        self.register_or_upgrade_user_full(
            cfg,
            pubkey,
            profile_name,
            email_hmac_opt,
            contact_email_opt,
            expiry,
            LabelUpdate::Keep,
            gate,
            None,
            now_secs,
        )
        .map(|(rec, _)| rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn confirm_email_registration_with_jti(
        &self,
        cfg: &Config,
        jti: &str,
        exp_secs: u64,
        pubkey: &str,
        profile_name: &str,
        email_hmac: &str,
        contact_email_opt: Option<&str>,
        now_secs: u64,
    ) -> Result<(RegisteredUserRecord, EmailSlotStatus), DbError> {
        self.register_or_upgrade_user_full(
            cfg,
            pubkey,
            profile_name,
            Some(email_hmac),
            contact_email_opt,
            ExpiryUpdate::SetPermanent,
            LabelUpdate::Keep,
            "email",
            Some((jti, exp_secs)),
            now_secs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn register_or_upgrade_user_full(
        &self,
        cfg: &Config,
        pubkey: &str,
        profile_name: &str,
        email_hmac_opt: Option<&str>,
        contact_email_opt: Option<&str>,
        expiry: ExpiryUpdate,
        label_update: LabelUpdate,
        gate: &str,
        consume_jti: Option<(&str, u64)>,
        now_secs: u64,
    ) -> Result<(RegisteredUserRecord, EmailSlotStatus), DbError> {
        let Some(profile_cfg) = cfg.profiles.get(profile_name) else {
            return Err(DbError::http(
                400,
                format!("Unknown profile '{}'", profile_name),
            ));
        };
        let validated_label = match label_update {
            LabelUpdate::Keep => LabelUpdate::Keep,
            LabelUpdate::Clear => LabelUpdate::Clear,
            LabelUpdate::Set(ref raw) => LabelUpdate::Set(validate_encrypted_admin_label(raw)?),
        };

        let write_txn = self.db.begin_write()?;
        let (rec, slot_status) = {
            let server_meta = write_txn.open_table(SERVER_META)?;
            let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
            let cfg = effective_cfg.as_ref();
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let mut email_idx = write_txn.open_table(EMAIL_INDEX)?;
            let mut jtis = write_txn.open_table(USED_ACTION_JTIS)?;

            if let Some((jti, exp_secs)) = consume_jti {
                if let Some(prev_exp) = jtis.get(jti)?.map(|g| g.value()) {
                    if prev_exp >= now_secs {
                        return Err(DbError::http(
                            409,
                            "This confirmation link has already been used",
                        ));
                    }
                }
                jtis.insert(jti, exp_secs)?;
            }

            let existing: Option<RegisteredUserRecord> = match reg_table.get(pubkey)? {
                Some(g) => Some(serde_json::from_slice(g.value())?),
                None => None,
            };

            if gate != "admin" {
                if let Some(ref rec) = existing {
                    if rec.status == AccountStatus::Suspended {
                        return Err(DbError::http(403, "Account is suspended"));
                    }
                    return Err(DbError::http(409, "Public key is already registered"));
                }
                if cfg.storage.max_free_users > 0 && profile_cfg.is_free_pool {
                    let free_count = Self::count_free_pool_users_in_txn(&reg_table, cfg)?;
                    if free_count >= cfg.storage.max_free_users {
                        return Err(DbError::http(503, "free_user_limit_reached"));
                    }
                }
            }

            let mut final_email_hmac = existing.as_ref().and_then(|r| r.email_hmac.clone());
            let mut final_enc_email = existing
                .as_ref()
                .and_then(|r| r.encrypted_contact_email.clone());
            let mut slot_status = EmailSlotStatus {
                active_count: 0,
                max_accounts: cfg.email.max_accounts_per_email,
            };

            if let Some(hmac) = email_hmac_opt {
                let (live_count, target_already_bound, orphan_keys) =
                    inspect_email_bindings_in_txn(
                        &email_idx,
                        &reg_table,
                        hmac,
                        pubkey,
                        cfg.email.max_accounts_per_email,
                        gate,
                    )?;
                for ok in orphan_keys {
                    let _ = email_idx.remove(ok.as_str())?;
                }
                if let Some(ref prev_hmac) = final_email_hmac {
                    if prev_hmac != hmac {
                        let prev_key = email_index_key(prev_hmac, pubkey);
                        let _ = email_idx.remove(prev_key.as_str())?;
                    }
                }
                let idx_key = email_index_key(hmac, pubkey);
                email_idx.insert(idx_key.as_str(), pubkey)?;
                final_email_hmac = Some(hmac.to_string());
                slot_status.active_count = if target_already_bound {
                    live_count
                } else {
                    live_count.saturating_add(1)
                };
            }

            if profile_cfg.store_contact_email {
                if let Some(email_plain) = contact_email_opt {
                    final_enc_email = Some(
                        encrypt_contact_email(&self.pepper, email_plain)
                            .map_err(|e| DbError::http(500, e))?,
                    );
                }
            } else {
                final_enc_email = None;
            }

            let valid_until = if profile_name == cfg.mode.default_public_profile {
                None
            } else {
                match expiry {
                    ExpiryUpdate::Keep => existing.as_ref().and_then(|e| e.valid_until),
                    ExpiryUpdate::SetPermanent => None,
                    ExpiryUpdate::ExtendOrSetDays(days) => {
                        let add_secs = (days as u64).saturating_mul(86_400);
                        let base = existing
                            .as_ref()
                            .filter(|e| e.profile == profile_name)
                            .and_then(|e| e.valid_until)
                            .filter(|&v| v > now_secs)
                            .unwrap_or(now_secs);
                        Some(base.saturating_add(add_secs))
                    }
                }
            };

            let final_label = match validated_label {
                LabelUpdate::Keep => existing
                    .as_ref()
                    .and_then(|e| e.encrypted_admin_label.clone()),
                LabelUpdate::Clear => None,
                LabelUpdate::Set(v) => Some(v),
            };

            let status = existing
                .as_ref()
                .map(|e| e.status.clone())
                .unwrap_or(AccountStatus::Active);
            let registration_gate = existing
                .as_ref()
                .map(|e| e.registration_gate.clone())
                .unwrap_or_else(|| gate.to_string());

            let rec = RegisteredUserRecord {
                pubkey: pubkey.to_string(),
                profile: profile_name.to_string(),
                email_hmac: final_email_hmac,
                encrypted_contact_email: final_enc_email,
                encrypted_admin_label: final_label,
                status,
                valid_until,
                created_at: existing.as_ref().map(|e| e.created_at).unwrap_or(now_secs),
                updated_at: now_secs,
                last_activity_at: existing
                    .as_ref()
                    .map(|e| e.last_activity_at.max(now_secs))
                    .unwrap_or(now_secs),
                registration_gate,
            };
            reg_table.insert(pubkey, serde_json::to_vec(&rec)?.as_slice())?;
            (rec, slot_status)
        };
        write_txn.commit()?;
        Ok((rec, slot_status))
    }

    pub fn confirm_email_deletion_with_jti(
        &self,
        jti: &str,
        exp_secs: u64,
        pubkey: &str,
        expected_email_hmac: &str,
        now_secs: u64,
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
            let mut jtis = write_txn.open_table(USED_ACTION_JTIS)?;

            if let Some(prev_exp) = jtis.get(jti)?.map(|g| g.value()) {
                if prev_exp >= now_secs {
                    return Err(DbError::http(409, "Deletion link already used"));
                }
            }
            {
                let Some(g) = reg_table.get(pubkey)? else {
                    return Err(DbError::http(404, "Account not found"));
                };
                let rec: RegisteredUserRecord = serde_json::from_slice(g.value())?;
                if rec.email_hmac.as_deref() != Some(expected_email_hmac) {
                    return Err(DbError::http(
                        403,
                        "Deletion token does not match current account email",
                    ));
                }
            }
            jtis.insert(jti, exp_secs)?;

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
                false,
            )?
        };
        write_txn.commit()?;
        Ok(outcome)
    }

    pub fn check_email_registration_allowed(
        &self,
        cfg: &Config,
        raw_email: &str,
        pubkey: &str,
    ) -> Result<EmailSlotStatus, DbError> {
        let canon = canonicalize_email(raw_email)
            .ok_or_else(|| DbError::http(400, "Invalid email address"))?;
        let hmac = hmac_email(&self.pepper, &canon);
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let email_idx = read_txn.open_table(EMAIL_INDEX)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        let max_accounts = effective_cfg.email.max_accounts_per_email;
        let (live_count, _, _) = inspect_email_bindings_in_txn(
            &email_idx,
            &reg_table,
            &hmac,
            pubkey,
            max_accounts,
            "email",
        )?;
        Ok(EmailSlotStatus {
            active_count: live_count,
            max_accounts,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_redeem_codes(
        &self,
        cfg: &Config,
        count: usize,
        profile: &str,
        duration_days: Option<u32>,
        max_uses: u32,
        expires_in_days: Option<u32>,
        note: Option<String>,
        custom_prefix: Option<&str>,
        now_secs: u64,
    ) -> Result<Vec<RedeemCodeRecord>, DbError> {
        if count == 0 || count > 500 {
            return Err(DbError::http(400, "Code count must be between 1 and 500"));
        }
        if max_uses == 0 {
            return Err(DbError::http(400, "Code max_uses must be >= 1"));
        }
        if !cfg.profiles.contains_key(profile) {
            return Err(DbError::http(400, format!("Unknown profile '{}'", profile)));
        }
        let clean_note = match note.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            Some(s) if s.chars().count() > MAX_REDEEM_NOTE_LEN => {
                return Err(DbError::http(400, "Code note exceeds 200-character limit"));
            }
            other => other,
        };
        let prefix = match custom_prefix.map(str::trim).filter(|p| !p.is_empty()) {
            Some(trimmed) => {
                if trimmed.len() > 24
                    || !trimmed
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(DbError::http(
                        400,
                        "Invalid code prefix (1..=24 ASCII alphanumeric, '-' or '_' chars)",
                    ));
                }
                trimmed.to_ascii_uppercase()
            }
            None => {
                if profile == cfg.mode.default_public_profile {
                    "INVITE".to_string()
                } else {
                    profile.to_ascii_uppercase()
                }
            }
        };

        let expires_at = expires_in_days.map(|d| now_secs.saturating_add((d as u64) * 86_400));
        let mut created = Vec::with_capacity(count);

        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(REDEEM_CODES)?;
            for _ in 0..count {
                let mut code = String::new();
                for _attempt in 0..16 {
                    let part1 = random_hex(3).to_ascii_uppercase();
                    let part2 = random_hex(3).to_ascii_uppercase();
                    let candidate = format!("{}-{}-{}", prefix, part1, part2);
                    if table.get(candidate.as_str())?.is_none() {
                        code = candidate;
                        break;
                    }
                }
                if code.is_empty() {
                    return Err(DbError::Backend(
                        "Failed to allocate unique redeem code".to_string(),
                    ));
                }
                let rec = RedeemCodeRecord {
                    code: code.clone(),
                    profile: profile.to_string(),
                    duration_days,
                    max_uses,
                    used_count: 0,
                    expires_at,
                    created_at: now_secs,
                    note: clean_note.clone(),
                };
                table.insert(code.as_str(), serde_json::to_vec(&rec)?.as_slice())?;
                created.push(rec);
            }
        }
        write_txn.commit()?;
        Ok(created)
    }

    pub fn delete_redeem_code(&self, raw_code: &str) -> Result<bool, DbError> {
        let norm = raw_code.trim().to_ascii_uppercase();
        if norm.is_empty() {
            return Err(DbError::http(400, "Empty redeem code"));
        }
        let write_txn = self.db.begin_write()?;
        let removed = {
            let mut table = write_txn.open_table(REDEEM_CODES)?;
            let was_present = table.remove(norm.as_str())?.is_some();
            was_present
        };
        write_txn.commit()?;
        Ok(removed)
    }

    pub fn redeem_code_for_pubkey(
        &self,
        cfg: &Config,
        pubkey: &str,
        raw_code: &str,
        now_secs: u64,
    ) -> Result<RegisteredUserRecord, DbError> {
        let code_norm = raw_code.trim().to_ascii_uppercase();
        if code_norm.is_empty() {
            return Err(DbError::http(400, "Empty redeem code"));
        }

        let write_txn = self.db.begin_write()?;
        let rec = {
            let server_meta = write_txn.open_table(SERVER_META)?;
            let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
            let cfg = effective_cfg.as_ref();
            let mut code_table = write_txn.open_table(REDEEM_CODES)?;
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;

            let mut code_rec: RedeemCodeRecord = match code_table.get(code_norm.as_str())? {
                Some(g) => serde_json::from_slice(g.value())?,
                None => return Err(DbError::http(404, "Invalid redeem code")),
            };

            if let Some(exp) = code_rec.expires_at {
                if now_secs > exp {
                    return Err(DbError::http(410, "Redeem code expired"));
                }
            }
            if code_rec.used_count >= code_rec.max_uses {
                return Err(DbError::http(409, "Redeem code already exhausted"));
            }
            let Some(target_prof) = cfg.profiles.get(&code_rec.profile) else {
                return Err(DbError::http(500, "Code points to non-existent profile"));
            };

            let existing: Option<RegisteredUserRecord> = match reg_table.get(pubkey)? {
                Some(g) => Some(serde_json::from_slice(g.value())?),
                None => None,
            };
            if let Some(ref rec) = existing {
                if rec.status == AccountStatus::Suspended {
                    return Err(DbError::http(403, "Account is suspended"));
                }
                if rec.profile == code_rec.profile {
                    if rec.valid_until.is_none() {
                        return Err(DbError::http(
                            409,
                            "Account already has an unlimited subscription for this profile",
                        ));
                    }
                } else {
                    let (_, eff_prof, _, _) = Self::resolve_registered_profile(rec, cfg, now_secs)?;
                    if target_prof.max_total_bytes <= eff_prof.max_total_bytes {
                        return Err(DbError::http(
                            409,
                            "Cannot downgrade or overwrite existing higher-or-equal tier account",
                        ));
                    }
                }
            }

            code_rec.used_count += 1;
            code_table.insert(
                code_norm.as_str(),
                serde_json::to_vec(&code_rec)?.as_slice(),
            )?;
            let valid_until = if code_rec.profile == cfg.mode.default_public_profile {
                None
            } else {
                code_rec.duration_days.map(|days| {
                    let add = (days as u64).saturating_mul(86_400);
                    let base = existing
                        .as_ref()
                        .filter(|e| e.profile == code_rec.profile)
                        .and_then(|e| e.valid_until)
                        .filter(|&v| v > now_secs)
                        .unwrap_or(now_secs);
                    base.saturating_add(add)
                })
            };

            let enc_email = if target_prof.store_contact_email {
                existing
                    .as_ref()
                    .and_then(|e| e.encrypted_contact_email.clone())
            } else {
                None
            };

            let updated = RegisteredUserRecord {
                pubkey: pubkey.to_string(),
                profile: code_rec.profile.clone(),
                email_hmac: existing.as_ref().and_then(|e| e.email_hmac.clone()),
                encrypted_contact_email: enc_email,
                encrypted_admin_label: existing
                    .as_ref()
                    .and_then(|e| e.encrypted_admin_label.clone()),
                status: AccountStatus::Active,
                valid_until,
                created_at: existing.as_ref().map(|e| e.created_at).unwrap_or(now_secs),
                updated_at: now_secs,
                last_activity_at: now_secs,
                registration_gate: "code".to_string(),
            };
            reg_table.insert(pubkey, serde_json::to_vec(&updated)?.as_slice())?;
            updated
        };
        write_txn.commit()?;
        Ok(rec)
    }

    fn build_admin_user_summary_in_txn<R: ReadableTable<&'static str, &'static [u8]>>(
        &self,
        admin_table: &R,
        cfg: &Config,
        rec: RegisteredUserRecord,
        usage: quota::OwnerStorageStats,
        now_secs: u64,
    ) -> Result<AdminUserSummary, DbError> {
        let (reg_eff_name, reg_eff_prof, in_grace, grace_until) =
            Self::resolve_registered_profile(&rec, cfg, now_secs)?;
        let has_raw_admin = Self::has_any_raw_admin_membership(admin_table, &rec.pubkey)?;
        let is_admin =
            !Self::admin_channels_for_pubkey_read(admin_table, cfg, &rec.pubkey)?.is_empty();
        let inactive_delete_at = super::maintenance::compute_inactive_delete_at(
            &rec,
            cfg,
            has_raw_admin,
            usage.latest_write_ts,
        );
        let effective_profile = if is_admin && cfg.mode.enable_admin_app {
            if let Some(admin_prof) = cfg.profiles.get(&cfg.mode.admin_app_profile) {
                if admin_prof.max_total_bytes > reg_eff_prof.max_total_bytes {
                    cfg.mode.admin_app_profile.clone()
                } else {
                    reg_eff_name.to_string()
                }
            } else {
                reg_eff_name.to_string()
            }
        } else {
            reg_eff_name.to_string()
        };
        let contact_email = rec
            .encrypted_contact_email
            .as_deref()
            .and_then(|blob| decrypt_contact_email(&self.pepper, blob).ok());
        Ok(AdminUserSummary {
            pubkey: rec.pubkey,
            profile: rec.profile,
            effective_profile,
            status: rec.status,
            valid_until: rec.valid_until,
            inactive_delete_at,
            in_grace_period: in_grace,
            grace_until,
            created_at: rec.created_at,
            updated_at: rec.updated_at,
            last_activity_at: rec.last_activity_at,
            registration_gate: rec.registration_gate,
            has_email_hmac: rec.email_hmac.is_some(),
            contact_email,
            encrypted_admin_label: rec.encrypted_admin_label,
            is_admin_member: is_admin,
            used_bytes: usage.used_bytes,
            slot_count: usage.slot_count,
            media_count: usage.media_count,
        })
    }

    pub fn list_admin_users(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<Vec<AdminUserSummary>, DbError> {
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

        let usage = quota::collect_storage_usage_by_owner(
            &slot_meta,
            &media_meta,
            &post_acl,
            &post_inboxes,
            None,
        )?;

        let mut out = Vec::new();
        for entry in reg_table.iter()? {
            let (_, v) = entry?;
            let rec: RegisteredUserRecord = serde_json::from_slice(v.value())?;
            let u = usage.get(&rec.pubkey).copied().unwrap_or_default();
            out.push(self.build_admin_user_summary_in_txn(&admin_table, cfg, rec, u, now_secs)?);
        }
        out.sort_by_key(|u| std::cmp::Reverse(u.updated_at));
        Ok(out)
    }

    pub fn get_admin_user_summary(
        &self,
        cfg: &Config,
        pubkey: &str,
        now_secs: u64,
    ) -> Result<Option<AdminUserSummary>, DbError> {
        let read_txn = self.db.begin_read()?;
        let server_meta = read_txn.open_table(SERVER_META)?;
        let effective_cfg = Self::effective_config_in_txn(cfg, &server_meta)?;
        let cfg = effective_cfg.as_ref();
        let admin_table = read_txn.open_table(ADMIN_MEMBERS)?;
        let reg_table = read_txn.open_table(REGISTERED_USERS)?;
        let Some(reg_guard) = reg_table.get(pubkey)? else {
            return Ok(None);
        };
        let rec: RegisteredUserRecord = serde_json::from_slice(reg_guard.value())?;

        let slot_meta = read_txn.open_table(SLOT_META)?;
        let media_meta = read_txn.open_table(MEDIA_META)?;
        let post_acl = read_txn.open_table(POST_ACL)?;
        let post_inboxes = read_txn.open_table(POST_INBOXES)?;
        let usage = quota::collect_owner_storage_usage(
            &slot_meta,
            &media_meta,
            &post_acl,
            &post_inboxes,
            pubkey,
        )?;
        let summary =
            self.build_admin_user_summary_in_txn(&admin_table, cfg, rec, usage, now_secs)?;
        Ok(Some(summary))
    }

    pub fn set_user_admin_label(
        &self,
        cfg: &Config,
        pubkey: &str,
        label_opt: Option<&str>,
        now_secs: u64,
    ) -> Result<AdminUserSummary, DbError> {
        let validated = match label_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(validate_encrypted_admin_label(raw)?),
            None => None,
        };
        let write_txn = self.db.begin_write()?;
        {
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let mut rec: RegisteredUserRecord = match reg_table.get(pubkey)? {
                Some(g) => serde_json::from_slice(g.value())?,
                None => return Err(DbError::http(404, "Registered user not found")),
            };
            rec.encrypted_admin_label = validated;
            rec.updated_at = now_secs;
            reg_table.insert(pubkey, serde_json::to_vec(&rec)?.as_slice())?;
        }
        write_txn.commit()?;
        self.get_admin_user_summary(cfg, pubkey, now_secs)?
            .ok_or_else(|| DbError::http(404, "Registered user not found"))
    }

    pub fn list_redeem_codes(&self) -> Result<Vec<RedeemCodeRecord>, DbError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(REDEEM_CODES)?;
        let mut out = Vec::new();
        for entry in table.iter()? {
            let (_, v) = entry?;
            let rec: RedeemCodeRecord = serde_json::from_slice(v.value())?;
            out.push(rec);
        }
        out.sort_by_key(|c| std::cmp::Reverse(c.created_at));
        Ok(out)
    }

    pub fn set_user_status(
        &self,
        pubkey: &str,
        status: AccountStatus,
        now_secs: u64,
    ) -> Result<(), DbError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let mut rec: RegisteredUserRecord = match reg_table.get(pubkey)? {
                Some(g) => serde_json::from_slice(g.value())?,
                None => return Err(DbError::http(404, "Registered user not found")),
            };
            rec.status = status;
            rec.updated_at = now_secs;
            reg_table.insert(pubkey, serde_json::to_vec(&rec)?.as_slice())?;
        }
        write_txn.commit()?;
        Ok(())
    }
}
