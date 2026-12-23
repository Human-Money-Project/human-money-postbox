use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::ProfileConfig;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database backend error: {0}")]
    Backend(String),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{status}: {message}")]
    Http { status: u16, message: String },
    #[error("This sync service has been revoked")]
    Revoked(Box<crate::crypto::RevocationNotice>),
    #[error("server_draining")]
    ServerDraining,
}

impl From<redb::Error> for DbError {
    fn from(e: redb::Error) -> Self {
        Self::Backend(e.to_string())
    }
}
impl From<redb::DatabaseError> for DbError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::Backend(e.to_string())
    }
}
impl From<redb::TransactionError> for DbError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Backend(e.to_string())
    }
}
impl From<redb::TableError> for DbError {
    fn from(e: redb::TableError) -> Self {
        Self::Backend(e.to_string())
    }
}
impl From<redb::StorageError> for DbError {
    fn from(e: redb::StorageError) -> Self {
        Self::Backend(e.to_string())
    }
}
impl From<redb::CommitError> for DbError {
    fn from(e: redb::CommitError) -> Self {
        Self::Backend(e.to_string())
    }
}

impl DbError {
    pub fn http(status: u16, message: impl Into<String>) -> Self {
        Self::Http {
            status,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminMemberRecord {
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Suspended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmailSlotStatus {
    pub active_count: u32,
    pub max_accounts: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredUserRecord {
    pub pubkey: String,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_hmac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_contact_email: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_admin_label: Option<String>,
    pub status: AccountStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub last_activity_at: u64,
    pub registration_gate: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotMetaRecord {
    pub owner_pubkey: String,
    pub channel: String,
    pub slot_id: String,
    pub size: usize,
    pub etag: String,
    pub mtime: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaMetaRecord {
    pub owner_pubkey: String,
    pub media_id: String,
    pub size: usize,
    pub etag: String,
    pub created_at: u64,
    pub last_access_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedeemCodeRecord {
    pub code: String,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_days: Option<u32>,
    pub max_uses: u32,
    pub used_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EffectiveAccess {
    pub profile_name: String,
    pub profile: ProfileConfig,
    pub allowed_channels: BTreeSet<String>,
    pub is_admin_member: bool,
    pub is_registered: bool,
    pub in_grace_period: bool,
    pub grace_until: Option<u64>,
    pub valid_until: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct HeadCapability {
    pub authorized: bool,
    pub allowed_channels: Vec<String>,
    pub channel_max_bytes: Option<usize>,
    pub channel_ttl_days: Option<u32>,
    pub slot_etag: Option<String>,
    pub slot_occupied: Option<bool>,
    pub media_max_count: Option<usize>,
    pub media_max_user_bytes: Option<u64>,
    pub media_used_count: usize,
    pub media_used_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncIndexEntry {
    pub id: String,
    pub channel: String,
    pub mtime: u64,
    pub size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminConfigOverrides {
    pub max_total_storage_mb: u64,
    pub max_members: usize,
    pub max_user_storage_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminStatusResponse {
    pub used_bytes: u64,
    pub max_bytes: u64,
    pub soft_limit_bytes: u64,
    pub soft_warning: bool,
    pub slot_count: usize,
    pub channel_counts: BTreeMap<String, usize>,
    #[serde(default)]
    pub channel_bytes: BTreeMap<String, u64>,
    pub admin_pubkey: String,
    pub max_members: usize,
    pub max_user_bytes: u64,
    pub admin_members_count: usize,
    pub registered_users_count: usize,
    pub free_pool_used_bytes: u64,
    pub free_pool_max_bytes: u64,
    pub protocol_version: u32,
    pub server_version: String,
    pub runtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_active_lock_quarter: Option<u16>,
    #[serde(default)]
    pub lock_used_inodes: u64,
    #[serde(default)]
    pub lock_max_inodes: u64,
    #[serde(default)]
    pub lock_used_buckets: u64,
    #[serde(default)]
    pub lock_max_buckets: u64,
    #[serde(default)]
    pub lock_frozen_buckets: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_selftest_passed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ops: Option<RustOpsStats>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserPoolBreakdown {
    pub free_users_count: usize,
    pub max_free_users: usize,
    pub profile_counts: BTreeMap<String, usize>,
    pub status_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotificationState {
    #[serde(default)]
    pub last_alert_sent: BTreeMap<String, u64>,
    #[serde(default)]
    pub last_alert_failed: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report_period: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report_sent_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report_failed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sent_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotificationSummary {
    pub enabled: bool,
    pub language: String,
    pub email_configured: bool,
    pub admin_email: String,
    pub webhook_configured: bool,
    pub webhook_host: String,
    pub webhook_format: String,
    pub report_schedule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report_period: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sent_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RustOpsStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_file_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_total_bytes: Option<u64>,
    pub media_channel_max_bytes: u64,
    pub users: UserPoolBreakdown,
    pub uptime_secs: u64,
    pub rate_limited_requests: u64,
    #[serde(default)]
    pub registration_limit_hits: u64,
    #[serde(default)]
    pub blocked_registration_subnets_today: usize,
    pub admin_auth_failures: u64,
    pub mail_failures: u64,
    pub lock_conflicts: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_events: Vec<crate::metrics::SecurityEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<crate::metrics::ActivitySnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_maintenance: Option<crate::metrics::MaintenanceSnapshot>,
    pub notifications: NotificationSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUserSummary {
    pub pubkey: String,
    pub profile: String,
    pub effective_profile: String,
    pub status: AccountStatus,
    pub valid_until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive_delete_at: Option<u64>,
    pub in_grace_period: bool,
    pub grace_until: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
    pub last_activity_at: u64,
    pub registration_gate: String,
    pub has_email_hmac: bool,
    pub contact_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_admin_label: Option<String>,
    pub is_admin_member: bool,
    pub used_bytes: u64,
    pub slot_count: usize,
    pub media_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminMemberSummary {
    pub pubkey: String,
    pub channels: Vec<String>,
    pub used_bytes: u64,
    pub slot_count: usize,
    pub media_count: usize,
    pub is_registered: bool,
    pub is_suspended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: u64,
    pub timestamp: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryUpdate {
    Keep,
    SetPermanent,
    ExtendOrSetDays(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelUpdate {
    Keep,
    Clear,
    Set(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteAccountOutcome {
    pub deleted_slots: usize,
    pub deleted_media: usize,
    pub deleted_account: bool,
    pub deleted_admin_members: usize,
    pub retained_suspension: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MaintenanceReport {
    pub pruned_nonces: usize,
    pub pruned_jtis: usize,
    pub finalized_downgrades: usize,
    pub normalized_free_expiries: usize,
    pub pruned_slots: usize,
    pub pruned_media: usize,
    #[serde(default)]
    pub pruned_post_inboxes: usize,
    pub pruned_inactive_free: usize,
    pub pruned_redeem_codes: usize,
    #[serde(default)]
    pub pruned_ticket_quotas: usize,
    pub purged_lock_buckets: usize,
    pub purged_lock_entries: u64,
}

impl MaintenanceReport {
    pub fn db_changed(&self) -> bool {
        self.pruned_nonces > 0
            || self.pruned_jtis > 0
            || self.finalized_downgrades > 0
            || self.normalized_free_expiries > 0
            || self.pruned_slots > 0
            || self.pruned_media > 0
            || self.pruned_post_inboxes > 0
            || self.pruned_inactive_free > 0
            || self.pruned_redeem_codes > 0
            || self.pruned_ticket_quotas > 0
    }

    pub fn changed(&self) -> bool {
        self.db_changed() || self.purged_lock_buckets > 0
    }

    pub fn has_audit_changes(&self) -> bool {
        self.finalized_downgrades > 0
            || self.normalized_free_expiries > 0
            || self.pruned_slots > 0
            || self.pruned_media > 0
            || self.pruned_post_inboxes > 0
            || self.pruned_inactive_free > 0
            || self.pruned_redeem_codes > 0
            || self.purged_lock_buckets > 0
    }

    pub fn summary(&self) -> String {
        if !self.changed() {
            return "no changes".to_string();
        }
        format!(
            "downgrades={}, free_norm={}, slots={}, media={}, post={}, inactive_free={}, codes={}, nonces={}, jtis={}, lock_buckets={}",
            self.finalized_downgrades,
            self.normalized_free_expiries,
            self.pruned_slots,
            self.pruned_media,
            self.pruned_post_inboxes,
            self.pruned_inactive_free,
            self.pruned_redeem_codes,
            self.pruned_nonces,
            self.pruned_jtis,
            self.purged_lock_buckets
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutOutcome {
    pub channel: String,
    pub bytes: usize,
    pub etag: String,
    pub evicted_media: usize,
    pub companion_cleared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionPrecondition {
    None,
    Absent,
    IfMatch(String),
}

pub fn channel_companion(channel: &str) -> Option<(&'static str, bool)> {
    match channel {
        "backup" => Some(("backup_delta", true)),
        "backup_delta" => Some(("backup", false)),
        _ => None,
    }
}

impl CompanionPrecondition {
    pub fn parse_strict(raw: &str) -> Result<Self, DbError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("W/") || trimmed.starts_with("w/") {
            return Err(DbError::http(400, "Invalid X-If-Companion-Match header"));
        }
        let inner = if trimmed.starts_with('"') || trimmed.ends_with('"') {
            if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
                return Err(DbError::http(400, "Invalid X-If-Companion-Match header"));
            }
            &trimmed[1..trimmed.len() - 1]
        } else {
            trimmed
        };
        if inner.is_empty() || inner.contains('"') || inner.contains(',') || inner == "*" {
            return Err(DbError::http(400, "Invalid X-If-Companion-Match header"));
        }
        if inner == "none" {
            return Ok(Self::Absent);
        }
        if inner.len() == 64 && inner.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(Self::IfMatch(inner.to_ascii_lowercase()));
        }
        Err(DbError::http(400, "Invalid X-If-Companion-Match header"))
    }

    pub fn is_active(&self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn evaluate(&self, live_companion_etag: Option<&str>) -> Result<(), DbError> {
        match self {
            Self::None => Ok(()),
            Self::Absent => match live_companion_etag {
                Some(cur) => Err(DbError::http(
                    412,
                    format!("COMPANION_ETAG_MISMATCH:{}", cur),
                )),
                None => Ok(()),
            },
            Self::IfMatch(expected) => match live_companion_etag {
                Some(cur) if cur == expected => Ok(()),
                Some(cur) => Err(DbError::http(
                    412,
                    format!("COMPANION_ETAG_MISMATCH:{}", cur),
                )),
                None => Err(DbError::http(412, "COMPANION_ETAG_MISMATCH:")),
            },
        }
    }
}

#[derive(Debug, Clone)]
pub enum ConditionalPrecondition {
    None,
    IfMatch(String),
    IfMatchAbsent,
    IfNoneMatchStar,
    IfNoneMatch(Vec<String>),
    All(Vec<ConditionalPrecondition>),
}

impl ConditionalPrecondition {
    pub fn from_headers(if_match: Option<&str>, if_none_match: Option<&str>) -> Self {
        let mut checks = Vec::new();
        if let Some(nm) = if_none_match {
            let mut has_star = false;
            let mut tags = Vec::new();
            for part in nm.split(',') {
                let cand = part.trim();
                if cand.is_empty() {
                    continue;
                }
                if cand == "*" {
                    has_star = true;
                    break;
                }
                let norm = normalize_etag(cand);
                if !norm.is_empty() {
                    tags.push(norm);
                }
            }
            if has_star {
                checks.push(Self::IfNoneMatchStar);
            } else if !tags.is_empty() {
                checks.push(Self::IfNoneMatch(tags));
            }
        }
        if let Some(m) = if_match {
            let clean = normalize_etag(m);
            if clean.is_empty() || clean == "none" {
                checks.push(Self::IfMatchAbsent);
            } else {
                checks.push(Self::IfMatch(clean));
            }
        }
        match checks.len() {
            0 => Self::None,
            1 => checks.into_iter().next().unwrap_or(Self::None),
            _ => Self::All(checks),
        }
    }

    pub fn evaluate(&self, live_etag: Option<&str>) -> Result<(), DbError> {
        match self {
            Self::None => Ok(()),
            Self::IfMatch(expected) => match live_etag {
                Some(cur) if cur == expected => Ok(()),
                Some(cur) => Err(DbError::http(412, format!("ETAG_MISMATCH:{}", cur))),
                None => Err(DbError::http(412, "ETAG_MISMATCH:")),
            },
            Self::IfMatchAbsent | Self::IfNoneMatchStar => match live_etag {
                Some(cur) => Err(DbError::http(412, format!("ETAG_MISMATCH:{}", cur))),
                None => Ok(()),
            },
            Self::IfNoneMatch(tags) => match live_etag {
                Some(cur) if tags.iter().any(|t| t == cur) => {
                    Err(DbError::http(412, format!("ETAG_MISMATCH:{}", cur)))
                }
                _ => Ok(()),
            },
            Self::All(list) => {
                for item in list {
                    item.evaluate(live_etag)?;
                }
                Ok(())
            }
        }
    }
}

pub fn normalize_etag(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_weak = trimmed.strip_prefix("W/").unwrap_or(trimmed);
    no_weak
        .trim_matches(|c| matches!(c, '"' | ' ' | '\t' | '\n' | '\r' | '\0' | '\x0B'))
        .to_string()
}
