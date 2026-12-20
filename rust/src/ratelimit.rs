use std::borrow::Borrow;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;
use parking_lot::Mutex;

use crate::crypto::unix_now;

const MAX_RATE_BUCKETS: usize = 65_536;
const MAX_SUBNET_ENTRIES: usize = 16_384;
const MAX_ADMIN_SESSIONS: usize = 4_096;
const BUCKET_STALE_SECS: u64 = 600;
const ADMIN_SESSION_IDLE_SECS: u64 = 3_600;
const ADMIN_SESSION_MAX_AGE_SECS: u64 = 8 * 3_600;
const ADMIN_FLASH_TTL_SECS: u64 = 300;
const ADMIN_AUTH_STAGE1_FAILURES: u32 = 5;
const ADMIN_AUTH_LOCK_STAGE1_SECS: u64 = 5 * 60;
const ADMIN_AUTH_LOCK_STAGE2_SECS: u64 = 15 * 60;
const ADMIN_AUTH_LOCK_STAGE3_SECS: u64 = 60 * 60;
const ADMIN_AUTH_RESET_IDLE_SECS: u64 = 24 * 3_600;
const ADMIN_AUTH_GLOBAL_WINDOW_SECS: u64 = 60;
const ADMIN_AUTH_GLOBAL_MAX_FAILURES_PER_MIN: usize = 20;
const MAX_USED_ADMIN_LOGIN_TICKETS: usize = 4_096;
const DELETE_REQ_WINDOW_SECS: u64 = 600;
const DELETE_REQ_MAX_PER_KEY: u32 = 3;

#[derive(Debug, Clone)]
pub struct AdminFlash {
    pub is_error: bool,
    pub message: String,
    pub created_codes: Vec<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
struct AdminSession {
    created_at: u64,
    expires_at: u64,
    flash: Option<AdminFlash>,
}

#[derive(Debug, Clone)]
struct AuthFailureWindow {
    window_start: u64,
    failures: u32,
}

#[derive(Debug, Clone)]
struct AdminAuthState {
    failures: u32,
    last_failure: u64,
    locked_until: u64,
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill_secs: u64,
}

#[derive(Debug, Clone)]
struct SubnetCounter {
    day_bucket: u64,
    count: u32,
}

#[derive(Debug)]
pub struct SubnetReservationGuard<'a> {
    limiter: &'a RateLimiter,
    key: Option<String>,
    day_bucket: u64,
}

impl<'a> SubnetReservationGuard<'a> {
    /// Commits a reserved subnet registration slot so dropping the guard keeps it counted.
    pub fn commit(mut self) {
        self.key = None;
    }
}

impl Drop for SubnetReservationGuard<'_> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let mut guard = self.limiter.subnet_registrations.lock();
        if let Some(entry) = guard.get_mut(&key) {
            if entry.day_bucket == self.day_bucket && entry.count > 0 {
                entry.count -= 1;
            }
        }
    }
}

#[derive(Debug)]
pub struct RateLimiter {
    ip_per_min: u32,
    pubkey_per_min: u32,
    seal_ip_per_min: u32,
    seal_pubkey_per_min: u32,
    max_ipv4_24_per_day: u32,
    max_ipv6_48_per_day: u32,
    ip_buckets: Mutex<HashMap<IpAddr, Bucket>>,
    pubkey_buckets: Mutex<HashMap<String, Bucket>>,
    seal_ip_buckets: Mutex<HashMap<IpAddr, Bucket>>,
    seal_pubkey_buckets: Mutex<HashMap<String, Bucket>>,
    subnet_registrations: Mutex<HashMap<String, SubnetCounter>>,
    admin_sessions: Mutex<HashMap<String, AdminSession>>,
    admin_auth_failures: Mutex<HashMap<IpAddr, AdminAuthState>>,
    admin_auth_global_failures: Mutex<VecDeque<u64>>,
    used_admin_login_tickets: Mutex<HashMap<[u8; 32], u64>>,
    delete_req_windows: Mutex<HashMap<String, AuthFailureWindow>>,
}

impl RateLimiter {
    pub fn new(
        ip_per_min: u32,
        pubkey_per_min: u32,
        max_ipv4_24_per_day: u32,
        max_ipv6_48_per_day: u32,
    ) -> Self {
        Self::new_with_seal_limits(
            ip_per_min,
            pubkey_per_min,
            ip_per_min.saturating_mul(3),
            pubkey_per_min.saturating_mul(3),
            max_ipv4_24_per_day,
            max_ipv6_48_per_day,
        )
    }

    pub fn new_with_seal_limits(
        ip_per_min: u32,
        pubkey_per_min: u32,
        seal_ip_per_min: u32,
        seal_pubkey_per_min: u32,
        max_ipv4_24_per_day: u32,
        max_ipv6_48_per_day: u32,
    ) -> Self {
        Self {
            ip_per_min: ip_per_min.max(1),
            pubkey_per_min: pubkey_per_min.max(1),
            seal_ip_per_min: seal_ip_per_min.max(1),
            seal_pubkey_per_min: seal_pubkey_per_min.max(1),
            max_ipv4_24_per_day,
            max_ipv6_48_per_day,
            ip_buckets: Mutex::new(HashMap::new()),
            pubkey_buckets: Mutex::new(HashMap::new()),
            seal_ip_buckets: Mutex::new(HashMap::new()),
            seal_pubkey_buckets: Mutex::new(HashMap::new()),
            subnet_registrations: Mutex::new(HashMap::new()),
            admin_sessions: Mutex::new(HashMap::new()),
            admin_auth_failures: Mutex::new(HashMap::new()),
            admin_auth_global_failures: Mutex::new(VecDeque::new()),
            used_admin_login_tickets: Mutex::new(HashMap::new()),
            delete_req_windows: Mutex::new(HashMap::new()),
        }
    }

    pub fn allow_ip(&self, ip: IpAddr) -> bool {
        let norm = rate_limit_ip_key(ip);
        Self::consume_key(&self.ip_buckets, &norm, || norm, self.ip_per_min)
    }

    pub fn allow_pubkey(&self, pubkey: &str) -> bool {
        Self::consume_key(
            &self.pubkey_buckets,
            pubkey,
            || pubkey.to_string(),
            self.pubkey_per_min,
        )
    }

    pub fn allow_seal_ip(&self, ip: IpAddr) -> bool {
        let norm = rate_limit_ip_key(ip);
        Self::consume_key(&self.seal_ip_buckets, &norm, || norm, self.seal_ip_per_min)
    }

    pub fn allow_seal_pubkey(&self, pubkey: &str) -> bool {
        Self::consume_key(
            &self.seal_pubkey_buckets,
            pubkey,
            || pubkey.to_string(),
            self.seal_pubkey_per_min,
        )
    }

    fn subnet_key_and_limit(&self, ip: IpAddr) -> (String, u32) {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                (
                    format!("v4:{}.{}.{}", o[0], o[1], o[2]),
                    self.max_ipv4_24_per_day,
                )
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                (
                    format!("v6:{:04x}:{:04x}:{:04x}", s[0], s[1], s[2]),
                    self.max_ipv6_48_per_day,
                )
            }
        }
    }

    pub fn is_registration_subnet_allowed(&self, ip: IpAddr) -> bool {
        let (key, limit) = self.subnet_key_and_limit(ip);
        if limit == 0 {
            return true;
        }
        let day_bucket = unix_now() / 86_400;
        let guard = self.subnet_registrations.lock();
        match guard.get(&key) {
            Some(entry) if entry.day_bucket == day_bucket => entry.count < limit,
            _ => true,
        }
    }

    /// Atomically reserves one daily `/24` or `/48` registration slot before DB/SMTP I/O.
    /// Rolling back on drop avoids permanent slot leaks when a registration fails.
    pub fn try_reserve_registration_subnet(
        &self,
        ip: IpAddr,
    ) -> Option<SubnetReservationGuard<'_>> {
        let day_bucket = unix_now() / 86_400;
        let (key, limit) = self.subnet_key_and_limit(ip);
        if limit == 0 {
            return Some(SubnetReservationGuard {
                limiter: self,
                key: None,
                day_bucket,
            });
        }
        let mut guard = self.subnet_registrations.lock();
        if !guard.contains_key(&key) && guard.len() >= MAX_SUBNET_ENTRIES {
            guard.retain(|_, v| v.day_bucket == day_bucket);
            if guard.len() >= MAX_SUBNET_ENTRIES {
                let target_len = MAX_SUBNET_ENTRIES * 3 / 4;
                let remove_n = guard.len().saturating_sub(target_len);
                let mut candidates: Vec<(String, bool, u32)> = guard
                    .iter()
                    .map(|(k, v)| {
                        let entry_limit = if k.starts_with("v6:") {
                            self.max_ipv6_48_per_day
                        } else {
                            self.max_ipv4_24_per_day
                        };
                        let saturated = entry_limit > 0 && v.count >= entry_limit;
                        (k.clone(), saturated, v.count)
                    })
                    .collect();
                candidates.sort_by_key(|(_, saturated, count)| (*saturated, *count));
                for (k, _, _) in candidates.into_iter().take(remove_n) {
                    guard.remove(&k);
                }
            }
        }
        let entry = guard.entry(key.clone()).or_insert(SubnetCounter {
            day_bucket,
            count: 0,
        });
        if entry.day_bucket != day_bucket {
            entry.day_bucket = day_bucket;
            entry.count = 0;
        }
        if entry.count >= limit {
            return None;
        }
        entry.count += 1;
        Some(SubnetReservationGuard {
            limiter: self,
            key: Some(key),
            day_bucket,
        })
    }

    pub fn check_and_record_registration_subnet(&self, ip: IpAddr) -> bool {
        self.try_reserve_registration_subnet(ip)
            .map(SubnetReservationGuard::commit)
            .is_some()
    }

    pub fn reset_registration_subnets(&self) -> usize {
        let mut guard = self.subnet_registrations.lock();
        let cleared = guard.len();
        guard.clear();
        cleared
    }

    pub fn blocked_registration_subnets_today(&self) -> usize {
        self.blocked_registration_subnets_at(unix_now())
    }

    pub(crate) fn blocked_registration_subnets_at(&self, now_secs: u64) -> usize {
        let day_bucket = now_secs / 86_400;
        let guard = self.subnet_registrations.lock();
        guard
            .iter()
            .filter(|(k, entry)| {
                if entry.day_bucket != day_bucket {
                    return false;
                }
                let limit = if k.starts_with("v6:") {
                    self.max_ipv6_48_per_day
                } else {
                    self.max_ipv4_24_per_day
                };
                limit > 0 && entry.count >= limit
            })
            .count()
    }

    pub fn allow_admin_auth_ip(&self, ip: IpAddr) -> bool {
        self.allow_admin_auth_ip_at(ip, unix_now())
    }

    pub(crate) fn allow_admin_auth_ip_at(&self, ip: IpAddr, now: u64) -> bool {
        {
            let mut global = self.admin_auth_global_failures.lock();
            while let Some(&ts) = global.front() {
                if now.saturating_sub(ts) >= ADMIN_AUTH_GLOBAL_WINDOW_SECS {
                    global.pop_front();
                } else {
                    break;
                }
            }
            if global.len() >= ADMIN_AUTH_GLOBAL_MAX_FAILURES_PER_MIN {
                return false;
            }
        }
        let key = rate_limit_ip_key(ip);
        let guard = self.admin_auth_failures.lock();
        match guard.get(&key) {
            Some(state) => now >= state.locked_until,
            None => true,
        }
    }

    pub fn record_admin_auth_failure(&self, ip: IpAddr) {
        self.record_admin_auth_failure_at(ip, unix_now());
    }

    pub(crate) fn record_admin_auth_failure_at(&self, ip: IpAddr, now: u64) {
        {
            let mut global = self.admin_auth_global_failures.lock();
            while let Some(&ts) = global.front() {
                if now.saturating_sub(ts) >= ADMIN_AUTH_GLOBAL_WINDOW_SECS {
                    global.pop_front();
                } else {
                    break;
                }
            }
            global.push_back(now);
        }
        let key = rate_limit_ip_key(ip);
        let mut guard = self.admin_auth_failures.lock();
        if !guard.contains_key(&key) && guard.len() >= MAX_RATE_BUCKETS {
            guard.retain(|_, s| {
                now < s.locked_until
                    || now.saturating_sub(s.last_failure) < ADMIN_AUTH_RESET_IDLE_SECS
            });
            if guard.len() >= MAX_RATE_BUCKETS {
                let target_len = MAX_RATE_BUCKETS * 3 / 4;
                let remove_n = guard.len().saturating_sub(target_len);
                let mut candidates: Vec<(IpAddr, bool, u64)> = guard
                    .iter()
                    .map(|(k, s)| (*k, now < s.locked_until, s.last_failure))
                    .collect();
                candidates.sort_by_key(|(_, locked, lf)| (*locked, *lf));
                for (k, _, _) in candidates.into_iter().take(remove_n) {
                    guard.remove(&k);
                }
            }
        }
        let entry = guard.entry(key).or_insert(AdminAuthState {
            failures: 0,
            last_failure: now,
            locked_until: 0,
        });
        if now >= entry.locked_until
            && now.saturating_sub(entry.last_failure) >= ADMIN_AUTH_RESET_IDLE_SECS
        {
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure = now;
        if entry.failures == ADMIN_AUTH_STAGE1_FAILURES {
            entry.locked_until = now.saturating_add(ADMIN_AUTH_LOCK_STAGE1_SECS);
        } else if entry.failures == ADMIN_AUTH_STAGE1_FAILURES + 1 {
            entry.locked_until = now.saturating_add(ADMIN_AUTH_LOCK_STAGE2_SECS);
        } else if entry.failures >= ADMIN_AUTH_STAGE1_FAILURES + 2 {
            entry.locked_until = now.saturating_add(ADMIN_AUTH_LOCK_STAGE3_SECS);
        }
    }

    pub fn clear_admin_auth_failures(&self, ip: IpAddr) {
        let key = rate_limit_ip_key(ip);
        self.admin_auth_failures.lock().remove(&key);
    }

    /// Consumes a verified admin login ticket digest so each ticket can be used strictly once.
    pub fn consume_admin_login_ticket(
        &self,
        ticket_hash: [u8; 32],
        expires_at: u64,
        now: u64,
    ) -> bool {
        let mut guard = self.used_admin_login_tickets.lock();
        if let Some(&exp) = guard.get(&ticket_hash) {
            if exp > now {
                return false;
            }
        }
        if !guard.contains_key(&ticket_hash) && guard.len() >= MAX_USED_ADMIN_LOGIN_TICKETS {
            guard.retain(|_, exp| *exp > now);
            if guard.len() >= MAX_USED_ADMIN_LOGIN_TICKETS {
                let target_len = MAX_USED_ADMIN_LOGIN_TICKETS * 3 / 4;
                let remove_n = guard.len().saturating_sub(target_len);
                let mut candidates: Vec<([u8; 32], u64)> =
                    guard.iter().map(|(k, exp)| (*k, *exp)).collect();
                candidates.sort_by_key(|(_, exp)| *exp);
                for (k, _) in candidates.into_iter().take(remove_n) {
                    guard.remove(&k);
                }
            }
        }
        guard.insert(ticket_hash, expires_at);
        true
    }

    /// Limits self-deletion confirmation emails per pubkey and per subnet (3 / 10 min)
    /// before checking whether the email matches, preventing SMTP abuse.
    pub fn allow_delete_request(&self, ip: IpAddr, pubkey: &str) -> bool {
        self.allow_delete_request_at(ip, pubkey, unix_now())
    }

    pub(crate) fn allow_delete_request_at(&self, ip: IpAddr, pubkey: &str, now: u64) -> bool {
        let (subnet_key, _) = self.subnet_key_and_limit(ip);
        let pk_key = format!("pk:{}", pubkey);
        let mut guard = self.delete_req_windows.lock();
        if guard.len() >= MAX_SUBNET_ENTRIES {
            guard.retain(|_, w| now.saturating_sub(w.window_start) < DELETE_REQ_WINDOW_SECS);
            if guard.len() >= MAX_SUBNET_ENTRIES {
                let target_len = MAX_SUBNET_ENTRIES * 3 / 4;
                let remove_n = guard.len().saturating_sub(target_len);
                let mut candidates: Vec<(String, u64)> = guard
                    .iter()
                    .map(|(k, w)| (k.clone(), w.window_start))
                    .collect();
                candidates.sort_by_key(|(_, ws)| *ws);
                for (k, _) in candidates.into_iter().take(remove_n) {
                    guard.remove(&k);
                }
            }
        }
        let pk_allowed = guard.get(&pk_key).is_none_or(|w| {
            now.saturating_sub(w.window_start) >= DELETE_REQ_WINDOW_SECS
                || w.failures < DELETE_REQ_MAX_PER_KEY
        });
        let sn_allowed = guard.get(&subnet_key).is_none_or(|w| {
            now.saturating_sub(w.window_start) >= DELETE_REQ_WINDOW_SECS
                || w.failures < DELETE_REQ_MAX_PER_KEY
        });
        if !pk_allowed || !sn_allowed {
            return false;
        }
        for key in [pk_key, subnet_key] {
            let entry = guard.entry(key).or_insert(AuthFailureWindow {
                window_start: now,
                failures: 0,
            });
            if now.saturating_sub(entry.window_start) >= DELETE_REQ_WINDOW_SECS {
                entry.window_start = now;
                entry.failures = 1;
            } else {
                entry.failures = entry.failures.saturating_add(1);
            }
        }
        true
    }

    pub fn create_admin_session(&self, session_id: String, ttl_secs: u64) {
        self.create_admin_session_at(session_id, ttl_secs, unix_now());
    }

    pub(crate) fn create_admin_session_at(&self, session_id: String, ttl_secs: u64, now: u64) {
        let idle_ttl = ttl_secs.min(ADMIN_SESSION_MAX_AGE_SECS);
        let mut guard = self.admin_sessions.lock();
        guard.retain(|_, s| Self::session_alive(s, now));
        if guard.len() >= MAX_ADMIN_SESSIONS && !guard.contains_key(&session_id) {
            if let Some(oldest_k) = guard
                .iter()
                .min_by_key(|(_, s)| s.expires_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_k);
            }
        }
        guard.insert(
            session_id,
            AdminSession {
                created_at: now,
                expires_at: now.saturating_add(idle_ttl),
                flash: None,
            },
        );
    }

    fn session_alive(sess: &AdminSession, now: u64) -> bool {
        now < sess.expires_at && now < sess.created_at.saturating_add(ADMIN_SESSION_MAX_AGE_SECS)
    }

    pub fn is_admin_session_valid(&self, session_id: &str) -> bool {
        self.is_admin_session_valid_at(session_id, unix_now())
    }

    pub(crate) fn is_admin_session_valid_at(&self, session_id: &str, now: u64) -> bool {
        let mut guard = self.admin_sessions.lock();
        match guard.get(session_id) {
            Some(sess) if Self::session_alive(sess, now) => true,
            Some(_) => {
                guard.remove(session_id);
                false
            }
            None => false,
        }
    }

    pub fn touch_admin_session(&self, session_id: &str) -> bool {
        self.touch_admin_session_at(session_id, unix_now())
    }

    pub(crate) fn touch_admin_session_at(&self, session_id: &str, now: u64) -> bool {
        let mut guard = self.admin_sessions.lock();
        match guard.get_mut(session_id) {
            Some(sess) if Self::session_alive(sess, now) => {
                let abs_cap = sess.created_at.saturating_add(ADMIN_SESSION_MAX_AGE_SECS);
                sess.expires_at = now.saturating_add(ADMIN_SESSION_IDLE_SECS).min(abs_cap);
                true
            }
            Some(_) => {
                guard.remove(session_id);
                false
            }
            None => false,
        }
    }

    pub fn validate_admin_session(&self, session_id: &str) -> bool {
        self.touch_admin_session(session_id)
    }

    pub fn set_admin_flash(
        &self,
        session_id: &str,
        is_error: bool,
        message: String,
        created_codes: Vec<String>,
    ) {
        let now = unix_now();
        let mut guard = self.admin_sessions.lock();
        if let Some(sess) = guard.get_mut(session_id) {
            if Self::session_alive(sess, now) {
                sess.flash = Some(AdminFlash {
                    is_error,
                    message,
                    created_codes,
                    expires_at: now.saturating_add(ADMIN_FLASH_TTL_SECS),
                });
            }
        }
    }

    pub fn take_admin_flash(&self, session_id: &str) -> Option<AdminFlash> {
        let now = unix_now();
        let mut guard = self.admin_sessions.lock();
        let sess = guard.get_mut(session_id)?;
        let flash = sess.flash.take()?;
        if flash.expires_at >= now {
            Some(flash)
        } else {
            None
        }
    }

    pub fn revoke_admin_session(&self, session_id: &str) {
        self.admin_sessions.lock().remove(session_id);
    }

    fn consume_key<K, Q>(
        map: &Mutex<HashMap<K, Bucket>>,
        key: &Q,
        to_owned: impl FnOnce() -> K,
        per_min: u32,
    ) -> bool
    where
        K: Eq + Hash + Clone + Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let now = unix_now();
        let cap = per_min as f64;
        let refill_rate = cap / 60.0;
        let mut guard = map.lock();
        if let Some(bucket) = guard.get_mut(key) {
            return Self::take_token(bucket, now, cap, refill_rate);
        }
        Self::evict_buckets_if_full(&mut guard, now);
        let mut bucket = Bucket {
            tokens: cap,
            last_refill_secs: now,
        };
        let allowed = Self::take_token(&mut bucket, now, cap, refill_rate);
        guard.insert(to_owned(), bucket);
        allowed
    }

    fn take_token(bucket: &mut Bucket, now: u64, cap: f64, refill_rate: f64) -> bool {
        let elapsed = now.saturating_sub(bucket.last_refill_secs) as f64;
        if elapsed > 0.0 {
            bucket.tokens = (bucket.tokens + elapsed * refill_rate).min(cap);
            bucket.last_refill_secs = now;
        }
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn evict_buckets_if_full<K: Eq + Hash + Clone>(guard: &mut HashMap<K, Bucket>, now: u64) {
        if guard.len() < MAX_RATE_BUCKETS {
            return;
        }
        guard.retain(|_, b| now.saturating_sub(b.last_refill_secs) < BUCKET_STALE_SECS);
        if guard.len() >= MAX_RATE_BUCKETS {
            let target_len = MAX_RATE_BUCKETS * 3 / 4;
            let remove_n = guard.len().saturating_sub(target_len);
            let mut candidates: Vec<(K, bool, u64)> = guard
                .iter()
                .map(|(k, b)| (k.clone(), b.tokens < 1.0, b.last_refill_secs))
                .collect();
            candidates.sort_by_key(|(_, throttled, ts)| (*throttled, *ts));
            for (k, _, _) in candidates.into_iter().take(remove_n) {
                guard.remove(&k);
            }
        }
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub(crate) fn rate_limit_ip_key(ip: IpAddr) -> IpAddr {
    match normalize_ip(ip) {
        IpAddr::V6(v6) if !v6.is_loopback() => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        other => other,
    }
}

pub fn extract_client_ip(
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    trusted_proxy_hops: u8,
) -> IpAddr {
    let peer_ip = normalize_ip(
        peer.map(|s| s.ip())
            .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1])),
    );
    if trusted_proxy_hops == 0 {
        return peer_ip;
    }
    let is_trusted_peer = match peer_ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    if !is_trusted_peer {
        return peer_ip;
    }
    // Split X-Forwarded-For on raw bytes so leading client-supplied obs-text (0x80..=0xFF)
    // cannot discard the proxy-appended hop. Never fall through to X-Real-IP when XFF is present.
    let mut saw_xff = false;
    let mut parts: Vec<&[u8]> = Vec::new();
    for v in headers.get_all("x-forwarded-for") {
        saw_xff = true;
        for slice in v.as_bytes().split(|&b| b == b',') {
            let trimmed = slice.trim_ascii();
            if !trimmed.is_empty() {
                parts.push(trimmed);
            }
        }
    }
    if saw_xff {
        if !parts.is_empty() {
            let hops = trusted_proxy_hops as usize;
            let idx = parts.len().saturating_sub(hops);
            if let Ok(s) = std::str::from_utf8(parts[idx]) {
                if let Ok(ip) = s.parse::<IpAddr>() {
                    return normalize_ip(ip);
                }
            }
        }
        return peer_ip;
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = real_ip.trim().parse::<IpAddr>() {
            return normalize_ip(ip);
        }
    }
    peer_ip
}

pub fn seconds_until_next_utc_day(now_secs: u64) -> u64 {
    let rem = 86_400 - (now_secs % 86_400);
    rem.max(60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::net::Ipv6Addr;

    #[test]
    fn test_s04_extract_client_ip_multi_xff_and_dualstack_mapped_v6() {
        // 1. Multiple X-Forwarded-For headers (client spoofed first, proxy appended second)
        let mut hdrs = HeaderMap::new();
        hdrs.append("x-forwarded-for", HeaderValue::from_static("198.51.100.99"));
        hdrs.append("x-forwarded-for", HeaderValue::from_static("203.0.113.7"));
        let loop_peer: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        assert_eq!(
            extract_client_ip(Some(loop_peer), &hdrs, 1),
            IpAddr::from([203, 0, 113, 7]),
            "Must consider ALL X-Forwarded-For header instances, not just the first"
        );

        // 2. Dual-stack IPv4-mapped IPv6 proxy peer (::ffff:127.0.0.1, ::ffff:172.18.0.2) and ULA (fd00::1)
        let mapped_loop: SocketAddr = "[::ffff:127.0.0.1]:4444".parse().unwrap();
        assert_eq!(
            extract_client_ip(Some(mapped_loop), &hdrs, 1),
            IpAddr::from([203, 0, 113, 7]),
            "IPv4-mapped loopback peer must be trusted as proxy"
        );
        let mapped_priv: SocketAddr = "[::ffff:172.18.0.2]:4444".parse().unwrap();
        assert_eq!(
            extract_client_ip(Some(mapped_priv), &hdrs, 1),
            IpAddr::from([203, 0, 113, 7]),
            "IPv4-mapped Docker private peer must be trusted as proxy"
        );
        let ula_peer: SocketAddr = "[fd00::1]:4444".parse().unwrap();
        assert_eq!(
            extract_client_ip(Some(ula_peer), &hdrs, 1),
            IpAddr::from([203, 0, 113, 7]),
            "IPv6 ULA peer must be trusted as proxy"
        );

        // 3. Untrusted public peer must NEVER trust X-Forwarded-For
        let pub_peer: SocketAddr = "192.0.2.50:4444".parse().unwrap();
        assert_eq!(
            extract_client_ip(Some(pub_peer), &hdrs, 1),
            IpAddr::from([192, 0, 2, 50])
        );

        // 4. Dual-stack IPv4-mapped IPv6 clients must NOT collapse into v6:0000:0000:0000
        let rl = RateLimiter::new(10, 10, 1, 1);
        let mapped_a = IpAddr::V6("::ffff:192.0.2.1".parse::<Ipv6Addr>().unwrap());
        let mapped_b = IpAddr::V6("::ffff:198.51.100.1".parse::<Ipv6Addr>().unwrap());
        let plain_a2 = IpAddr::from([192, 0, 2, 2]);
        assert!(rl.check_and_record_registration_subnet(mapped_a));
        assert!(
            rl.check_and_record_registration_subnet(mapped_b),
            "Distinct IPv4-mapped /24 subnets must not collide in v6:0000:0000:0000"
        );
        assert!(
            !rl.check_and_record_registration_subnet(plain_a2),
            "Plain IPv4 in same /24 as mapped IPv4 must share the /24 subnet cap"
        );
    }

    #[test]
    fn test_s04_ratelimiter_bounded_maps_and_preserves_throttled() {
        let rl = RateLimiter::new(2, 2, 2, 2);
        let attacker_ip = IpAddr::from([198, 51, 100, 1]);
        assert!(rl.allow_ip(attacker_ip));
        assert!(rl.allow_ip(attacker_ip));
        assert!(!rl.allow_ip(attacker_ip));

        // Flood 70,000 unique IPs within the active window (< 600s), each taking 1 token
        for i in 0u32..70_000 {
            let b1 = ((i >> 16) & 0xff) as u8;
            let b2 = ((i >> 8) & 0xff) as u8;
            let b3 = (i & 0xff) as u8;
            assert!(rl.allow_ip(IpAddr::from([10, b1, b2, b3])));
        }
        assert!(
            rl.ip_buckets.lock().len() <= 65_536,
            "ip_buckets must stay bounded under active IP flood"
        );
        assert!(
            !rl.allow_ip(attacker_ip),
            "Throttled IP bucket must be preserved ahead of idle unthrottled flood IPs"
        );

        let blocked_subnet_ip = IpAddr::from([192, 0, 2, 10]);
        assert!(rl.check_and_record_registration_subnet(blocked_subnet_ip));
        assert!(rl.check_and_record_registration_subnet(blocked_subnet_ip));
        assert!(!rl.check_and_record_registration_subnet(blocked_subnet_ip));

        for i in 0u32..20_000 {
            let b1 = ((i >> 8) & 0xff) as u8;
            let b2 = (i & 0xff) as u8;
            assert!(rl.check_and_record_registration_subnet(IpAddr::from([172, b1, b2, 1])));
        }
        assert!(
            rl.subnet_registrations.lock().len() <= 16_384,
            "subnet_registrations must stay bounded under /24 flood"
        );
        assert!(
            !rl.check_and_record_registration_subnet(blocked_subnet_ip),
            "Saturated /24 subnet cap must remain enforced under flood"
        );
    }

    #[test]
    fn test_s04_ipv6_slash64_rate_limit_grouping() {
        let rl = RateLimiter::new(2, 10, 10, 10);
        let a1: IpAddr = "2001:db8:abcd:0001::1".parse().unwrap();
        let a2: IpAddr = "2001:db8:abcd:0001:ffff:ffff:ffff:9999".parse().unwrap();
        let b1: IpAddr = "2001:db8:abcd:0002::1".parse().unwrap();
        let lo: IpAddr = "::1".parse().unwrap();

        assert!(rl.allow_ip(a1));
        assert!(rl.allow_ip(a2));
        assert!(
            !rl.allow_ip(a2),
            "Distinct /128 addresses in the same /64 must share one rate-limit bucket"
        );
        assert!(
            rl.allow_ip(b1),
            "Different /64 prefix must have an independent bucket"
        );
        assert!(
            rl.allow_ip(lo),
            "IPv6 loopback ::1 must stay isolated from 0000:0000:0000:0000::/64"
        );
    }

    #[test]
    fn subnet_reservation_guard_releases_uncommitted_slot_on_drop_and_keeps_committed() {
        let rl = RateLimiter::new(100, 100, 1, 1);
        let ip1: IpAddr = "203.0.113.10".parse().unwrap();
        let ip2: IpAddr = "203.0.113.20".parse().unwrap();

        {
            let _uncommitted = rl
                .try_reserve_registration_subnet(ip1)
                .expect("first reservation must succeed");
            assert!(
                rl.try_reserve_registration_subnet(ip2).is_none(),
                "in-flight reservation must block concurrent burst from same /24"
            );
        }

        let committed = rl
            .try_reserve_registration_subnet(ip2)
            .expect("dropped uncommitted reservation must free capacity");
        committed.commit();
        assert!(
            rl.try_reserve_registration_subnet(ip1).is_none(),
            "committed reservation must stay consumed for the day"
        );
    }

    #[test]
    fn admin_session_enforces_idle_and_absolute_8h_cap_and_csrf_order() {
        let rl = RateLimiter::new(100, 100, 10, 10);
        let t0 = 1_700_000_000u64;
        rl.create_admin_session_at("s1".to_string(), 3600, t0);
        rl.create_admin_session_at("s2".to_string(), 3600, t0);

        // Idle timeout: s2 expires after 1h without activity
        assert!(rl.is_admin_session_valid_at("s2", t0 + 3599));
        assert!(!rl.is_admin_session_valid_at("s2", t0 + 3600));
        assert!(!rl.touch_admin_session_at("s2", t0 + 3500));

        // Active s1: periodic touches extend 1h idle expiry, up to absolute 8h cap
        assert!(rl.is_admin_session_valid_at("s1", t0 + 3599));
        for step in (3500..=27_500).step_by(3000) {
            assert!(
                rl.touch_admin_session_at("s1", t0 + step),
                "touch at +{step}s should extend active session"
            );
        }
        // Touching at 7h50m only extends up to t0 + 28800 (8h)
        assert!(rl.touch_admin_session_at("s1", t0 + 28_200));
        assert!(rl.is_admin_session_valid_at("s1", t0 + 28_799));
        assert!(!rl.is_admin_session_valid_at("s1", t0 + 28_800));
        assert!(!rl.touch_admin_session_at("s1", t0 + 28_800));
    }

    #[test]
    fn extract_client_ip_handles_obs_text_xff_and_blocks_x_real_ip_fallback() {
        let proxy_peer = SocketAddr::from(([127, 0, 0, 1], 4000));
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(b"\x80, 203.0.113.42").unwrap(),
        );
        hdrs.insert("x-real-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(
            extract_client_ip(Some(proxy_peer), &hdrs, 1),
            IpAddr::from([203, 0, 113, 42])
        );

        // When XFF is present with no parseable IP, must fall back to peer_ip, NEVER X-Real-IP.
        let mut bad_xff = HeaderMap::new();
        bad_xff.insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(b"\x80\xff").unwrap(),
        );
        bad_xff.insert("x-real-ip", "198.51.100.99".parse().unwrap());
        assert_eq!(
            extract_client_ip(Some(proxy_peer), &bad_xff, 1),
            IpAddr::from([127, 0, 0, 1])
        );
    }

    #[test]
    fn admin_auth_failures_enforces_hard_cap_eviction() {
        let rl = RateLimiter::new(100, 100, 10, 10);
        let now = 1_700_000_000u64;
        for i in 0..(MAX_RATE_BUCKETS + 10) {
            let ip = IpAddr::from([
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ]);
            rl.record_admin_auth_failure_at(ip, now);
        }
        assert!(rl.admin_auth_failures.lock().len() <= MAX_RATE_BUCKETS);
    }

    #[test]
    fn delete_request_cooldown_limits_per_pubkey_and_subnet() {
        let rl = RateLimiter::new(100, 100, 10, 10);
        let now = 1_700_000_000u64;
        let ip = IpAddr::from([203, 0, 113, 10]);
        let pk = "a".repeat(64);
        assert!(rl.allow_delete_request_at(ip, &pk, now));
        assert!(rl.allow_delete_request_at(ip, &pk, now + 1));
        assert!(rl.allow_delete_request_at(ip, &pk, now + 2));
        assert!(!rl.allow_delete_request_at(ip, &pk, now + 3));
        assert!(rl.allow_delete_request_at(ip, &pk, now + DELETE_REQ_WINDOW_SECS));
    }

    #[test]
    fn admin_auth_progressive_backoff_ipv6_64_and_clear() {
        let rl = RateLimiter::new(100, 100, 10, 10);
        let t0 = 1_700_000_000u64;
        let v6_a: IpAddr = "2001:db8:abcd:0012::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:0012::99".parse().unwrap();

        // Failures 1..4 remain allowed
        for i in 0..4 {
            rl.record_admin_auth_failure_at(v6_a, t0 + i);
            assert!(rl.allow_admin_auth_ip_at(v6_b, t0 + i));
        }

        // Failure 5 locks the entire IPv6 /64 for 5 minutes (300s)
        rl.record_admin_auth_failure_at(v6_a, t0 + 4);
        assert!(!rl.allow_admin_auth_ip_at(v6_b, t0 + 4));
        assert!(!rl.allow_admin_auth_ip_at(v6_b, t0 + 4 + 299));
        assert!(rl.allow_admin_auth_ip_at(v6_b, t0 + 4 + 300));

        // Failure 6 after stage 1 locks for 15 minutes (900s)
        let t1 = t0 + 4 + 300;
        rl.record_admin_auth_failure_at(v6_b, t1);
        assert!(!rl.allow_admin_auth_ip_at(v6_a, t1 + 899));
        assert!(rl.allow_admin_auth_ip_at(v6_a, t1 + 900));

        // Failure 7 after stage 2 locks for 60 minutes (3600s)
        let t2 = t1 + 900;
        rl.record_admin_auth_failure_at(v6_a, t2);
        assert!(!rl.allow_admin_auth_ip_at(v6_b, t2 + 3599));
        assert!(rl.allow_admin_auth_ip_at(v6_b, t2 + 3600));

        // Clear resets failures cleanly
        rl.clear_admin_auth_failures(v6_b);
        rl.record_admin_auth_failure_at(v6_a, t2 + 3600);
        assert!(rl.allow_admin_auth_ip_at(v6_a, t2 + 3600));
    }

    #[test]
    fn admin_auth_global_failure_cap_blocks_21st_ip_for_60s() {
        let rl = RateLimiter::new(100, 100, 10, 10);
        let t0 = 1_700_000_000u64;
        for i in 0..ADMIN_AUTH_GLOBAL_MAX_FAILURES_PER_MIN {
            let ip = IpAddr::from([198, 51, 100, (i + 1) as u8]);
            assert!(rl.allow_admin_auth_ip_at(ip, t0));
            rl.record_admin_auth_failure_at(ip, t0);
        }
        let innocent_ip = IpAddr::from([203, 0, 113, 250]);
        assert!(!rl.allow_admin_auth_ip_at(innocent_ip, t0 + 1));
        assert!(!rl.allow_admin_auth_ip_at(innocent_ip, t0 + 59));
        assert!(rl.allow_admin_auth_ip_at(innocent_ip, t0 + 60));
    }

    #[test]
    fn consume_admin_login_ticket_rejects_replay_and_caps_memory() {
        let rl = RateLimiter::new(100, 100, 10, 10);
        let now = 1_700_000_000u64;
        let h = [0x42u8; 32];
        assert!(rl.consume_admin_login_ticket(h, now + 600, now));
        assert!(!rl.consume_admin_login_ticket(h, now + 600, now + 1));
        assert!(rl.consume_admin_login_ticket(h, now + 1200, now + 601));

        for i in 0..(MAX_USED_ADMIN_LOGIN_TICKETS + 50) {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert!(rl.consume_admin_login_ticket(key, now + 600 + i as u64, now));
        }
        assert!(rl.used_admin_login_tickets.lock().len() <= MAX_USED_ADMIN_LOGIN_TICKETS);
    }

    #[test]
    fn reset_registration_subnets_clears_blocked_count_and_unblocks() {
        let rl = RateLimiter::new(100, 100, 2, 2);
        let ip = IpAddr::from([203, 0, 113, 42]);
        let ip_same_subnet = IpAddr::from([203, 0, 113, 99]);

        assert!(rl.check_and_record_registration_subnet(ip));
        assert_eq!(rl.blocked_registration_subnets_today(), 0);
        assert!(rl.check_and_record_registration_subnet(ip_same_subnet));
        assert_eq!(rl.blocked_registration_subnets_today(), 1);
        assert!(rl.try_reserve_registration_subnet(ip).is_none());

        let cleared = rl.reset_registration_subnets();
        assert_eq!(cleared, 1);
        assert_eq!(rl.blocked_registration_subnets_today(), 0);
        assert!(rl.try_reserve_registration_subnet(ip).is_some());
    }

    #[test]
    fn seconds_until_next_utc_day_has_minimum_60s_floor() {
        assert_eq!(seconds_until_next_utc_day(86_400 * 10), 86_400);
        assert_eq!(seconds_until_next_utc_day(86_400 * 10 + 3600), 82_800);
        assert_eq!(seconds_until_next_utc_day(86_400 * 10 - 15), 60);
    }
}
