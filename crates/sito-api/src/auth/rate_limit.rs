//! Per-account API rate limiting.
//!
//! This is an account-wide ceiling charged once per authenticated administrative
//! request. It does not replace the per-IP login/TOTP limits or the
//! per-endpoint stats/query-log limits; all of them still apply and the
//! stricter one wins.
//!
//! Buckets are keyed by account:
//!
//! * a browser session uses its username;
//! * an API token with an owner uses the owner's username, so every session and
//!   token of that account shares one bucket;
//! * a legacy ownerless token uses its token id in a separate namespace, so it
//!   can never collide with an account name.
//!
//! The bucket table is bounded ([`MAX_API_RATE_BUCKETS`]) and pruned on every
//! check, matching the existing stats/query-log limiters. The happy path only
//! performs one `HashMap` lookup on a borrowed `&str`; the key is allocated only
//! when a new bucket is inserted.

use crate::error::ProblemDetails;
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A 429 problem that advertises the one-second retry window.
///
/// Shared by the query-log and statistics endpoints so both rate-limit
/// responses keep the same `Retry-After` contract.
#[derive(Debug)]
pub struct RetryAfterError(pub(crate) ProblemDetails);

impl RetryAfterError {
    pub(crate) fn new(problem: ProblemDetails) -> Self {
        Self(problem)
    }
}

impl IntoResponse for RetryAfterError {
    fn into_response(self) -> Response {
        self.0.into_response_with_retry_after()
    }
}

/// Bounded fixed-window limiter keyed by an arbitrary owned key.
///
/// The semantics are the query-log/statistics contract: prune expired
/// windows, evict one arbitrary bucket when a new key arrives at the cap,
/// reset an expired bucket, then charge the request. It is deliberately not
/// the per-account [`ApiRateLimiter`]: that one tracks two key namespaces and
/// returns a computed retry-after.
#[derive(Debug)]
pub(crate) struct BoundedKeyRateLimiter<K> {
    limit: u32,
    window: Duration,
    max_buckets: usize,
    buckets: Mutex<HashMap<K, (Instant, u32)>>,
}

impl<K: Eq + Hash + Clone> BoundedKeyRateLimiter<K> {
    pub(crate) fn new(limit: u32, window: Duration, max_buckets: usize) -> Self {
        Self {
            limit,
            window,
            max_buckets,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Charges one request to `key`; returns true when the budget is spent.
    pub(crate) fn check(&self, key: K) -> bool {
        self.check_at(key, Instant::now())
    }

    /// Clock-injected variant used by deterministic eviction tests.
    fn check_at(&self, key: K, now: Instant) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        buckets.retain(|_, (start, _)| now.duration_since(*start) <= self.window);
        if buckets.len() >= self.max_buckets && !buckets.contains_key(&key) {
            // Evict one (typically stale) bucket to keep the table bounded.
            if let Some(victim) = buckets.keys().next().cloned() {
                buckets.remove(&victim);
            }
        }
        let entry = buckets.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) > self.window {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 > self.limit
    }
}

/// Fixed window for the per-account limit.
pub(crate) const API_RATE_WINDOW: Duration = Duration::from_secs(60);

/// Maximum tracked accounts/ownerless tokens. Keeps memory bounded when many
/// (possibly short-lived) accounts or tokens exist.
pub(crate) const MAX_API_RATE_BUCKETS: usize = 8_192;

/// Account key for one authenticated request.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ApiAccountKey<'a> {
    /// A session or an API token owned by this account.
    Account(&'a str),
    /// A legacy API token without an owner, keyed by token id.
    Ownerless(&'a str),
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    window_start: Instant,
    count: u32,
}

#[derive(Debug, Default)]
struct BucketMap {
    accounts: HashMap<String, Bucket>,
    ownerless: HashMap<String, Bucket>,
}

impl BucketMap {
    fn len(&self) -> usize {
        self.accounts.len() + self.ownerless.len()
    }

    fn contains(&self, key: ApiAccountKey<'_>) -> bool {
        match key {
            ApiAccountKey::Account(name) => self.accounts.contains_key(name),
            ApiAccountKey::Ownerless(id) => self.ownerless.contains_key(id),
        }
    }

    /// Drops every bucket whose window ended at or before `now`.
    fn retain_active(&mut self, now: Instant) {
        self.accounts.retain(|_, bucket| {
            now.saturating_duration_since(bucket.window_start) <= API_RATE_WINDOW
        });
        self.ownerless.retain(|_, bucket| {
            now.saturating_duration_since(bucket.window_start) <= API_RATE_WINDOW
        });
    }

    /// Removes the bucket with the oldest window start.
    fn evict_oldest(&mut self) {
        let oldest_account = self
            .accounts
            .iter()
            .min_by_key(|(_, bucket)| bucket.window_start)
            .map(|(name, _)| name.clone());
        let oldest_ownerless = self
            .ownerless
            .iter()
            .min_by_key(|(_, bucket)| bucket.window_start)
            .map(|(id, _)| id.clone());
        match (oldest_account, oldest_ownerless) {
            (Some(name), Some(id)) => {
                let account_start = self.accounts[&name].window_start;
                let ownerless_start = self.ownerless[&id].window_start;
                if account_start <= ownerless_start {
                    self.accounts.remove(&name);
                } else {
                    self.ownerless.remove(&id);
                }
            }
            (Some(name), None) => {
                self.accounts.remove(&name);
            }
            (None, Some(id)) => {
                self.ownerless.remove(&id);
            }
            (None, None) => {}
        }
    }
}

/// Borrows an existing bucket or inserts a fresh one.
///
/// Uses the entry API so a missing bucket can never hit a panicking
/// `get_mut(..).expect(..)`. This path runs on API authentication requests,
/// not per DNS query, so the one `String` key allocation per charge is
/// acceptable for the no-panic guarantee.
fn charge_map<'a>(
    buckets: &'a mut HashMap<String, Bucket>,
    key: &str,
    now: Instant,
) -> &'a mut Bucket {
    buckets.entry(key.to_string()).or_insert(Bucket {
        window_start: now,
        count: 0,
    })
}

/// Bounded per-account fixed-window limiter.
#[derive(Debug)]
pub(crate) struct ApiRateLimiter {
    /// Current limit in requests per minute. `0` disables the limiter.
    limit: AtomicUsize,
    buckets: Mutex<BucketMap>,
}

impl ApiRateLimiter {
    pub(crate) fn new(limit: u32) -> Self {
        Self {
            limit: AtomicUsize::new(usize::try_from(limit).unwrap_or(usize::MAX)),
            buckets: Mutex::new(BucketMap::default()),
        }
    }

    pub(crate) fn set_limit(&self, limit: u32) {
        self.limit.store(
            usize::try_from(limit).unwrap_or(usize::MAX),
            Ordering::Relaxed,
        );
    }

    pub(crate) fn limit(&self) -> u32 {
        u32::try_from(self.limit.load(Ordering::Relaxed)).unwrap_or(u32::MAX)
    }

    /// Charges one request to `key`.
    ///
    /// Returns `Err(retry_after_secs)` when the account already consumed its
    /// allowance for the current window. `0` disables the limiter and never
    /// allocates a bucket.
    pub(crate) fn check(&self, key: ApiAccountKey<'_>) -> Result<(), u64> {
        self.check_at(key, Instant::now())
    }

    /// Clock-injected variant used by tests for deterministic window resets.
    fn check_at(&self, key: ApiAccountKey<'_>, now: Instant) -> Result<(), u64> {
        let limit = self.limit.load(Ordering::Relaxed);
        if limit == 0 {
            return Ok(());
        }

        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        buckets.retain_active(now);

        if buckets.len() >= MAX_API_RATE_BUCKETS && !buckets.contains(key) {
            buckets.evict_oldest();
        }

        let bucket = match key {
            ApiAccountKey::Account(name) => charge_map(&mut buckets.accounts, name, now),
            ApiAccountKey::Ownerless(id) => charge_map(&mut buckets.ownerless, id, now),
        };

        if now.saturating_duration_since(bucket.window_start) > API_RATE_WINDOW {
            *bucket = Bucket {
                window_start: now,
                count: 0,
            };
        }

        bucket.count = bucket.count.saturating_add(1);
        if bucket.count > u32::try_from(limit).unwrap_or(u32::MAX) {
            let elapsed = now.saturating_duration_since(bucket.window_start);
            let remaining = API_RATE_WINDOW.saturating_sub(elapsed);
            // Round up so a client never retries before the window reset.
            let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
            return Err(seconds.max(1));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(limit: u32) -> ApiRateLimiter {
        ApiRateLimiter::new(limit)
    }

    #[test]
    fn test_accounts_have_independent_buckets() {
        let limiter = limiter(2);
        let start = Instant::now();
        assert!(
            limiter
                .check_at(ApiAccountKey::Account("alice"), start)
                .is_ok()
        );
        assert!(
            limiter
                .check_at(ApiAccountKey::Account("alice"), start)
                .is_ok()
        );
        assert!(
            limiter
                .check_at(ApiAccountKey::Account("alice"), start)
                .is_err(),
            "the third request in the window must be rejected"
        );
        assert!(
            limiter
                .check_at(ApiAccountKey::Account("bob"), start)
                .is_ok(),
            "another account must keep its own allowance"
        );
    }

    #[test]
    fn test_ownerless_tokens_are_separate_from_accounts() {
        let limiter = limiter(1);
        let start = Instant::now();
        assert!(
            limiter
                .check_at(ApiAccountKey::Ownerless("tok_a"), start)
                .is_ok()
        );
        assert!(
            limiter
                .check_at(ApiAccountKey::Account("tok_a"), start)
                .is_ok(),
            "an account with the same name as a token id must not share its bucket"
        );
        assert!(
            limiter
                .check_at(ApiAccountKey::Ownerless("tok_a"), start)
                .is_err()
        );
        assert!(
            limiter
                .check_at(ApiAccountKey::Ownerless("tok_b"), start)
                .is_ok(),
            "ownerless tokens are keyed individually"
        );
    }

    #[test]
    fn test_zero_disables_the_limiter() {
        let limiter = limiter(0);
        let start = Instant::now();
        for _ in 0..1_000 {
            assert!(
                limiter
                    .check_at(ApiAccountKey::Account("alice"), start)
                    .is_ok()
            );
        }
        assert_eq!(
            limiter
                .buckets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            0,
            "a disabled limiter must not allocate buckets"
        );
    }

    #[test]
    fn test_window_resets_after_the_fixed_interval() {
        let limiter = limiter(1);
        let start = Instant::now();
        assert!(
            limiter
                .check_at(ApiAccountKey::Account("alice"), start)
                .is_ok()
        );
        let retry_after = limiter
            .check_at(ApiAccountKey::Account("alice"), start)
            .expect_err("second request must be limited");
        assert_eq!(retry_after, 60, "Retry-After covers the whole window");
        assert!(
            limiter
                .check_at(
                    ApiAccountKey::Account("alice"),
                    start + API_RATE_WINDOW + Duration::from_millis(1)
                )
                .is_ok(),
            "a new window must restore the allowance"
        );
    }

    #[test]
    fn test_bucket_map_is_bounded() {
        let limiter = limiter(1);
        let start = Instant::now();
        for i in 0..(MAX_API_RATE_BUCKETS + 100) {
            let name = format!("account-{i}");
            assert!(
                limiter
                    .check_at(ApiAccountKey::Account(&name), start)
                    .is_ok()
            );
        }
        let len = limiter
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        assert!(
            len <= MAX_API_RATE_BUCKETS,
            "bucket table must stay bounded, got {len}"
        );
    }

    /// The shared query-log/stats limiter must keep the old eviction contract:
    /// stale windows are pruned, the table is capped by evicting one bucket
    /// for a new key, and a fresh window restores the allowance.
    #[test]
    fn test_rate_limiter_helper_preserves_eviction() {
        let limiter = BoundedKeyRateLimiter::<String>::new(1, Duration::from_secs(60), 2);
        let start = Instant::now();

        assert!(!limiter.check_at("a".to_string(), start));
        assert!(limiter.check_at("a".to_string(), start));

        assert!(!limiter.check_at("b".to_string(), start));
        assert!(
            !limiter.check_at("c".to_string(), start),
            "a new key after eviction starts with a fresh allowance"
        );
        let len = limiter
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        assert_eq!(len, 2, "the bucket table must stay bounded");

        assert!(
            !limiter.check_at("a".to_string(), start + Duration::from_secs(61)),
            "a new window must restore the allowance"
        );
    }

    /// The first charge for a key is the only reachable "missing bucket"
    /// state. It must insert and return the same bucket on the next charge
    /// without a panic (the old `get_mut(..).expect(..)` did not, if the
    /// invariant ever drifted).
    #[test]
    fn test_charge_map_first_charge_creates_and_reuses_the_bucket() {
        let mut buckets = HashMap::new();
        let now = Instant::now();

        let first = charge_map(&mut buckets, "alice", now);
        first.count = 1;
        let second = charge_map(&mut buckets, "alice", now + Duration::from_secs(1));
        second.count += 1;

        let bucket = buckets.get("alice").expect("bucket must exist");
        assert_eq!(bucket.count, 2);
        assert_eq!(
            bucket.window_start, now,
            "reusing a bucket must not reset its fixed window"
        );
        assert_eq!(buckets.len(), 1);
    }
}
