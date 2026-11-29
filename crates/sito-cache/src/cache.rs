//! In-memory DNS cache implementation using moka with weighted byte sizing.

use arc_swap::ArcSwap;
use moka::future::Cache;
use moka::ops::compute::{CompResult, Op};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;
use tracing::{debug, trace, warn};

use sito_core::config::CacheConfig;
use sito_proto::rdata::SOA;
use sito_proto::{
    DNSClass, Message, MessageType, Name, RData, Record, RecordType, ResponseCode, encode_message,
};

use crate::entry::{CacheEntry, PolicyEpoch, ValidationStatus};
use crate::key::CacheKey;

/// TTL (seconds) clamped onto records served from stale cache per RFC 8767 §5.
const STALE_SERVE_TTL: u32 = 30;

/// Lifespan (seconds) of a cached strict-mode DNSSEC `Bogus` SERVFAIL.
///
/// A Bogus decision is fail-closed and carries no answer data, but it is still
/// a transient judgement about current chain/key material. Keeping the window
/// short bounds how long a transient validation failure can suppress a name
/// after the underlying problem clears. RFC 2308 negative caching does not
/// apply because SERVFAIL is not a cacheable RCODE there, so this entry is
/// created only through
/// [`DnsCache::insert_validation_failure_at_epochs`].
pub const DNSSEC_BOGUS_CACHE_TTL: u32 = 5;

/// Maximum lifespan (seconds) of a cached `Indeterminate` validation result.
///
/// In log-only mode an inconclusive (or Bogus) answer is recorded as
/// `Indeterminate`. It is never served to a validating client and must not
/// linger for the full record TTL, because the resolver's validation state can
/// change independently of the answer data. The insert caps both the entry
/// lifespan and its record TTLs to this window.
pub const DNSSEC_INDETERMINATE_CACHE_TTL: u32 = 30;

/// Lifespan bound for a fail-closed (`Bogus`) or inconclusive
/// (`Indeterminate`) entry, or `None` for an ordinary validation status.
///
/// The insert path clamps to this value, and the read/re-clamp paths apply the
/// same bound defensively so the short windows are cache invariants rather
/// than a convention enforced only at the call site.
fn failure_lifespan_cap(status: ValidationStatus) -> Option<u32> {
    match status {
        ValidationStatus::Bogus => Some(DNSSEC_BOGUS_CACHE_TTL),
        ValidationStatus::Indeterminate => Some(DNSSEC_INDETERMINATE_CACHE_TTL),
        ValidationStatus::Secure | ValidationStatus::Insecure | ValidationStatus::Unchecked => None,
    }
}

/// Whether a status-less getter may return an entry with this status.
///
/// This is an allow-list: only statuses that are authenticated answers
/// (`Secure`/`Insecure`) or, when validation is inactive, a genuinely
/// unvalidated answer (`Unchecked`) are returnable. `Bogus` is a fail-closed
/// SERVFAIL and `Indeterminate` is unservable/inconclusive (in log-only mode it
/// can still carry the answer data), so both the fresh and stale status-less
/// getters hide them. A caller that needs to inspect them — pipeline gates,
/// stale-serving tests and other inspection code — uses the corresponding
/// status-aware getter. (The background prefetch never reads stale entries: it
/// re-resolves and consults the fresh status-aware getter.)
fn statusless_servable(status: ValidationStatus) -> bool {
    matches!(
        status,
        ValidationStatus::Secure | ValidationStatus::Insecure | ValidationStatus::Unchecked
    )
}

/// The cache policy and its TTL generation, published as one atomic value.
///
/// Pairing the configuration with its generation in the same [`ArcSwap`] means
/// a query that loads a config also loads the exact TTL epoch that config
/// belongs to. A TTL-only apply therefore cannot be observed as "new config,
/// old epoch" (which would let an old entry escape a lowered ceiling) or "old
/// config, new epoch" (which would re-tag an entry clamped under the old
/// policy).
struct CachePolicy {
    config: CacheConfig,
    ttl_epoch: u64,
}

impl CachePolicy {
    fn new(config: CacheConfig, ttl_epoch: u64) -> Arc<Self> {
        Arc::new(Self { config, ttl_epoch })
    }
}

/// Builds a moka cache with the given capacity in megabytes.
fn build_cache(size_mb: u64) -> Cache<CacheKey, Arc<CacheEntry>> {
    Cache::builder()
        .weigher(|_key: &CacheKey, value: &Arc<CacheEntry>| -> u32 { value.estimated_bytes })
        .max_capacity(size_mb.saturating_mul(1024 * 1024))
        // `invalidate_domain` removes entries with a predicate. Moka refuses
        // `invalidate_entries_if` at runtime unless this is enabled at build
        // time; without it a domain invalidation silently does nothing.
        .support_invalidation_closures()
        .build()
}

/// RAII guard for a per-key single-flight slot.
///
/// Held across the upstream resolution and the cache insert so only one
/// concurrent query per key populates the entry; dropping it releases the slot.
#[must_use = "the single-flight slot is released when the guard is dropped"]
pub struct SingleFlightGuard {
    _guard: tokio::sync::OwnedMutexGuard<()>,
}

/// High-performance concurrent DNS response cache.
///
/// The moka cache instance itself sits behind an `ArcSwap` so `size_mb` can be
/// hot-reloaded: a resize rebuilds the cache and carries over entries that
/// still fit the new capacity. During the swap both generations briefly
/// coexist, so peak memory is old + new size.
///
/// Eviction semantics:
/// * moka evicts by weighted size (approximately; eviction is asynchronous).
/// * [`DnsCache::resize`] carries over only entries that have not passed their
///   stale window; entries inserted into the old generation while a resize is
///   in progress are not carried over.
/// * [`DnsCache::flush`] and [`DnsCache::invalidate_domain`] serialize with the
///   resize swap through an internal swap lock: a resize that copied entries
///   before a maintenance operation re-checks the maintenance epoch under that
///   lock and discards its copy instead of resurrecting them.
pub struct DnsCache {
    cache: ArcSwap<Cache<CacheKey, Arc<CacheEntry>>>,
    /// Serializes the resize swap with `flush`/`invalidate_domain`. Held for
    /// the short invalidation/swap sections only; the resize copy runs outside
    /// it so a large rebuild does not block the cache.
    swap_lock: Mutex<()>,
    /// Maintenance generation. Every `flush`/`invalidate_domain` bumps it
    /// after invalidating the live generation, so a resize that sampled the
    /// previous value knows its copied entries may predate the invalidation.
    maintenance_epoch: AtomicU64,
    /// Configuration plus the TTL-policy generation it was clamped with.
    policy: ArcSwap<CachePolicy>,
    /// Monotonic DNSSEC policy generation. Entries carry the generation that
    /// produced their validation status; a hot reload advances this value so
    /// old-policy entries become invisible and in-flight inserts from a query
    /// that started under the old policy are rejected.
    policy_epoch: AtomicU64,
    /// Monotonic filter generation. A filter-only refresh advances it so an
    /// in-flight query that captured the old filter snapshot cannot insert a
    /// filter-stale answer after the refresh flush.
    filter_epoch: AtomicU64,
    /// Per-key single-flight locks. Weak references let finished keys be
    /// replaced lazily; waiters keep their strong reference alive.
    flights: Arc<Mutex<HashMap<CacheKey, Weak<tokio::sync::Mutex<()>>>>>,
    /// Number of entries rewritten by a TTL re-clamp (eager direct apply plus
    /// lazy per-entry write-back). Diagnostic only; never read on the query
    /// path.
    ttl_reclamps: AtomicU64,
    /// Test-only rendezvous installed by the resize/flush race tests. When
    /// present, `resize` parks here after copying and before the swap so the
    /// test can run a maintenance operation deterministically.
    #[cfg(test)]
    resize_pause: Mutex<Option<Arc<ResizePause>>>,
}

/// Test-only rendezvous used to pause `resize` just before the swap.
#[cfg(test)]
pub(crate) struct ResizePause {
    reached: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

impl DnsCache {
    /// Create a new DnsCache from configuration.
    pub fn new(config: CacheConfig) -> Self {
        let cache = build_cache(config.size_mb as u64);

        Self {
            cache: ArcSwap::from_pointee(cache),
            swap_lock: Mutex::new(()),
            maintenance_epoch: AtomicU64::new(0),
            policy: ArcSwap::from(CachePolicy::new(config, 1)),
            // Start at 1 so an entry always carries a meaningful generation.
            policy_epoch: AtomicU64::new(PolicyEpoch::INITIAL.get()),
            filter_epoch: AtomicU64::new(1),
            flights: Arc::new(Mutex::new(HashMap::new())),
            ttl_reclamps: AtomicU64::new(0),
            #[cfg(test)]
            resize_pause: Mutex::new(None),
        }
    }

    /// Current DNSSEC policy generation.
    ///
    /// A query must **not** read this live: it captures
    /// `RuntimeSnapshot::generation` together with the validator, and passes
    /// that value to [`Self::insert_with_status_at_epoch`]. A config apply
    /// advances this counter with the validator swap, so the two can never come
    /// from different generations.
    #[must_use]
    pub fn policy_epoch(&self) -> PolicyEpoch {
        PolicyEpoch::new(self.policy_epoch.load(Ordering::Acquire))
    }

    /// Advances the DNSSEC policy generation and returns the new value.
    ///
    /// The runtime calls this for every apply that can change a validation or
    /// filtering decision, immediately before publishing the snapshot that
    /// carries the prepared validator. A query therefore sees the old validator
    /// with the old epoch, or the new validator with the new epoch. Existing
    /// entries are filtered by `get` immediately; the flush only reclaims their
    /// memory. Filter-only refreshes and TTL-only cache applies do not call it;
    /// the latter use [`Self::update_config_for_ttl_apply`] to keep entries
    /// warm.
    pub fn advance_policy_epoch(&self) -> PolicyEpoch {
        // Applies are serialized by the runtime write lock; a concurrent
        // reader still observes either the old or the new generation.
        PolicyEpoch::new(
            self.policy_epoch
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1),
        )
    }

    /// Current filter generation.
    ///
    /// A query captures this from `RuntimeSnapshot::filter_epoch`; it must
    /// never read the live value when deciding whether its answer is still
    /// valid for the filter it evaluated.
    #[must_use]
    pub fn filter_epoch(&self) -> u64 {
        self.filter_epoch.load(Ordering::Acquire)
    }

    /// Publishes the filter generation prepared by the runtime.
    ///
    /// The runtime calls this before storing the snapshot that carries the
    /// same `filter_epoch`; existing entries from the old generation become
    /// unservable, and in-flight inserts that captured the old value are
    /// rejected.
    pub fn set_filter_epoch(&self, epoch: u64) {
        self.filter_epoch.store(epoch, Ordering::Release);
    }

    /// Applies hot-reloaded cache settings, rebuilding the cache when
    /// `size_mb` changes and re-clamping every live entry to the new TTL
    /// policy.
    ///
    /// The re-clamp is immediate and does not wait for entries to expire:
    /// a lowered `max_ttl`/`negative_ttl_max` caps what is served, and a
    /// raised `min_ttl` raises unvalidated entries to the new floor. Secure
    /// entries keep the `floor = 0` rule so a reload can never extend an
    /// authenticated TTL past its signed lifetime. Entries past their old
    /// lifespan are left to the stale path; a raised `min_ttl` must not
    /// resurrect them as fresh.
    pub async fn update_config(&self, config: CacheConfig) {
        let current = self.policy.load();
        let size_changed = current.config.size_mb != config.size_mb;
        let ttl_epoch = current.ttl_epoch.saturating_add(1);
        // Publish the policy before the resize so the resize uses the new
        // stale window, then re-clamp against the same configuration. Entries
        // the scan does not visit (for example stale entries) carry the old
        // TTL epoch and are re-clamped lazily on their next access.
        self.policy
            .store(CachePolicy::new(config.clone(), ttl_epoch));
        if size_changed {
            self.resize(config.size_mb as u64).await;
        }
        self.reclamp_entries(&config, ttl_epoch).await;
    }

    /// Publishes cache settings for an apply that will advance the policy
    /// epoch immediately afterwards.
    ///
    /// Unlike [`Self::update_config`] and
    /// [`Self::update_config_for_ttl_apply`], this neither scans nor bumps the
    /// TTL epoch: the caller invalidates every old entry by advancing the
    /// policy epoch, so an O(cache) rewrite would be pure overhead and could
    /// briefly publish entries the old snapshot still considers current. Use it
    /// only for filter/DNSSEC/non-TTL cache-policy applies; a TTL-only apply
    /// must use [`Self::update_config_for_ttl_apply`] to keep entries warm.
    pub async fn update_config_for_generation(&self, config: CacheConfig) {
        let current = self.policy.load();
        let size_changed = current.config.size_mb != config.size_mb;
        // The caller advances the policy epoch immediately after this call, so
        // every old entry becomes unservable regardless of its TTL vector. Keep
        // the TTL epoch unchanged: re-clamping before the epoch advance would
        // both mutate entries the caller is about to invalidate and create a
        // window in which a query could serve a re-clamped entry that the old
        // snapshot still considers current.
        self.policy
            .store(CachePolicy::new(config.clone(), current.ttl_epoch));
        if size_changed {
            self.resize(config.size_mb as u64).await;
        }
    }

    /// Publishes a TTL-only cache policy and re-clamps warm entries lazily.
    ///
    /// A TTL-only runtime apply must keep the cache warm: the DNSSEC/filter
    /// epochs stay untouched, and advanced `min_ttl`/`max_ttl`/
    /// `negative_ttl_max`/`serve_stale_hours` (or a `size_mb` resize) are
    /// applied to each existing entry on its next access. Publishing the config
    /// and its new TTL epoch in one [`ArcSwap`] store is the commit point: a
    /// query loads either the old pair or the new pair, never a mixture, so no
    /// entry can be served against the wrong policy and no query is blocked by
    /// an O(cache) scan.
    ///
    /// Queries that already loaded the old policy complete under it; entries
    /// they insert are tagged with that old epoch and are re-clamped lazily by
    /// the next query that observes the new policy.
    pub async fn update_config_for_ttl_apply(&self, config: CacheConfig) {
        let started = Instant::now();
        let current = self.policy.load();
        let size_changed = current.config.size_mb != config.size_mb;
        let ttl_epoch = current.ttl_epoch.saturating_add(1);
        self.policy
            .store(CachePolicy::new(config.clone(), ttl_epoch));
        if size_changed {
            self.resize(config.size_mb as u64).await;
        }
        debug!(
            elapsed_us = started.elapsed().as_micros(),
            size_changed,
            ttl_epoch,
            "Published TTL-only cache policy; warm entries keep serving and are re-clamped \
             lazily on access (min_ttl={}s, max_ttl={}s, negative_ttl_max={}s, \
             serve_stale_hours={})",
            config.min_ttl,
            config.max_ttl,
            config.negative_ttl_max,
            config.serve_stale_hours
        );
    }

    /// Number of entries rewritten by a TTL re-clamp since startup.
    ///
    /// Diagnostic counter for tests and metrics. A TTL-only runtime apply does
    /// not scan the cache, so this grows as warm entries are touched rather
    /// than at apply time.
    #[must_use]
    pub fn ttl_reclamps(&self) -> u64 {
        self.ttl_reclamps.load(Ordering::Relaxed)
    }

    /// Rewrites every still-fresh entry so its TTLs obey `config`.
    async fn reclamp_entries(&self, config: &CacheConfig, ttl_epoch: u64) {
        let cache = self.cache.load_full();
        let stale_window_secs = config.serve_stale_hours.saturating_mul(3600);
        let mut replacements = Vec::new();
        let mut expired = Vec::new();

        for (key, entry) in cache.iter() {
            let elapsed_secs = entry.stored_at.elapsed().as_secs() as u32;
            let fully_expired =
                u64::from(entry.max_lifespan_secs).saturating_add(u64::from(stale_window_secs));
            if u64::from(elapsed_secs) >= fully_expired {
                expired.push((*key).clone());
                continue;
            }
            // Only entries still fresh under the policy they were stored with
            // are eligible. Re-clamping a stale entry with a raised min_ttl
            // would make data whose original lifespan passed fresh again.
            if elapsed_secs >= entry.max_lifespan_secs {
                continue;
            }
            let reclamped = reclamp_entry(&entry, config, ttl_epoch);
            if reclamped.max_lifespan_secs <= elapsed_secs {
                expired.push((*key).clone());
            } else {
                replacements.push(((*key).clone(), Arc::new(reclamped)));
            }
        }

        let replaced = replacements.len();
        self.ttl_reclamps
            .fetch_add(replaced as u64, Ordering::Relaxed);
        for key in expired {
            cache.invalidate(&key).await;
        }
        for (key, entry) in replacements {
            cache.insert(key, entry).await;
        }
        cache.run_pending_tasks().await;
        debug!(
            "Re-clamped {replaced} cache entries after a cache policy reload (min_ttl={}s, \
             max_ttl={}s, negative_ttl_max={}s, serve_stale_hours={})",
            config.min_ttl, config.max_ttl, config.negative_ttl_max, config.serve_stale_hours
        );
    }

    /// Re-clamps `entry` to `policy` only when the entry was clamped by an
    /// older TTL epoch.
    ///
    /// An entry from a newer epoch is returned unchanged: a read that loaded an
    /// older policy must never clamp newer data backwards. The write-back
    /// compares the cached `Arc` with the one this call read, so
    /// a concurrent fresh insert (new upstream data) is never overwritten by a
    /// re-clamped copy of the older entry. Returns the entry that should be
    /// served, or `None` if it was evicted/invalidated in the meantime.
    async fn ensure_ttl_policy(
        &self,
        cache: &Cache<CacheKey, Arc<CacheEntry>>,
        key: &CacheKey,
        entry: Arc<CacheEntry>,
        policy: &CachePolicy,
    ) -> Option<Arc<CacheEntry>> {
        if entry.ttl_epoch >= policy.ttl_epoch {
            // Equal: already clamped. Greater: a concurrent TTL apply has
            // already clamped this entry with a newer policy; re-clamping it
            // with the older policy this read loaded could tighten a TTL that
            // the newer policy legitimately raised (or retag it to the older
            // epoch and force a second clamp). Serve it unchanged.
            return Some(entry);
        }
        // Mirror the eager scan: only entries that are still fresh under the
        // policy they were stored with are re-clamped. Raising `min_ttl` must
        // not resurrect data whose original lifespan already passed; a stale
        // entry is left to the stale path, which uses the configured stale
        // window and serve TTL.
        if entry.stored_at.elapsed().as_secs() >= u64::from(entry.max_lifespan_secs) {
            return Some(entry);
        }
        // The caller already validated these epochs against the live counters.
        // A concurrent generation/filter apply can replace the entry while this
        // task retries the compare-and-swap; that newer entry must go back
        // through the caller's epoch checks rather than being served here.
        let expected_policy_epoch = entry.policy_epoch;
        let expected_filter_epoch = entry.filter_epoch;
        let mut current = entry;
        // Bounded retry: each iteration re-reads the entry that actually won a
        // concurrent compute; a handful suffices, and the fallback below serves
        // a correctly re-clamped value without writing it back.
        for _ in 0..4 {
            if current.policy_epoch != expected_policy_epoch
                || current.filter_epoch != expected_filter_epoch
            {
                return None;
            }
            if current.ttl_epoch >= policy.ttl_epoch {
                return Some(current);
            }
            let reclamped = Arc::new(reclamp_entry(&current, &policy.config, policy.ttl_epoch));
            // The eager scan drops an entry whose re-clamped lifespan no longer
            // covers the time already elapsed (for example a sharply lowered
            // `max_ttl`). Do the same here so lazy and eager re-clamps cannot
            // disagree about whether data is still servable.
            let expired =
                u64::from(reclamped.max_lifespan_secs) <= current.stored_at.elapsed().as_secs();
            let result = cache
                .entry(key.clone())
                .and_compute_with(|maybe_entry| {
                    let op = match maybe_entry {
                        Some(existing) if Arc::ptr_eq(existing.value(), &current) => {
                            if expired {
                                Op::Remove
                            } else {
                                Op::Put(Arc::clone(&reclamped))
                            }
                        }
                        _ => Op::Nop,
                    };
                    std::future::ready(op)
                })
                .await;
            match result {
                CompResult::Inserted(existing) | CompResult::ReplacedWith(existing) => {
                    self.ttl_reclamps.fetch_add(1, Ordering::Relaxed);
                    return Some(existing.into_value());
                }
                CompResult::Removed(_) | CompResult::StillNone(_) => return None,
                CompResult::Unchanged(existing) => current = existing.into_value(),
            }
        }
        if current.policy_epoch != expected_policy_epoch
            || current.filter_epoch != expected_filter_epoch
        {
            return None;
        }
        let reclamped = reclamp_entry(&current, &policy.config, policy.ttl_epoch);
        if u64::from(reclamped.max_lifespan_secs) <= current.stored_at.elapsed().as_secs() {
            None
        } else {
            Some(Arc::new(reclamped))
        }
    }

    /// Rebuilds the underlying cache with a new capacity in megabytes,
    /// carrying over live entries on a best-effort basis.
    ///
    /// Entries are copied oldest-first in moka iteration order until the new
    /// capacity is exhausted; entries that have already passed their stale
    /// window are dropped instead of being copied. Entries inserted into the
    /// old generation after iteration starts are not carried over. Peak memory
    /// during the rebuild is old + new capacity.
    pub async fn resize(&self, size_mb: u64) {
        // Sample the maintenance generation before copying. A flush or domain
        // invalidation that completes while the copy runs bumps it, and the
        // swap below then discards this copy instead of publishing entries the
        // maintenance operation already removed.
        let maintenance_epoch = self.maintenance_epoch.load(Ordering::Acquire);
        let capacity_bytes = size_mb.saturating_mul(1024 * 1024);
        let stale_window_secs = self
            .policy
            .load()
            .config
            .serve_stale_hours
            .saturating_mul(3600);
        let old = self.cache.load_full();
        let new_cache = build_cache(size_mb);

        let mut carried = 0u64;
        let mut carried_bytes = 0u64;
        let mut skipped_expired = 0u64;
        for (key, entry) in old.iter() {
            let elapsed_secs = entry.stored_at.elapsed().as_secs();
            let fully_expired =
                u64::from(entry.max_lifespan_secs).saturating_add(u64::from(stale_window_secs));
            if elapsed_secs >= fully_expired {
                skipped_expired += 1;
                continue;
            }

            let weight = u64::from(entry.estimated_bytes.max(1));
            if carried > 0 && carried_bytes.saturating_add(weight) > capacity_bytes {
                break;
            }
            new_cache.insert((*key).clone(), entry).await;
            carried += 1;
            carried_bytes = carried_bytes.saturating_add(weight);
        }
        new_cache.run_pending_tasks().await;
        #[cfg(test)]
        self.pause_resize_before_swap_for_test().await;
        // The epoch is re-checked under the same lock that maintenance
        // operations take, so either the invalidation completed before this
        // check (its epoch is visible here) or it will wait for the swap and
        // invalidate the new generation itself.
        let _swap = sito_core::sync::lock_or_recover(&self.swap_lock);
        let maintenance_changed =
            self.maintenance_epoch.load(Ordering::Acquire) != maintenance_epoch;
        if maintenance_changed {
            // A flush or domain invalidation raced with the copy. Discard the
            // whole copy: the operation may have been a flush, and its
            // predicate was evaluated against the pre-copy generation.
            new_cache.invalidate_all();
        }
        self.cache.store(Arc::new(new_cache));
        if maintenance_changed {
            debug!(
                "Cache resized to {} MiB (discarded {carried} copied entries: a concurrent \
                 flush/invalidation advanced the maintenance epoch; dropped {skipped_expired} \
                 fully expired entries)",
                size_mb
            );
        } else {
            debug!(
                "Cache resized to {} MiB (carried over {carried} entries, ~{carried_bytes} bytes, \
                 dropped {skipped_expired} fully expired entries)",
                size_mb
            );
        }
    }

    /// Acquires the single-flight slot for `key`.
    ///
    /// Concurrent callers with the same key wait until the first caller drops
    /// the returned guard. To be effective, callers should re-check the cache
    /// after acquiring (the slot holder may already have populated it).
    pub async fn single_flight(&self, key: CacheKey) -> SingleFlightGuard {
        let lock = {
            let mut flights = sito_core::sync::lock_or_recover(&self.flights);
            if flights.len() > 1024 {
                flights.retain(|_, weak| weak.strong_count() > 0);
            }
            if let Some(existing) = flights.get(&key).and_then(Weak::upgrade) {
                existing
            } else {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                flights.insert(key, Arc::downgrade(&lock));
                lock
            }
        };
        SingleFlightGuard {
            _guard: lock.lock_owned().await,
        }
    }

    /// Acquires the single-flight slot for the query's cache key.
    pub async fn single_flight_for_query(&self, query: &Message) -> Option<SingleFlightGuard> {
        let key = CacheKey::for_query(query)?;
        Some(self.single_flight(key).await)
    }

    /// Retrieve a response for the given query from cache, adjusting TTLs according to elapsed time.
    ///
    /// This is the shaped, status-less form: it never returns a fail-closed
    /// `Bogus` SERVFAIL or an inconclusive `Indeterminate` entry. Use
    /// [`Self::get_for_query_with_status`] when the validation status is needed
    /// (for example to apply the pipeline's status gate) or when inspecting
    /// entries that the status-less form hides.
    pub async fn get(&self, name: &Name, qtype: RecordType, qclass: DNSClass) -> Option<Message> {
        self.get_by_key(&CacheKey::new(name, qtype, qclass))
            .await
            .map(|(message, _)| message)
    }

    /// Retrieve a response for `query`, honouring its DO/CD/ECS cache key.
    ///
    /// Like [`Self::get`], this status-less form hides `Bogus` and
    /// `Indeterminate` entries; only
    /// [`Self::get_for_query_with_status`] exposes them.
    pub async fn get_for_query(&self, query: &Message) -> Option<Message> {
        self.get_by_key(&CacheKey::for_query(query)?)
            .await
            .map(|(message, _)| message)
    }

    /// Retrieve a response and its recorded DNSSEC validation status.
    ///
    /// This is the raw, unfiltered inspection form: unlike [`Self::get`] and
    /// [`Self::get_for_query`] it also returns `Bogus`/`Indeterminate` entries,
    /// because the pipeline needs the status to decide whether they may be
    /// served. Callers must apply that gate themselves.
    pub async fn get_for_query_with_status(
        &self,
        query: &Message,
    ) -> Option<(Message, ValidationStatus)> {
        self.get_by_key_with_status(&CacheKey::for_query(query)?)
            .await
            .map(|(message, status, _)| (message, status))
    }

    /// Retrieve a response with its validation status and the DNSSEC policy
    /// generation that produced it.
    ///
    /// This is the epoch-aware form intended for tests and callers that need
    /// to observe the generation. A production query should not normally need
    /// it: `get_for_query_with_status` already refuses entries from an older
    /// generation.
    pub async fn get_for_query_with_status_and_epoch(
        &self,
        query: &Message,
    ) -> Option<(Message, ValidationStatus, u64)> {
        self.get_by_key_with_status(&CacheKey::for_query(query)?)
            .await
    }

    /// Replays a fresh read against an older published policy (test only).
    ///
    /// Regression tests use this to hold the policy snapshot a query captured
    /// before a concurrent TTL apply; the entry may already have been inserted
    /// or re-clamped under the newer epoch.
    #[cfg(test)]
    pub(crate) async fn get_for_query_with_stale_policy_for_test(
        &self,
        query: &Message,
        config: CacheConfig,
        ttl_epoch: u64,
    ) -> Option<(Message, ValidationStatus, u64)> {
        let policy = CachePolicy { config, ttl_epoch };
        let key = CacheKey::for_query(query)?;
        self.get_by_key_with_status_using_policy(&key, &policy)
            .await
    }

    async fn get_by_key(&self, key: &CacheKey) -> Option<(Message, ValidationStatus)> {
        self.get_by_key_with_status(key)
            .await
            .filter(|(_, status, _)| statusless_servable(*status))
            .map(|(message, status, _)| (message, status))
    }

    async fn get_by_key_with_status(
        &self,
        key: &CacheKey,
    ) -> Option<(Message, ValidationStatus, u64)> {
        let policy = self.policy.load();
        self.get_by_key_with_status_using_policy(key, &policy).await
    }

    /// Fresh read against an explicitly supplied policy snapshot.
    ///
    /// The public getters load the live policy; this split lets the regression
    /// tests replay a read that started before a TTL-only apply.
    async fn get_by_key_with_status_using_policy(
        &self,
        key: &CacheKey,
        policy: &CachePolicy,
    ) -> Option<(Message, ValidationStatus, u64)> {
        let config = &policy.config;
        if !config.enabled {
            return None;
        }

        let cache = self.cache.load_full();
        let entry = cache.get(key).await?;

        // A policy change makes every entry from an older generation
        // unservable immediately, even before the flush reclaims it.
        if entry.policy_epoch != self.policy_epoch().get() {
            trace!(
                "Ignoring cache entry for {} from DNSSEC policy epoch {} (current {})",
                key.qname,
                entry.policy_epoch,
                self.policy_epoch()
            );
            cache.invalidate(key).await;
            return None;
        }

        if entry.filter_epoch != self.filter_epoch() {
            trace!(
                "Ignoring cache entry for {} from filter epoch {} (current {})",
                key.qname,
                entry.filter_epoch,
                self.filter_epoch()
            );
            cache.invalidate(key).await;
            return None;
        }

        let entry = self.ensure_ttl_policy(&cache, key, entry, policy).await?;

        // Defense in depth for the fail-closed/inconclusive windows: even an
        // entry that reached the cache without the insert-time clamp (for
        // example one copied by a resize from an older generation) must not
        // outlive the status-bound lifespan.
        let lifespan_secs = entry
            .max_lifespan_secs
            .min(failure_lifespan_cap(entry.validation_status).unwrap_or(u32::MAX));
        let elapsed_secs = entry.stored_at.elapsed().as_secs() as u32;
        let max_stale_secs =
            lifespan_secs.saturating_add(config.serve_stale_hours.saturating_mul(3600));

        if elapsed_secs >= max_stale_secs {
            trace!(
                "Cache entry for {} completely expired (elapsed: {}s, max_stale: {}s)",
                key.qname, elapsed_secs, max_stale_secs
            );
            cache.invalidate(key).await;
            return None;
        }

        if elapsed_secs >= lifespan_secs {
            trace!(
                "Cache entry for {} expired for normal queries (elapsed: {}s, lifespan: {}s)",
                key.qname, elapsed_secs, lifespan_secs
            );
            return None;
        }

        entry.hits.fetch_add(1, Ordering::Relaxed);
        let mut response = entry.message.clone();

        // Decrement TTLs for answer records
        for (i, record) in response.answers.iter_mut().enumerate() {
            if let Some(&original_ttl) = entry.answer_ttls.get(i) {
                record.ttl = original_ttl.saturating_sub(elapsed_secs);
            }
        }

        // Decrement TTLs for authority records
        for (i, record) in response.authorities.iter_mut().enumerate() {
            if let Some(&original_ttl) = entry.authority_ttls.get(i) {
                record.ttl = original_ttl.saturating_sub(elapsed_secs);
            }
        }

        // Decrement TTLs for additional records
        for (i, record) in response.additionals.iter_mut().enumerate() {
            if let Some(&original_ttl) = entry.additional_ttls.get(i) {
                record.ttl = original_ttl.saturating_sub(elapsed_secs);
            }
        }

        // Defense in depth for the fail-closed/inconclusive windows: an entry
        // copied from an older generation may carry raw record TTLs that were
        // never clamped at insert time. Record TTLs may outlive neither the
        // status-bound window nor the entry's own remaining lifespan.
        if let Some(cap) = failure_lifespan_cap(entry.validation_status) {
            let record_cap = cap.min(lifespan_secs.saturating_sub(elapsed_secs));
            for record in response
                .answers
                .iter_mut()
                .chain(response.authorities.iter_mut())
                .chain(response.additionals.iter_mut())
            {
                record.ttl = record.ttl.min(record_cap);
            }
        }

        debug!(
            "Cache hit for {} (remaining min TTL: {}s)",
            key.qname,
            lifespan_secs.saturating_sub(elapsed_secs)
        );
        Some((response, entry.validation_status, entry.policy_epoch))
    }

    /// Retrieve a stale cached response according to RFC 8767 when upstreams fail.
    ///
    /// DNSSEC material is removed before serving: a stale entry is not
    /// revalidated, so it must never claim `AD` and must not carry RRSIGs,
    /// DNSKEYs or denial records that would let a client treat it as
    /// authentic.
    ///
    /// Fail-closed (`Bogus`) and inconclusive (`Indeterminate`) entries are
    /// never returned: a `Bogus` entry is a fail-closed SERVFAIL with no
    /// reusable answer data, and an `Indeterminate` entry is unservable to a
    /// validating client (in log-only mode it can still carry the answer data,
    /// which is exactly why the stale path must not hand it out). Use
    /// [`Self::get_stale_for_query_with_status`] to inspect those entries.
    /// `Unchecked` is still returned; it is valid when local validation is
    /// inactive, and the status-aware pipeline gate decides whether it may be
    /// served.
    ///
    /// TTLs are clamped to 30 seconds as recommended by RFC 8767 section 5,
    /// and never exceed the configured `max_ttl`.
    pub async fn get_stale(
        &self,
        name: &Name,
        qtype: RecordType,
        qclass: DNSClass,
    ) -> Option<Message> {
        self.get_stale_by_key(&CacheKey::new(name, qtype, qclass))
            .await
            .filter(|(_, status, _)| statusless_servable(*status))
            .map(|(message, _, _)| message)
    }

    /// Retrieve a stale response for `query`, honouring its DO/CD/ECS cache key.
    ///
    /// Like [`Self::get_stale`], this status-less form hides `Bogus` and
    /// `Indeterminate` entries; only the status-aware
    /// [`Self::get_stale_for_query_with_status`] exposes them.
    pub async fn get_stale_for_query(&self, query: &Message) -> Option<Message> {
        self.get_stale_for_query_with_status(query)
            .await
            .filter(|(_, status)| statusless_servable(*status))
            .map(|(message, _)| message)
    }

    /// Retrieve a stale response together with the validation status recorded
    /// when it was cached.
    ///
    /// This is the unfiltered inspection form: it is the only stale getter
    /// that exposes `Bogus`/`Indeterminate` entries (the status-less getters
    /// hide them).
    ///
    /// Callers must **not** apply the fresh-path gate here. The fresh gate may
    /// serve a cached `Bogus` entry because that entry is a complete,
    /// fail-closed SERVFAIL response. On the stale path a `Bogus` entry is
    /// rejected while validation is active: a stale validation failure is not
    /// replayed, and the resolver instead synthesizes a fresh SERVFAIL from the
    /// upstream attempt that just failed. `Indeterminate` and `Unchecked` are
    /// likewise rejected while validation is active — only `Secure`/`Insecure`
    /// are servable there. This method itself does not filter on the status.
    pub async fn get_stale_for_query_with_status(
        &self,
        query: &Message,
    ) -> Option<(Message, ValidationStatus)> {
        self.get_stale_by_key(&CacheKey::for_query(query)?)
            .await
            .map(|(message, status, _)| (message, status))
    }

    async fn get_stale_by_key(&self, key: &CacheKey) -> Option<(Message, ValidationStatus, u64)> {
        let policy = self.policy.load();
        let config = &policy.config;
        if !config.enabled || config.serve_stale_hours == 0 {
            return None;
        }

        let cache = self.cache.load_full();
        let entry = cache.get(key).await?;

        if entry.policy_epoch != self.policy_epoch().get() {
            trace!(
                "Ignoring stale cache entry for {} from DNSSEC policy epoch {} (current {})",
                key.qname,
                entry.policy_epoch,
                self.policy_epoch()
            );
            cache.invalidate(key).await;
            return None;
        }

        if entry.filter_epoch != self.filter_epoch() {
            trace!(
                "Ignoring stale cache entry for {} from filter epoch {} (current {})",
                key.qname,
                entry.filter_epoch,
                self.filter_epoch()
            );
            cache.invalidate(key).await;
            return None;
        }

        // A TTL-only apply can lower the stale window or the negative/lifespan
        // cap. Re-clamp before using the entry's lifespan so stale data is
        // never served past the newly published policy.
        let entry = self.ensure_ttl_policy(&cache, key, entry, &policy).await?;

        let elapsed_secs = entry.stored_at.elapsed().as_secs() as u32;
        let max_stale_secs = entry
            .max_lifespan_secs
            .saturating_add(config.serve_stale_hours.saturating_mul(3600));

        if elapsed_secs >= max_stale_secs {
            cache.invalidate(key).await;
            return None;
        }

        entry.hits.fetch_add(1, Ordering::Relaxed);
        let mut response = entry.message.clone();

        // Never serve stale data as authenticated (RFC 8767 §5.1 / RFC 6840).
        clear_dnssec_material(&mut response);

        // RFC 8767 §5 recommends a short stale TTL (30 s). The configured
        // `max_ttl` is still an upper bound for anything this resolver serves:
        // a policy that caps positive answers below 30 s must not have stale
        // data handed out with a longer TTL.
        let stale_ttl = STALE_SERVE_TTL.min(config.max_ttl);
        for record in &mut response.answers {
            record.ttl = stale_ttl;
        }
        for record in &mut response.authorities {
            record.ttl = stale_ttl;
        }
        for record in &mut response.additionals {
            record.ttl = stale_ttl;
        }

        debug!(
            "Cache serving stale entry for {} (elapsed: {}s, original lifespan: {}s)",
            key.qname, elapsed_secs, entry.max_lifespan_secs
        );
        Some((response, entry.validation_status, entry.policy_epoch))
    }

    /// Check whether a cached entry is eligible for background prefetch
    /// (prefetch enabled, hits >= 2, and remaining TTL <= 10% of lifespan or <= 10 seconds).
    pub async fn should_prefetch(&self, name: &Name, qtype: RecordType, qclass: DNSClass) -> bool {
        self.should_prefetch_by_key(&CacheKey::new(name, qtype, qclass))
            .await
    }

    /// Prefetch check for `query`, honouring its DO/CD/ECS cache key.
    pub async fn should_prefetch_for_query(&self, query: &Message) -> bool {
        match CacheKey::for_query(query) {
            Some(key) => self.should_prefetch_by_key(&key).await,
            None => false,
        }
    }

    async fn should_prefetch_by_key(&self, key: &CacheKey) -> bool {
        let policy = self.policy.load();
        let config = &policy.config;
        if !config.enabled || !config.prefetch {
            return false;
        }

        let cache = self.cache.load_full();
        if let Some(entry) = cache.get(key).await {
            if entry.filter_epoch != self.filter_epoch() {
                return false;
            }
            // Prefetch exists to refresh usable data before it expires. A
            // Bogus SERVFAIL is fail-closed and an Indeterminate answer is
            // unservable to validating clients; re-resolving them in the
            // background would defeat the short negative-cache window.
            if matches!(
                entry.validation_status,
                ValidationStatus::Bogus | ValidationStatus::Indeterminate
            ) {
                return false;
            }
            let elapsed_secs = entry.stored_at.elapsed().as_secs() as u32;
            if elapsed_secs < entry.max_lifespan_secs {
                let remaining = entry.max_lifespan_secs - elapsed_secs;
                let hits = entry.hits.load(Ordering::Relaxed);
                return hits >= 2 && (remaining <= 10 || remaining <= entry.max_lifespan_secs / 10);
            }
        }
        false
    }

    /// Insert a response into the cache, calculating clamped TTLs and entry weight.
    ///
    /// The entry is always stored as [`ValidationStatus::Unchecked`]: an AD bit
    /// supplied by an upstream is not proof that this resolver validated the
    /// data. Callers that did validate must use [`Self::insert_with_status`] or
    /// [`Self::insert_with_status_at_epoch`].
    ///
    /// Only well-formed positive or negative answers are cached:
    /// * the response must be a response message whose question section is
    ///   present and matches the query,
    /// * truncated (TC=1) responses and RCODEs other than NoError/NXDOMAIN are
    ///   never cached,
    /// * NoError responses without an RRset of the queried type are treated as
    ///   NODATA and require an SOA in the authority section (RFC 2308);
    ///   negative answers without an SOA are not cached.
    ///
    /// The stored copy always has `AD=0`: the caller's response is not
    /// mutated, and an `Unchecked` entry may not claim authentication it never
    /// received. Use [`Self::insert_with_status`] with [`ValidationStatus::Secure`]
    /// to preserve an authenticated answer's AD bit.
    pub async fn insert(&self, query: &Message, response: &Message) {
        self.insert_with_status(query, response, ValidationStatus::Unchecked)
            .await;
    }

    /// Insert a response together with its DNSSEC validation status.
    ///
    /// The extra parameter lets the pipeline distinguish a validated insecure
    /// answer from one that was never validated, which the plain
    /// [`Self::insert`] convenience method cannot express.
    ///
    /// The stored copy keeps `AD` only for [`ValidationStatus::Secure`]; every
    /// other status is stored with `AD=0` so a forged upstream bit cannot be
    /// replayed from the cache. The caller's message is not mutated.
    pub async fn insert_with_status(
        &self,
        query: &Message,
        response: &Message,
        validation_status: ValidationStatus,
    ) {
        self.insert_with_status_at_epoch(query, response, validation_status, self.policy_epoch())
            .await;
    }

    /// Insert a response only when `policy_epoch` is still current.
    ///
    /// Returns `true` when the entry was stored and `false` when a DNSSEC
    /// policy change made the caller's validation decision stale. Pass
    /// `RuntimeSnapshot::generation` from the same snapshot that supplied the
    /// validator; never read `policy_epoch()` live in a query.
    pub async fn insert_with_status_at_epoch(
        &self,
        query: &Message,
        response: &Message,
        validation_status: ValidationStatus,
        policy_epoch: PolicyEpoch,
    ) -> bool {
        self.insert_with_status_at_epochs(
            query,
            response,
            validation_status,
            policy_epoch,
            self.filter_epoch(),
        )
        .await
    }

    /// Insert only when both the DNSSEC policy epoch and the filter epoch are
    /// still current.
    ///
    /// The pipeline passes the policy epoch and filter epoch from the same
    /// `RuntimeSnapshot`; a filter-only refresh advances only the filter epoch
    /// so an in-flight query with old rules cannot repopulate the cache.
    pub async fn insert_with_status_at_epochs(
        &self,
        query: &Message,
        response: &Message,
        validation_status: ValidationStatus,
        policy_epoch: PolicyEpoch,
        filter_epoch: u64,
    ) -> bool {
        let Some(key) = CacheKey::for_query(query) else {
            return false;
        };

        let policy = self.policy.load_full();
        let config = &policy.config;
        if !config.enabled {
            return false;
        }
        // A Bogus decision is fail-closed: the response must be a SERVFAIL
        // with no answer data, which only the dedicated failure insert can
        // produce. Allowing it here would let ordinary answer data be served
        // behind a Bogus status.
        if validation_status == ValidationStatus::Bogus {
            trace!(
                "Not caching Bogus status for {} through the normal insert path",
                key.qname
            );
            return false;
        }

        let Some(first_query) = query.queries.first() else {
            return false;
        };

        if response.metadata.message_type != MessageType::Response {
            return false;
        }
        if response.metadata.truncation {
            trace!("Not caching truncated response for {}", key.qname);
            return false;
        }

        let rcode = response.metadata.response_code;
        if rcode != ResponseCode::NoError && rcode != ResponseCode::NXDomain {
            trace!(
                "Not caching {} response for {} (only NoError/NXDomain are cacheable)",
                rcode, key.qname
            );
            return false;
        }

        // A response whose question does not match the query must never be
        // stored, or a mismatched/spoofed upstream reply could be served for
        // the query name later. A response without a question section cannot
        // be verified and is rejected as well (upstream transports already
        // enforce this via `validate_response`).
        let Some(response_question) = response.queries.first() else {
            trace!(
                "Not caching response without a question section for {}",
                key.qname
            );
            return false;
        };
        let matches = response_question.name() == first_query.name()
            && response_question.query_type() == first_query.query_type()
            && response_question.query_class() == first_query.query_class();
        if !matches {
            warn!(
                qname = %key.qname,
                "Refusing to cache response with a mismatched question section"
            );
            return false;
        }

        // Bailiwick: every answer record must belong to the query name or a
        // CNAME chain reachable from it. Otherwise a spoofed upstream could
        // inject an unrelated RRset under this cache key.
        if !answer_owners_are_relevant(first_query.name(), response) {
            warn!(
                qname = %key.qname,
                "Refusing to cache response with out-of-bailiwick answer owners"
            );
            return false;
        }

        // NODATA detection (RFC 2308): a NoError answer without an RRset of
        // the queried type is negative, including CNAME-only chains that never
        // reach the requested type.
        let query_type = first_query.query_type();
        let has_answer_for_query_type = (query_type == RecordType::ANY
            && !response.answers.is_empty())
            || response
                .answers
                .iter()
                .any(|record| record.record_type() == query_type);
        let is_nxdomain = rcode == ResponseCode::NXDomain;
        let is_nodata = rcode == ResponseCode::NoError && !has_answer_for_query_type;
        let is_negative = is_nxdomain || is_nodata;

        let mut answer_ttls = Vec::new();
        let mut authority_ttls = Vec::new();
        let mut additional_ttls = Vec::new();

        // `min_ttl` is a floor for *unvalidated* data. Raising a Secure entry
        // would let an AD=1 answer outlive the TTL/RRSIG validity that
        // authenticated it (RFC 4035 §5.3.3).
        let ttl_floor = if validation_status.is_secure() {
            0
        } else {
            config.min_ttl
        };

        let mut max_lifespan_secs = if is_negative {
            // RFC 2308 requires a SOA record owned by an ancestor of the query
            // name (or of a CNAME target on the chain) to derive the negative
            // TTL. A SOA for an unrelated zone is out of bailiwick and must not
            // be trusted for this name.
            let (chain_names, cname_chain_ttl) = cname_chain(first_query.name(), response);
            let Some(soa_ttl) = negative_ttl_from_soa(&response.authorities, &chain_names) else {
                trace!(
                    "Not caching negative response for {} without a bailiwick SOA record",
                    key.qname
                );
                return false;
            };
            let clamped_ttl = soa_ttl.clamp(ttl_floor, config.negative_ttl_max.max(config.min_ttl));
            // RFC 2308: the negative answer must never outlive the CNAME chain
            // that led to it. Otherwise the cached NODATA/NXDOMAIN would keep
            // being served after the alias TTL expired.
            //
            // A Secure negative answer is proven by its NSEC/NSEC3 denial
            // records (and their RRSIGs), whose TTLs the validator has already
            // capped by the authenticated TTL/signature expiry. The SOA can be
            // signed with a longer lifetime, so the entry must not outlive the
            // denial proof.
            //
            // When the proof is still present (DO=1 responses) apply the same
            // cap here as defense in depth. DO=0 responses are stripped of
            // DNSSEC records before caching; for those, the validator already
            // capped the SOA TTL in `apply_authenticated_ttls`, so no proof
            // here means nothing further to cap (not a zero lifespan).
            let denial_ttl = if validation_status.is_secure() {
                denial_proof_ttl(response)
            } else {
                None
            };
            let max_lifespan = clamped_ttl
                .min(cname_chain_ttl.unwrap_or(u32::MAX))
                .min(denial_ttl.unwrap_or(u32::MAX));

            for answer in &response.answers {
                answer_ttls.push(answer.ttl.min(max_lifespan));
            }
            for auth in &response.authorities {
                authority_ttls.push(auth.ttl.min(max_lifespan));
            }
            for additional in &response.additionals {
                additional_ttls.push(additional.ttl.min(max_lifespan));
            }
            max_lifespan
        } else {
            let mut min_record_ttl = u32::MAX;
            let effective_max_ttl = config.max_ttl.max(config.min_ttl);

            for ans in &response.answers {
                let clamped = ans.ttl.clamp(ttl_floor, effective_max_ttl);
                answer_ttls.push(clamped);
                min_record_ttl = min_record_ttl.min(clamped);
            }

            for auth in &response.authorities {
                let clamped = auth.ttl.clamp(ttl_floor, effective_max_ttl);
                authority_ttls.push(clamped);
                min_record_ttl = min_record_ttl.min(clamped);
            }

            for add in &response.additionals {
                let clamped = add.ttl.clamp(ttl_floor, effective_max_ttl);
                additional_ttls.push(clamped);
                min_record_ttl = min_record_ttl.min(clamped);
            }

            if min_record_ttl == u32::MAX {
                config.min_ttl
            } else {
                min_record_ttl
            }
        };

        // Log-only mode records an inconclusive/Bogus answer as
        // `Indeterminate`. It is unservable to a validating client, and the
        // resolver's validation state can change independently of the answer,
        // so neither the entry nor any record TTL may outlive the short
        // DNSSEC_INDETERMINATE_CACHE_TTL window.
        if validation_status == ValidationStatus::Indeterminate {
            let cap = max_lifespan_secs.min(DNSSEC_INDETERMINATE_CACHE_TTL);
            max_lifespan_secs = cap;
            for ttl in answer_ttls
                .iter_mut()
                .chain(authority_ttls.iter_mut())
                .chain(additional_ttls.iter_mut())
            {
                *ttl = (*ttl).min(cap);
            }
        }

        // The stored envelope must not claim authentication that the resolver
        // did not prove. Only a `Secure` decision may keep the AD bit; an
        // upstream- or caller-supplied AD on an `Unchecked`/`Insecure` answer
        // is forged from the cache's point of view. Clone so the caller's
        // message is never mutated.
        let mut message = response.clone();
        if validation_status != ValidationStatus::Secure {
            message.metadata.authentic_data = false;
        }

        let serialized_len = encode_message(&message).map_or(256, |b| b.len());
        let estimated_bytes = (serialized_len + key.qname.len() + 128) as u32;

        // Re-check immediately before the insert. The caller captured the
        // epoch before loading its validator; if a reload advanced the policy
        // while this response was validated/fetched, its status belongs to a
        // policy that no longer exists and must not become visible.
        if policy_epoch != self.policy_epoch() {
            debug!(
                qname = %key.qname,
                policy_epoch = %policy_epoch,
                current = %self.policy_epoch(),
                "Discarding cache insert from an older DNSSEC policy generation"
            );
            return false;
        }
        if filter_epoch != self.filter_epoch() {
            debug!(
                qname = %key.qname,
                filter_epoch,
                current = self.filter_epoch(),
                "Discarding cache insert from an older filter generation"
            );
            return false;
        }

        let entry = CacheEntry {
            message,
            stored_at: Instant::now(),
            max_lifespan_secs,
            answer_ttls,
            authority_ttls,
            additional_ttls,
            validation_status,
            policy_epoch: policy_epoch.get(),
            filter_epoch,
            ttl_epoch: policy.ttl_epoch,
            hits: Arc::new(AtomicU32::new(0)),
            estimated_bytes,
        };

        trace!(
            "Caching response for {} with lifespan {}s (weight: {}B)",
            key.qname, max_lifespan_secs, estimated_bytes
        );
        self.cache.load_full().insert(key, Arc::new(entry)).await;
        true
    }

    /// Insert a fail-closed DNSSEC validation failure as a cache entry.
    ///
    /// Strict `Validate` mode turns a Bogus result into a SERVFAIL with no
    /// answer data. SERVFAIL is not cacheable under RFC 2308, so the normal
    /// insert path rejects it; this method stores the fail-closed response
    /// explicitly so repeated queries for a Bogus name do not keep hitting
    /// upstreams for the short [`DNSSEC_BOGUS_CACHE_TTL`] window.
    ///
    /// The response must be a `SERVFAIL` with empty answer, authority and
    /// additional sections and a question matching `query`, and it must not
    /// assert `AD` (a fail-closed decision proves nothing). The entry has no
    /// record TTLs and a lifespan of `ttl_secs` clamped to
    /// [`DNSSEC_BOGUS_CACHE_TTL`] (`Bogus`) or
    /// [`DNSSEC_INDETERMINATE_CACHE_TTL`] (`Indeterminate`); callers may pass a
    /// shorter TTL but never extend the window. Other statuses are rejected.
    ///
    /// `Indeterminate` is accepted only so tests can construct the log-only
    /// shape through this dedicated path; production log-only answers use the
    /// normal [`Self::insert_with_status`] path, which applies the same
    /// lifespan cap. Both epochs must still be current.
    ///
    /// Returns `true` when the entry was stored.
    pub async fn insert_validation_failure_at_epochs(
        &self,
        query: &Message,
        response: &Message,
        validation_status: ValidationStatus,
        policy_epoch: PolicyEpoch,
        filter_epoch: u64,
        ttl_secs: u32,
    ) -> bool {
        let Some(window_cap) = failure_lifespan_cap(validation_status) else {
            return false;
        };
        let lifespan_secs = ttl_secs.min(window_cap);
        let Some(key) = CacheKey::for_query(query) else {
            return false;
        };
        let policy = self.policy.load_full();
        if !policy.config.enabled {
            return false;
        }
        let Some(first_query) = query.queries.first() else {
            return false;
        };
        if response.metadata.message_type != MessageType::Response {
            return false;
        }
        if response.metadata.truncation {
            return false;
        }
        // A validation failure is a fail-closed decision: it must never assert
        // the authenticated-data bit. The shaping paths clear AD, and this
        // check keeps a future caller from storing an AD=1 failure.
        if response.metadata.authentic_data {
            warn!(
                qname = %key.qname,
                "Refusing to cache a validation failure that asserts AD"
            );
            return false;
        }
        if response.metadata.response_code != ResponseCode::ServFail {
            trace!(
                "Not caching validation failure for {} without a SERVFAIL response",
                key.qname
            );
            return false;
        }
        if !response.answers.is_empty() {
            warn!(
                qname = %key.qname,
                "Refusing to cache a validation failure that carries answer data"
            );
            return false;
        }
        if !response.authorities.is_empty() || !response.additionals.is_empty() {
            warn!(
                qname = %key.qname,
                "Refusing to cache a validation failure that carries authority or additional data"
            );
            return false;
        }
        let Some(response_question) = response.queries.first() else {
            trace!(
                "Not caching validation failure without a question section for {}",
                key.qname
            );
            return false;
        };
        let matches = response_question.name() == first_query.name()
            && response_question.query_type() == first_query.query_type()
            && response_question.query_class() == first_query.query_class();
        if !matches {
            warn!(
                qname = %key.qname,
                "Refusing to cache validation failure with a mismatched question section"
            );
            return false;
        }

        // Same generation contract as a normal insert: a failure decision
        // belongs to the policy/filter snapshot that produced it.
        if policy_epoch != self.policy_epoch() {
            debug!(
                qname = %key.qname,
                policy_epoch = %policy_epoch,
                current = %self.policy_epoch(),
                "Discarding validation-failure insert from an older DNSSEC policy generation"
            );
            return false;
        }
        if filter_epoch != self.filter_epoch() {
            debug!(
                qname = %key.qname,
                filter_epoch,
                current = self.filter_epoch(),
                "Discarding validation-failure insert from an older filter generation"
            );
            return false;
        }

        let serialized_len = encode_message(response).map_or(256, |b| b.len());
        let estimated_bytes = (serialized_len + key.qname.len() + 128) as u32;
        let entry = CacheEntry {
            message: response.clone(),
            stored_at: Instant::now(),
            max_lifespan_secs: lifespan_secs,
            answer_ttls: Vec::new(),
            authority_ttls: Vec::new(),
            additional_ttls: Vec::new(),
            validation_status,
            policy_epoch: policy_epoch.get(),
            filter_epoch,
            ttl_epoch: policy.ttl_epoch,
            hits: Arc::new(AtomicU32::new(0)),
            estimated_bytes,
        };

        trace!(
            "Caching DNSSEC {:?} SERVFAIL for {} with lifespan {}s (requested {}, weight: {}B)",
            validation_status, key.qname, lifespan_secs, ttl_secs, estimated_bytes
        );
        self.cache.load_full().insert(key, Arc::new(entry)).await;
        true
    }

    /// Invalidate all entries in the current cache generation.
    ///
    /// Serialized with the [`DnsCache::resize`] swap: a resize that already
    /// copied entries before this call re-checks the maintenance epoch before
    /// publishing and drops its copy, so a flush cannot be undone by a
    /// concurrent resize.
    pub fn flush(&self) {
        let _swap = sito_core::sync::lock_or_recover(&self.swap_lock);
        self.cache.load().invalidate_all();
        // Publish the maintenance after the invalidation. A resize that
        // sampled the old epoch re-checks it under this same lock and
        // discards its copy; one that samples the new epoch starts after the
        // invalidation completed.
        self.maintenance_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Invalidate entries matching the specified domain (the name itself and
    /// all strict subdomains).
    ///
    /// This is an O(n) scan of the live cache because moka has no secondary
    /// index. The predicate uses the shared suffix matcher, so the scan
    /// performs no per-entry formatting. The swap lock is held for the scan so
    /// a concurrent resize cannot publish a pre-invalidation copy.
    pub fn invalidate_domain(&self, domain: &str) {
        let trimmed = domain.trim();
        // The root name is an ancestor of every cached name, so invalidating
        // it is equivalent to flushing the cache. `normalize_domain(".")`
        // rejects the root, which used to leave root entries unaffected.
        if trimmed.is_empty() || trimmed.trim_end_matches('.').is_empty() {
            self.flush();
            return;
        }
        // The API passes `Name::to_string()` (UTS46-decoded Unicode), while
        // cache keys are `Name::to_ascii()` punycode. Normalize with IDNA so
        // `invalidate_domain("münchen.de")` evicts `xn--mnchen-3ya.de`.
        let normalized = sito_proto::normalize_domain_or_idna(trimmed)
            .unwrap_or_else(|_| trimmed.trim_end_matches('.').to_ascii_lowercase());
        let match_name = normalized.clone();
        let _swap = sito_core::sync::lock_or_recover(&self.swap_lock);
        let cache = self.cache.load();
        if let Err(error) = cache.invalidate_entries_if(move |k, _v| {
            k.qname == match_name || sito_core::matches_domain_suffix(&k.qname, &match_name)
        }) {
            // This should be unreachable because `build_cache` enables
            // invalidation closures. Flush instead of silently claiming the
            // domain was invalidated while stale entries remain.
            warn!(
                domain = %normalized,
                %error,
                "Cache invalidation predicate failed; flushing the whole cache"
            );
            cache.invalidate_all();
        }
        // Publish after the invalidation, as in `flush`.
        self.maintenance_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// Approximate memory weight of cached items in bytes.
    pub fn weighted_size(&self) -> u64 {
        self.cache.load().weighted_size()
    }

    /// Installs the resize rendezvous used by the maintenance-race tests.
    #[cfg(test)]
    pub(crate) fn install_resize_pause_for_test(&self) -> Arc<ResizePause> {
        let pause = Arc::new(ResizePause {
            reached: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        *sito_core::sync::lock_or_recover(&self.resize_pause) = Some(Arc::clone(&pause));
        pause
    }

    /// Waits until a `resize` parked at the installed rendezvous.
    #[cfg(test)]
    pub(crate) async fn wait_for_resize_pause_for_test(pause: &ResizePause) {
        pause.reached.notified().await;
    }

    /// Releases a `resize` parked at the installed rendezvous.
    #[cfg(test)]
    pub(crate) fn resume_resize_for_test(pause: &ResizePause) {
        pause.resume.notify_one();
    }

    /// Parks `resize` before the swap when a test installed the rendezvous.
    #[cfg(test)]
    async fn pause_resize_before_swap_for_test(&self) {
        let pause = sito_core::sync::lock_or_recover(&self.resize_pause).take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }

    /// Moves an existing entry's `stored_at` into the past (test only).
    ///
    /// TTL re-clamp tests need to observe an aged entry without sleeping. The
    /// production clock is still `Instant::now()`; only `stored_at` is rewound.
    #[cfg(test)]
    pub(crate) async fn backdate_entry_for_test(&self, query: &Message, age: std::time::Duration) {
        let Some(key) = CacheKey::for_query(query) else {
            return;
        };
        let cache = self.cache.load_full();
        let Some(entry) = cache.get(&key).await else {
            return;
        };
        let Some(stored_at) = Instant::now().checked_sub(age) else {
            return;
        };
        let mut backdated = (*entry).clone();
        backdated.stored_at = stored_at;
        cache.insert(key, Arc::new(backdated)).await;
    }

    /// Returns the cached entry's status-bound lifespan for `query`.
    ///
    /// Test hook for cross-crate integration tests: it exposes the
    /// `max_lifespan_secs` the insert path stored so a caller can assert the
    /// short DNSSEC failure window without clock manipulation. Hidden from
    /// docs and absent from normal builds (it requires the `test-hooks`
    /// feature); the crate's own unit tests get it via `cfg(test)`.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub async fn cached_entry_lifespan_secs_for_test(&self, query: &Message) -> Option<u32> {
        let key = CacheKey::for_query(query)?;
        self.cache
            .load_full()
            .get(&key)
            .await
            .map(|entry| entry.max_lifespan_secs)
    }

    /// Inserts a pre-built entry for `query`, bypassing the insert validation
    /// and clamp paths (test only).
    ///
    /// This reproduces an entry copied from an older cache generation whose
    /// raw record TTL vectors were never clamped to the status window, so the
    /// defensive read-path clamp can be observed directly.
    #[cfg(test)]
    pub(crate) async fn insert_raw_entry_for_test(
        &self,
        query: &Message,
        response: &Message,
        validation_status: ValidationStatus,
        record_ttl: u32,
        lifespan_secs: u32,
    ) {
        let Some(key) = CacheKey::for_query(query) else {
            return;
        };
        let mut message = response.clone();
        for record in message
            .answers
            .iter_mut()
            .chain(message.authorities.iter_mut())
            .chain(message.additionals.iter_mut())
        {
            record.ttl = record_ttl;
        }
        let entry = CacheEntry {
            message,
            stored_at: Instant::now(),
            max_lifespan_secs: lifespan_secs,
            answer_ttls: response.answers.iter().map(|_| record_ttl).collect(),
            authority_ttls: response.authorities.iter().map(|_| record_ttl).collect(),
            additional_ttls: response.additionals.iter().map(|_| record_ttl).collect(),
            validation_status,
            policy_epoch: self.policy_epoch().get(),
            filter_epoch: self.filter_epoch(),
            ttl_epoch: self.policy.load().ttl_epoch,
            hits: Arc::new(AtomicU32::new(0)),
            estimated_bytes: 256,
        };
        self.cache.load_full().insert(key, Arc::new(entry)).await;
    }
}

/// Returns `entry` with its TTL vectors and lifespan re-clamped to `config`.
///
/// The cache does not retain the original unclamped TTL, so a re-clamp can
/// tighten a lowered ceiling (`max_ttl`/`negative_ttl_max`) and raise an
/// unvalidated entry to a new `min_ttl` floor, but never un-clamp a raised
/// ceiling. That is intentional: a policy reload must not extend old data as
/// if it had just been fetched.
///
/// Secure entries keep the `floor = 0` rule used by [`DnsCache::insert_with_status`]:
/// `min_ttl` must not extend an authenticated TTL beyond its signed lifetime.
fn reclamp_entry(entry: &CacheEntry, config: &CacheConfig, ttl_epoch: u64) -> CacheEntry {
    let mut reclamped = entry.clone();
    reclamped.ttl_epoch = ttl_epoch;
    let floor = if entry.validation_status.is_secure() {
        0
    } else {
        config.min_ttl
    };
    let negative = entry_is_negative(entry);
    let ceiling = if negative {
        config.negative_ttl_max.max(config.min_ttl)
    } else {
        config.max_ttl.max(config.min_ttl)
    };

    if negative {
        // RFC 2308: the negative lifespan is derived from the SOA (and, for
        // Secure answers, the denial proof or CNAME chain). The entry stores
        // that post-cap lifespan, not the original SOA TTL, so a reload may
        // only lower it. Raising it to a new `min_ttl` would outlive the
        // negative proof. Record TTLs are still raised to the new floor while
        // the entry is served.
        let lifespan = entry.max_lifespan_secs.min(ceiling);
        let record_ceiling = lifespan.max(floor);
        for (ttls, records) in [
            (&mut reclamped.answer_ttls, &entry.answer_ttls),
            (&mut reclamped.authority_ttls, &entry.authority_ttls),
            (&mut reclamped.additional_ttls, &entry.additional_ttls),
        ] {
            *ttls = records
                .iter()
                .copied()
                .map(|ttl| ttl.clamp(floor, record_ceiling))
                .collect();
        }
        reclamped.max_lifespan_secs = lifespan;
    } else {
        for (ttls, records) in [
            (&mut reclamped.answer_ttls, &entry.answer_ttls),
            (&mut reclamped.authority_ttls, &entry.authority_ttls),
            (&mut reclamped.additional_ttls, &entry.additional_ttls),
        ] {
            *ttls = records
                .iter()
                .copied()
                .map(|ttl| ttl.clamp(floor, ceiling))
                .collect();
        }
        let min_record_ttl = reclamped
            .answer_ttls
            .iter()
            .chain(reclamped.authority_ttls.iter())
            .chain(reclamped.additional_ttls.iter())
            .copied()
            .min()
            .unwrap_or(config.min_ttl);
        reclamped.max_lifespan_secs = min_record_ttl;
    }

    // Preserve the fail-closed/longevity bounds across a policy reload. A
    // raised `min_ttl` or a classification change must not extend a Bogus
    // SERVFAIL or an inconclusive `Indeterminate` answer beyond either its
    // original lifespan or its short status window. The original lifespan is
    // an upper bound because the re-clamp has no way to know how much of the
    // window the entry was already intended to consume.
    match reclamped.validation_status {
        ValidationStatus::Bogus => {
            reclamped.max_lifespan_secs = reclamped
                .max_lifespan_secs
                .min(entry.max_lifespan_secs)
                .min(DNSSEC_BOGUS_CACHE_TTL);
        }
        ValidationStatus::Indeterminate => {
            let cap = reclamped
                .max_lifespan_secs
                .min(entry.max_lifespan_secs)
                .min(DNSSEC_INDETERMINATE_CACHE_TTL);
            reclamped.max_lifespan_secs = cap;
            for ttl in reclamped
                .answer_ttls
                .iter_mut()
                .chain(reclamped.authority_ttls.iter_mut())
                .chain(reclamped.additional_ttls.iter_mut())
            {
                *ttl = (*ttl).min(cap);
            }
        }
        ValidationStatus::Secure | ValidationStatus::Insecure | ValidationStatus::Unchecked => {}
    }

    reclamped
}

/// Whether a cached message represents a negative answer (NXDOMAIN or NODATA).
///
/// Mirrors the NODATA detection in [`DnsCache::insert_with_status_at_epoch`],
/// so a reload classifies an existing entry exactly as the insert did.
fn entry_is_negative(entry: &CacheEntry) -> bool {
    let message = &entry.message;
    if message.metadata.response_code == ResponseCode::NXDomain {
        return true;
    }
    if message.metadata.response_code != ResponseCode::NoError {
        return false;
    }
    let Some(question) = message.queries.first() else {
        return false;
    };
    let query_type = question.query_type();
    let has_answer_for_query_type = (query_type == RecordType::ANY && !message.answers.is_empty())
        || message
            .answers
            .iter()
            .any(|record| record.record_type() == query_type);
    !has_answer_for_query_type
}

/// Removes DNSSEC records and the AD flag from a response.
fn clear_dnssec_material(response: &mut Message) {
    response.metadata.authentic_data = false;
    response
        .answers
        .retain(|record| !record.record_type().is_dnssec());
    response
        .authorities
        .retain(|record| !record.record_type().is_dnssec());
    response
        .additionals
        .retain(|record| !record.record_type().is_dnssec());
}

/// Returns true when every answer record's owner is the query name or a CNAME
/// target reachable from it (bounded walk, cycles stop the walk).
fn answer_owners_are_relevant(qname: &Name, response: &Message) -> bool {
    let mut relevant: Vec<Name> = Vec::new();
    let mut current = qname.clone();
    for _ in 0..16 {
        if relevant.contains(&current) {
            break;
        }
        relevant.push(current.clone());
        let next = response.answers.iter().find_map(|record| {
            if record.record_type() == RecordType::CNAME && record.name == current {
                match &record.data {
                    RData::CNAME(cname) => Some(cname.0.clone()),
                    _ => None,
                }
            } else {
                None
            }
        });
        match next {
            Some(target) => current = target,
            None => break,
        }
    }
    response
        .answers
        .iter()
        .all(|record| relevant.contains(&record.name))
}

/// Derives the RFC 2308 negative TTL from the first SOA record in
/// `authorities` (`min(SOA TTL, SOA MINIMUM)`) whose owner is one of
/// `chain_names` or an ancestor of one. A SOA for an unrelated zone is out of
/// bailiwick and is ignored.
fn negative_ttl_from_soa(authorities: &[Record], chain_names: &[Name]) -> Option<u32> {
    for auth in authorities {
        if let RData::SOA(SOA { minimum, .. }) = &auth.data
            && chain_names.iter().any(|name| auth.name.zone_of(name))
        {
            return Some(auth.ttl.min(*minimum));
        }
    }
    None
}

/// Authenticated lifetime of the NSEC/NSEC3 denial proof in `response`.
///
/// Returns the minimum TTL among the denial records and their signatures.
/// The DNSSEC validator's `apply_authenticated_ttls` has already capped every
/// TTL by the RRSIG original TTL and remaining validity, so this minimum is the
/// time the proof remains trustworthy. All three sections are scanned because
/// the validator accepts denial records and signatures from the additional
/// section as well. `None` when no NSEC/NSEC3 is present.
fn denial_proof_ttl(response: &Message) -> Option<u32> {
    let mut saw_denial = false;
    let mut min_ttl = u32::MAX;
    for record in response
        .answers
        .iter()
        .chain(response.authorities.iter())
        .chain(response.additionals.iter())
    {
        match record.record_type() {
            RecordType::NSEC | RecordType::NSEC3 => {
                saw_denial = true;
                min_ttl = min_ttl.min(record.ttl);
            }
            // A signature can expire before the RR it covers. Including every
            // signature RR can only shorten the lifespan.
            RecordType::RRSIG | RecordType::SIG => {
                min_ttl = min_ttl.min(record.ttl);
            }
            _ => {}
        }
    }
    saw_denial.then_some(min_ttl)
}

/// Names on the CNAME chain starting at `qname` (including `qname` itself) and
/// the minimum TTL among the aliases on that chain.
///
/// A negative answer reached through aliases must expire with the shortest
/// alias on the path; otherwise the cached negative would outlive its chain.
/// The names are also the only in-bailiwick owners a negative SOA may cover.
fn cname_chain(qname: &Name, response: &Message) -> (Vec<Name>, Option<u32>) {
    let mut names: Vec<Name> = Vec::new();
    let mut min_ttl: Option<u32> = None;
    let mut current = qname.clone();
    for _ in 0..16 {
        if names.contains(&current) {
            break;
        }
        names.push(current.clone());
        let next = response.answers.iter().find_map(|record| {
            if record.record_type() == RecordType::CNAME && record.name == current {
                match &record.data {
                    RData::CNAME(cname) => {
                        min_ttl = Some(min_ttl.map_or(record.ttl, |ttl| ttl.min(record.ttl)));
                        Some(cname.0.clone())
                    }
                    _ => None,
                }
            } else {
                None
            }
        });
        match next {
            Some(target) => current = target,
            None => break,
        }
    }
    (names, min_ttl)
}
