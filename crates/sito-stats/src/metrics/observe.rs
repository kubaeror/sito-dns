//! Low-level counter and histogram observation helpers.

#[allow(clippy::wildcard_imports)]
use super::*;

/// Increments the counter for `key`, creating it on first use.
///
/// The common path only takes a shared read lock; the write lock is taken once
/// per distinct key (cardinality is bounded by the label sets in use).
pub(super) fn increment_counter<K>(map: &CounterMap<K>, key: K)
where
    K: std::hash::Hash + Eq,
{
    if let Ok(guard) = map.read()
        && let Some(counter) = guard.get(&key)
    {
        counter.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let mut guard = sito_core::sync::write_or_recover(map);
    guard
        .entry(key)
        .or_insert_with(|| Arc::new(AtomicU64::new(0)))
        .fetch_add(1, Ordering::Relaxed);
}

/// Observes `value` in the histogram for interned label id `id`.
///
/// The map lookup takes a shared lock on the hot path; the per-label mutex is
/// then held only for [`HistogramState::observe`]'s fixed bucket loop. See the
/// module documentation for why per-verdict/per-upstream serialization is
/// bounded and preferable to sharding this small state.
pub(super) fn observe_histogram(map: &HistogramMap, id: u32, value: f64) {
    let histogram = {
        if let Ok(guard) = map.read()
            && let Some(histogram) = guard.get(&id)
        {
            Arc::clone(histogram)
        } else {
            let mut guard = sito_core::sync::write_or_recover(map);
            Arc::clone(
                guard
                    .entry(id)
                    .or_insert_with(|| Arc::new(Mutex::new(HistogramState::new()))),
            )
        }
    };
    sito_core::sync::lock_or_recover(&histogram).observe(value);
}
