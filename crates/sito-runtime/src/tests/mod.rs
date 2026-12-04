//! WP-1.4 regression tests for staged, atomic runtime generation changes.

use super::*;
use sito_cache::ValidationStatus;
use sito_filter::{FilterSnapshot, parse_rules};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn config_with(port: u16, rule: Option<&str>) -> Config {
    let mut config = Config::default();
    config.dns.port = port;
    if let Some(rule) = rule {
        config.filtering.enabled = true;
        config.filtering.custom_rules = vec![rule.to_string()];
    }
    config
}

fn compiled(rule: &str) -> Arc<FilterSnapshot> {
    let (rules, _rejected) = parse_rules(rule, "test");
    Arc::new(FilterSnapshot::compile(rules))
}

fn plan(port: u16, rule: &str) -> ApplyPlan {
    let config = config_with(port, Some(rule));
    ApplyPlan {
        config: config.clone(),
        clients: ClientsConfig::default(),
        rewrites: RewritesConfig::default(),
        filter: Some(compiled(rule)),
        group_filters: Arc::new(GroupSnapshots::default()),
        dnssec_policy: DnssecPolicy::from_config(&config.dns.dnssec),
        cache_policy: config.dns.cache.clone(),
        transport_policy: TransportPolicy::from(&config),
    }
}

fn state() -> (Arc<RuntimeState>, Arc<DnsCache>) {
    let config = Arc::new(ArcSwap::new(Arc::new(Config::default())));
    let clients = Arc::new(ArcSwap::new(Arc::new(ClientRegistry::new(
        ClientsConfig::default(),
    ))));
    let rewrites = Arc::new(ArcSwap::new(Arc::new(RewriteTable::new(
        RewritesConfig::default(),
    ))));
    let cache = Arc::new(DnsCache::new(Config::default().dns.cache));
    let state =
        Arc::new(RuntimeState::new(config, clients, rewrites).with_cache(Arc::clone(&cache)));
    (state, cache)
}

fn runtime_over(cache: Arc<DnsCache>) -> Arc<RuntimeState> {
    let config = Arc::new(ArcSwap::new(Arc::new(Config::default())));
    let clients = Arc::new(ArcSwap::new(Arc::new(ClientRegistry::new(
        ClientsConfig::default(),
    ))));
    let rewrites = Arc::new(ArcSwap::new(Arc::new(RewriteTable::new(
        RewritesConfig::default(),
    ))));
    Arc::new(RuntimeState::new(config, clients, rewrites).with_cache(cache))
}

/// A runtime built over an existing cache must adopt its filter epoch, and a
/// second runtime bootstrapping over that same cache must not invalidate live
/// entries.
#[tokio::test]
async fn test_shared_cache_filter_epoch_seeding_and_monotonic_bootstrap() {
    let cache = Arc::new(DnsCache::new(Config::default().dns.cache));
    cache.set_filter_epoch(7);
    let first = runtime_over(Arc::clone(&cache));
    assert_eq!(first.snapshot().filter_epoch, 7);

    first
        .publish_filter(
            Some(compiled("||shared.example^")),
            Arc::new(GroupSnapshots::default()),
            first.generation(),
        )
        .expect("publish filter");
    let bumped = first.snapshot().filter_epoch;
    assert_eq!(bumped, 8);
    assert_eq!(cache.filter_epoch(), bumped);

    let second = runtime_over(Arc::clone(&cache));
    assert_eq!(second.snapshot().filter_epoch, bumped);
    let config = Config::default();
    second.bootstrap_components(
        None,
        Arc::new(GroupSnapshots::default()),
        DnssecPolicy::from_config(&config.dns.dnssec),
        TransportPolicy::from(&config.dns),
    );
    assert_eq!(
        cache.filter_epoch(),
        bumped,
        "bootstrapping a second runtime must not invalidate a shared live cache"
    );
    assert_eq!(second.snapshot().filter_epoch, bumped);
}

/// `replace` is a public test/harness helper; it must not move the filter epoch
/// backwards and resurrect entries from an old filter generation.
#[tokio::test]
async fn test_replace_keeps_filter_epoch_monotonic() {
    let (state, cache) = state();
    state
        .apply(plan(5330, "||replace-a.example^"))
        .await
        .expect("initial apply");
    let current = state.snapshot();
    let epoch = current.filter_epoch;

    let mut stale = (*current).clone();
    stale.filter_epoch = 1;
    stale.filter = Some(compiled("||replace-b.example^"));
    state.replace(stale);

    assert_eq!(
        cache.filter_epoch(),
        epoch + 1,
        "a content-changing replace must advance the filter epoch"
    );
    assert_eq!(state.snapshot().filter_epoch, epoch + 1);

    // A same-filter replace keeps the (now higher) epoch.
    let same = (*state.snapshot()).clone();
    state.replace(same);
    assert_eq!(cache.filter_epoch(), epoch + 1);
    assert_eq!(state.snapshot().filter_epoch, epoch + 1);
}

/// A reader must never observe the new config with the old filter (or the old
/// config with the new filter). The test-only pre-publish hook holds the writer
/// after the plan is fully staged, so the assertion does not depend on timing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_query_during_apply_sees_old_or_new_never_torn() {
    let (state, _cache) = state();
    state
        .apply(plan(5300, "||old.example^"))
        .await
        .expect("initial generation");

    let staged = Arc::new(AtomicBool::new(false));
    let rounds = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let pairs = Arc::new(Mutex::new(HashSet::<(u16, Option<String>)>::new()));

    let reader_state = Arc::clone(&state);
    let reader_staged = Arc::clone(&staged);
    let reader_rounds = Arc::clone(&rounds);
    let reader_stop = Arc::clone(&stop);
    let reader_pairs = Arc::clone(&pairs);
    let reader = std::thread::spawn(move || {
        while !reader_stop.load(Ordering::Acquire) {
            let snapshot = reader_state.snapshot();
            let rule = snapshot
                .filter
                .as_ref()
                .and_then(|filter| filter.rules.first().map(|rule| rule.raw.clone()));
            reader_pairs
                .lock()
                .unwrap()
                .insert((snapshot.config.dns.port, rule));
            reader_rounds.fetch_add(1, Ordering::AcqRel);
            if reader_staged.load(Ordering::Acquire) {
                // Keep reading while the writer is parked before the store.
                std::hint::spin_loop();
            }
        }
    });

    let hook_staged = Arc::clone(&staged);
    let hook_rounds = Arc::clone(&rounds);
    state.set_before_publish_hook(Some(Arc::new(move || {
        hook_staged.store(true, Ordering::Release);
        // Deterministic barrier: wait until the reader has observed at least
        // 1_000 complete old generations while the plan is staged.
        while hook_rounds.load(Ordering::Acquire) < 1_000 {
            std::hint::spin_loop();
        }
    })));

    state
        .apply(plan(5301, "||new.example^"))
        .await
        .expect("staged apply");
    // `apply` has published the new snapshot; wait (bounded) until the reader
    // observes it before stopping, so the assertion below is not a scheduling
    // race between the store and the stop flag.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let expected_new = (5301, Some("||new.example^".to_string()));
    while std::time::Instant::now() < deadline && !pairs.lock().unwrap().contains(&expected_new) {
        std::thread::yield_now();
    }
    stop.store(true, Ordering::Release);
    reader.join().expect("reader thread");

    let pairs = pairs.lock().unwrap();
    assert!(
        pairs.contains(&(5300, Some("||old.example^".to_string()))),
        "the reader must observe the old generation: {pairs:?}"
    );
    assert!(
        pairs.contains(&(5301, Some("||new.example^".to_string()))),
        "the reader must observe the new generation: {pairs:?}"
    );
    for (port, rule) in pairs.iter() {
        let expected = match port {
            5300 => "||old.example^",
            5301 => "||new.example^",
            other => panic!("unexpected port {other}"),
        };
        assert_eq!(
            rule.as_deref(),
            Some(expected),
            "config and filter must come from the same generation"
        );
    }
}

/// A rejected stage publishes nothing: the generation, config and filter
/// snapshot stay exactly as before.
#[tokio::test]
async fn test_failed_stage_leaves_old_generation_and_components() {
    let (state, _cache) = state();
    state
        .apply(plan(5302, "||keep.example^"))
        .await
        .expect("initial generation");
    let before = state.snapshot();
    let generation = before.generation;

    // Validation failure (cache policy is internally inconsistent).
    let mut invalid = plan(5399, "||must-not-stick.example^");
    invalid.config.dns.cache.min_ttl = 600;
    invalid.config.dns.cache.max_ttl = 60;
    invalid.cache_policy = invalid.config.dns.cache.clone();
    let error = state
        .apply(invalid)
        .await
        .expect_err("invalid config must be rejected");
    assert!(matches!(error, ApplyError::Validation(_)), "got {error:?}");

    // Filter-stage failure: filtering is enabled but no compiled snapshot.
    let mut missing_filter = plan(5398, "||must-not-stick.example^");
    missing_filter.filter = None;
    let error = state
        .apply(missing_filter)
        .await
        .expect_err("missing filter must be rejected");
    assert!(matches!(error, ApplyError::Filter(_)), "got {error:?}");

    let after = state.snapshot();
    assert_eq!(after.generation, generation);
    assert_eq!(after.config.dns.port, 5302);
    assert_eq!(
        after.config.filtering.custom_rules,
        vec!["||keep.example^".to_string()]
    );
    assert!(
        Arc::ptr_eq(
            before.filter.as_ref().expect("old filter"),
            after.filter.as_ref().expect("current filter")
        ),
        "the old filter snapshot must remain active"
    );
}

#[tokio::test]
async fn test_generation_increments_and_conflicts_are_reported() {
    let (state, _cache) = state();
    let initial = state.generation();

    let first = state.apply(plan(5303, "||one.example^")).await.unwrap();
    assert_eq!(first, initial.next());
    assert_eq!(state.generation(), first);
    assert_eq!(state.apply_count(), 1);

    let error = state
        .apply_expecting(plan(5304, "||two.example^"), Some(initial))
        .await
        .expect_err("stale generation must conflict");
    match error {
        ApplyError::GenerationConflict { expected, actual } => {
            assert_eq!(expected, initial);
            assert_eq!(actual, first);
        }
        other => panic!("expected GenerationConflict, got {other:?}"),
    }
    assert_eq!(state.generation(), first, "a conflict publishes nothing");

    let second = state
        .apply_expecting(plan(5304, "||two.example^"), Some(first))
        .await
        .unwrap();
    assert_eq!(second, first.next());
    assert_eq!(state.apply_count(), 2);
}

/// Rule 4 / D9: after a DNSSEC policy change, an in-flight query that captured
/// the old cache epoch cannot insert an old-policy validation decision into the
/// new generation.
#[tokio::test]
async fn test_dnssec_policy_change_rejects_in_flight_old_epoch_insert() {
    use sito_proto::{DNSClass, Message, MessageType, OpCode, Query, RData, Record, RecordType};

    let (state, cache) = state();
    state
        .apply(plan(5305, "||dnssec.example^"))
        .await
        .expect("initial generation");
    let old_epoch = state.generation();
    assert_eq!(cache.policy_epoch(), old_epoch);

    let mut next = plan(5305, "||dnssec.example^");
    next.config.dns.dnssec.mode = "log_only".to_string();
    next.dnssec_policy = DnssecPolicy::from_config(&next.config.dns.dnssec);
    let new_epoch = state.apply(next).await.expect("policy change apply");
    assert!(new_epoch > old_epoch);

    let name = sito_proto::Name::from_ascii("dnssec.example.").unwrap();
    let mut query = Message::new(7, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(Query::query(name.clone(), RecordType::A));
    let mut response = Message::response(7, OpCode::Query);
    response.queries = query.queries.clone();
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(sito_proto::rdata::A("192.0.2.44".parse().unwrap())),
    ));

    // The in-flight query validated under the old policy and captured the old
    // epoch before the apply. Its insert must be rejected.
    let accepted = cache
        .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, old_epoch)
        .await;
    assert!(
        !accepted,
        "an old-policy insert must not become visible after the new generation"
    );
    assert!(
        cache
            .get(&name, RecordType::A, DNSClass::IN)
            .await
            .is_none(),
        "the rejected entry must not be cached"
    );

    // The same insert with the current epoch is accepted, proving the rejection
    // is due to the generation rather than an unrelated validation failure.
    assert!(
        cache
            .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, new_epoch)
            .await
    );
    assert!(
        cache
            .get(&name, RecordType::A, DNSClass::IN)
            .await
            .is_some()
    );
}

/// P2-22/B8: a TTL-only apply keeps warm entries and re-clamps them lazily
/// without advancing the policy generation, while the newly published
/// `max_ttl` clamps subsequent inserts.
#[tokio::test]
async fn test_ttl_only_apply_reclamps_warm_entries_without_epoch_change() {
    use sito_proto::{DNSClass, Message, MessageType, OpCode, Query, RData, Record, RecordType};

    let (state, cache) = state();
    state
        .apply(plan(5306, "||ttl.example^"))
        .await
        .expect("initial generation");
    let old_epoch = state.generation();

    let name = sito_proto::Name::from_ascii("ttl.example.").unwrap();
    let mut query = Message::new(9, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(Query::query(name.clone(), RecordType::A));
    let mut response = Message::response(9, OpCode::Query);
    response.queries = query.queries.clone();
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(sito_proto::rdata::A("192.0.2.55".parse().unwrap())),
    ));

    assert!(
        cache
            .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, old_epoch)
            .await
    );
    let before = cache
        .get_for_query_with_status(&query)
        .await
        .expect("entry cached under the old TTL policy");
    assert!(
        before.0.answers[0].ttl > 7,
        "old policy must serve the original TTL"
    );

    // TTL-only change; keep the filter snapshot so only the cache policy moves.
    let current = state.snapshot();
    let mut next = plan(5306, "||ttl.example^");
    next.filter = current.filter.clone();
    next.group_filters = Arc::clone(&current.group_filters);
    next.config.dns.cache.min_ttl = 0;
    next.config.dns.cache.max_ttl = 7;
    next.cache_policy = next.config.dns.cache.clone();
    let new_epoch = state.apply(next).await.expect("TTL-only apply");

    assert_eq!(
        new_epoch, old_epoch,
        "a TTL-only apply must not advance the DNSSEC/policy generation"
    );
    assert_eq!(cache.policy_epoch(), old_epoch);
    let after_apply = cache
        .get_for_query_with_status(&query)
        .await
        .expect("a TTL-only apply must keep warm entries servable");
    assert!(
        after_apply.0.answers[0].ttl <= 7,
        "the warm entry must be re-clamped to the new max_ttl (got {})",
        after_apply.0.answers[0].ttl
    );
    assert!(
        cache.ttl_reclamps() > 0,
        "the first post-apply access must report a lazy re-clamp"
    );

    // The epoch did not move, so an in-flight insert captured before the apply
    // still belongs to the current generation and is accepted.
    assert!(
        cache
            .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, old_epoch)
            .await
    );
    let after_insert = cache
        .get_for_query_with_status(&query)
        .await
        .expect("entry cached under the new TTL policy");
    assert_eq!(
        after_insert.0.answers[0].ttl, 7,
        "new inserts must be clamped by the newly applied max_ttl"
    );
    assert!(
        cache
            .get(&name, RecordType::A, DNSClass::IN)
            .await
            .is_some(),
        "the status-less getter must serve the warm entry"
    );
}

/// A filter change is not a TTL-only apply: it still advances the generation
/// and invalidates the old generation's entries.
#[tokio::test]
async fn test_filter_change_still_invalidates_warm_entries() {
    use sito_proto::{Message, MessageType, OpCode, Query, RData, Record, RecordType};

    let (state, cache) = state();
    state
        .apply(plan(5331, "||filter-invalidate.example^"))
        .await
        .expect("initial generation");
    let epoch = state.generation();

    let name = sito_proto::Name::from_ascii("filter-invalidate.example.").unwrap();
    let mut query = Message::new(31, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(Query::query(name.clone(), RecordType::A));
    let mut response = Message::response(31, OpCode::Query);
    response.queries = query.queries.clone();
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(sito_proto::rdata::A("192.0.2.56".parse().unwrap())),
    ));
    assert!(
        cache
            .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, epoch)
            .await
    );
    assert!(cache.get_for_query(&query).await.is_some());

    let next_epoch = state
        .apply(plan(5331, "||filter-invalidate-new.example^"))
        .await
        .expect("filter-changing apply");
    assert!(next_epoch > epoch);
    assert!(
        cache.get_for_query(&query).await.is_none(),
        "a filter change must invalidate entries from the old generation"
    );
}

/// A `Sync`-style apply recompiles an unchanged filter into a new `Arc`. The
/// warm classification must compare compiled content, not pointer identity, or
/// every TTL-only API/HA apply would invalidate the cache.
#[tokio::test]
async fn test_ttl_only_apply_with_recompiled_identical_filter_stays_warm() {
    use sito_proto::{DNSClass, Message, MessageType, OpCode, Query, RData, Record, RecordType};

    let (state, cache) = state();
    state
        .apply(plan(5333, "||recompiled-ttl.example^"))
        .await
        .expect("initial generation");
    let epoch = state.generation();
    let current = state.snapshot();

    let name = sito_proto::Name::from_ascii("recompiled-ttl.example.").unwrap();
    let mut query = Message::new(33, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(Query::query(name.clone(), RecordType::A));
    let mut response = Message::response(33, OpCode::Query);
    response.queries = query.queries.clone();
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(sito_proto::rdata::A("192.0.2.58".parse().unwrap())),
    ));
    assert!(
        cache
            .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, epoch)
            .await
    );

    // `plan` compiles the same rule into fresh snapshot/group Arcs, exactly
    // like a Sync apply with an unchanged `[filtering]` section.
    let mut next = plan(5333, "||recompiled-ttl.example^");
    assert!(
        !Arc::ptr_eq(
            current.filter.as_ref().expect("current filter"),
            next.filter.as_ref().expect("recompiled filter")
        ),
        "the fixture must exercise a rebuilt snapshot"
    );
    next.config.dns.cache.min_ttl = 0;
    next.config.dns.cache.max_ttl = 6;
    next.cache_policy = next.config.dns.cache.clone();
    let new_epoch = state.apply(next).await.expect("recompiled TTL apply");

    assert_eq!(
        new_epoch, epoch,
        "identical compiled rules must not turn a TTL apply cold"
    );
    let served = cache
        .get_for_query_with_status(&query)
        .await
        .expect("warm entry must survive a recompiled identical filter");
    assert!(served.0.answers[0].ttl <= 6);
    assert!(
        cache
            .get(&name, RecordType::A, DNSClass::IN)
            .await
            .is_some()
    );
}

/// `enabled`/`prefetch` alter cache semantics rather than only clamping, so
/// changing either alongside a TTL edit must stay on the invalidation path.
#[tokio::test]
async fn test_non_ttl_cache_fields_are_never_warm() {
    use sito_proto::{DNSClass, Message, MessageType, OpCode, Query, RData, Record, RecordType};

    for mutate in ["prefetch", "enabled"] {
        let (state, cache) = state();
        state
            .apply(plan(5334, "||cold-cache-field.example^"))
            .await
            .expect("initial generation");
        let epoch = state.generation();
        let current = state.snapshot();

        let name = sito_proto::Name::from_ascii("cold-cache-field.example.").unwrap();
        let mut query = Message::new(34, MessageType::Query, OpCode::Query);
        query
            .queries
            .push(Query::query(name.clone(), RecordType::A));
        let mut response = Message::response(34, OpCode::Query);
        response.queries = query.queries.clone();
        response.answers.push(Record::from_rdata(
            name.clone(),
            300,
            RData::A(sito_proto::rdata::A("192.0.2.59".parse().unwrap())),
        ));
        assert!(
            cache
                .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, epoch)
                .await
        );

        let mut next = plan(5334, "||cold-cache-field.example^");
        next.filter = current.filter.clone();
        next.group_filters = Arc::clone(&current.group_filters);
        next.config.dns.cache.min_ttl = 0;
        next.config.dns.cache.max_ttl = 7;
        match mutate {
            "prefetch" => next.config.dns.cache.prefetch = !next.config.dns.cache.prefetch,
            "enabled" => next.config.dns.cache.enabled = false,
            other => panic!("unhandled mutation {other}"),
        }
        next.cache_policy = next.config.dns.cache.clone();
        let new_epoch = state.apply(next).await.expect("cold cache-field apply");

        assert!(
            new_epoch > epoch,
            "{mutate} must advance the generation even with a TTL edit"
        );
        assert!(
            cache.policy_epoch() > epoch,
            "{mutate} must invalidate old entries through the policy epoch"
        );
        if mutate == "prefetch" {
            assert!(
                cache
                    .get(&name, RecordType::A, DNSClass::IN)
                    .await
                    .is_none(),
                "prefetch change must make old-generation entries unservable"
            );
        }
    }
}

/// A size-only change is a warm apply: entries are carried over by the resize
/// and keep their TTL policy (the TTL epoch still triggers a no-op re-clamp).
#[tokio::test]
async fn test_size_only_apply_is_warm() {
    use sito_proto::{DNSClass, Message, MessageType, OpCode, Query, RData, Record, RecordType};

    let (state, cache) = state();
    state
        .apply(plan(5335, "||size-only.example^"))
        .await
        .expect("initial generation");
    let epoch = state.generation();

    let name = sito_proto::Name::from_ascii("size-only.example.").unwrap();
    let mut query = Message::new(35, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(Query::query(name.clone(), RecordType::A));
    let mut response = Message::response(35, OpCode::Query);
    response.queries = query.queries.clone();
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(sito_proto::rdata::A("192.0.2.60".parse().unwrap())),
    ));
    assert!(
        cache
            .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, epoch)
            .await
    );

    let current = state.snapshot();
    let mut next = plan(5335, "||size-only.example^");
    next.filter = current.filter.clone();
    next.group_filters = Arc::clone(&current.group_filters);
    next.config.dns.cache.size_mb = 32;
    next.cache_policy = next.config.dns.cache.clone();
    let new_epoch = state.apply(next).await.expect("size-only apply");

    assert_eq!(new_epoch, epoch, "a size-only change must stay warm");
    let served = cache
        .get_for_query_with_status(&query)
        .await
        .expect("the resize must carry the entry over");
    assert_eq!(
        served.0.answers[0].ttl, 300,
        "a size-only change must not alter the TTL policy"
    );
    let name = sito_proto::Name::from_ascii("size-only.example.").unwrap();
    assert!(
        cache
            .get(&name, RecordType::A, DNSClass::IN)
            .await
            .is_some()
    );
}

/// A `size_mb` resize combined with a TTL change is still a warm apply: the
/// resize carries entries over and the lazy re-clamp applies the new TTL.
#[tokio::test]
async fn test_ttl_and_size_apply_keeps_warm_entries() {
    use sito_proto::{DNSClass, Message, MessageType, OpCode, Query, RData, Record, RecordType};

    let (state, cache) = state();
    state
        .apply(plan(5332, "||ttl-size.example^"))
        .await
        .expect("initial generation");
    let epoch = state.generation();

    let name = sito_proto::Name::from_ascii("ttl-size.example.").unwrap();
    let mut query = Message::new(32, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(Query::query(name.clone(), RecordType::A));
    let mut response = Message::response(32, OpCode::Query);
    response.queries = query.queries.clone();
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(sito_proto::rdata::A("192.0.2.57".parse().unwrap())),
    ));
    assert!(
        cache
            .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, epoch)
            .await
    );

    let current = state.snapshot();
    let mut next = plan(5332, "||ttl-size.example^");
    next.filter = current.filter.clone();
    next.group_filters = Arc::clone(&current.group_filters);
    next.config.dns.cache.min_ttl = 0;
    next.config.dns.cache.max_ttl = 9;
    next.config.dns.cache.size_mb = 32;
    next.cache_policy = next.config.dns.cache.clone();
    let new_epoch = state.apply(next).await.expect("size + TTL apply");

    assert_eq!(new_epoch, epoch, "size + TTL is a warm apply");
    let served = cache
        .get_for_query_with_status(&query)
        .await
        .expect("the resize must carry the warm entry over");
    assert!(
        served.0.answers[0].ttl <= 9,
        "the carried-over entry must be re-clamped (got {})",
        served.0.answers[0].ttl
    );
    let name = sito_proto::Name::from_ascii("ttl-size.example.").unwrap();
    assert!(
        cache
            .get(&name, RecordType::A, DNSClass::IN)
            .await
            .is_some()
    );
}

/// A config apply advances the filter epoch only when the filter/group
/// snapshots change; the cache epoch follows the published snapshot.
#[tokio::test]
async fn test_apply_filter_epoch_tracks_filter_snapshot_changes() {
    let (state, cache) = state();
    state
        .apply(plan(5320, "||apply-epoch-a.example^"))
        .await
        .expect("initial apply");
    let first = state.snapshot();
    let first_epoch = first.filter_epoch;
    assert_eq!(cache.filter_epoch(), first_epoch);

    // Same filter and group Arcs: a config-only apply must not advance it.
    let mut same = plan(5321, "||apply-epoch-a.example^");
    same.filter = first.filter.clone();
    same.group_filters = Arc::clone(&first.group_filters);
    state.apply(same).await.expect("same-filter apply");
    assert_eq!(
        state.snapshot().filter_epoch,
        first_epoch,
        "an unchanged filter must not advance the filter epoch"
    );

    // New compiled filter: the apply advances both the snapshot and cache.
    state
        .apply(plan(5322, "||apply-epoch-b.example^"))
        .await
        .expect("filter-changing apply");
    let second = state.snapshot();
    assert!(second.filter_epoch > first_epoch);
    assert_eq!(cache.filter_epoch(), second.filter_epoch);
}

/// A filter-only refresh must not advance the config/DNSSEC generation. That is
/// what makes a conflict after the listener/upstream commit unreachable.
#[tokio::test]
async fn test_filter_refresh_does_not_advance_config_generation() {
    let (state, cache) = state();
    state
        .apply(plan(5310, "||config.example^"))
        .await
        .expect("initial generation");
    let generation = state.generation();
    let applies = state.apply_count();
    let old_filter_epoch = state.snapshot().filter_epoch;

    let refreshed = compiled("||refresh.example^");
    let returned = state
        .publish_filter(
            Some(Arc::clone(&refreshed)),
            Arc::new(GroupSnapshots::default()),
            generation,
        )
        .expect("refresh for the current generation");
    assert_eq!(returned, generation);
    assert_eq!(state.generation(), generation);
    assert_eq!(
        state.apply_count(),
        applies,
        "a refresh is not a config apply"
    );
    assert!(Arc::ptr_eq(
        state.snapshot().filter.as_ref().expect("filter"),
        &refreshed
    ));
    assert_eq!(cache.policy_epoch(), generation);
    assert!(
        state.snapshot().filter_epoch > old_filter_epoch,
        "a filter-only refresh must advance the filter epoch"
    );
    assert_eq!(
        cache.filter_epoch(),
        state.snapshot().filter_epoch,
        "the cache must reject inserts from the old filter generation"
    );

    // A refresh compiled for an older generation is rejected instead of
    // overwriting the newer filter.
    let stale = compiled("||stale.example^");
    let error = state
        .publish_filter(
            Some(stale),
            Arc::new(GroupSnapshots::default()),
            generation.next(),
        )
        .expect_err("stale refresh must be rejected");
    assert!(matches!(error, ApplyError::GenerationConflict { .. }));
    assert!(Arc::ptr_eq(
        state.snapshot().filter.as_ref().expect("filter"),
        &refreshed
    ));
}

/// The review's race: a filter refresh that starts while an apply is in its
/// commit phase cannot swap a component or make the apply return 409 after the
/// listener/upstream commit.
#[tokio::test]
async fn test_filter_refresh_racing_apply_cannot_swap_components() {
    let (state, _cache) = state();
    state
        .apply(plan(5311, "||base.example^"))
        .await
        .expect("initial generation");
    let generation = state.generation();

    let refresh = compiled("||racing-refresh.example^");
    let before_publish_state = Arc::clone(&state);
    let before_publish = async move {
        // A refresh attempts to publish while the apply holds the apply mutex.
        let error = before_publish_state
            .publish_filter(
                Some(refresh),
                Arc::new(GroupSnapshots::default()),
                generation,
            )
            .expect_err("a refresh must not publish during an apply commit");
        assert!(matches!(error, ApplyError::GenerationConflict { .. }));
        Ok(())
    };

    let generation_after = state
        .apply_expecting_with(
            plan(5312, "||applied.example^"),
            Some(generation),
            before_publish,
        )
        .await
        .expect("apply must not conflict after its generation check");
    assert_eq!(generation_after, generation.next());
    let snapshot = state.snapshot();
    assert_eq!(snapshot.config.dns.port, 5312);
    assert_eq!(
        snapshot
            .filter
            .as_ref()
            .expect("filter")
            .rules
            .first()
            .map(|rule| rule.raw.as_str()),
        Some("||applied.example^"),
        "the apply's filter must be the visible one"
    );
}

/// A failure in the before-publish commit stage publishes nothing.
#[tokio::test]
async fn test_commit_stage_failure_publishes_nothing() {
    let (state, _cache) = state();
    state
        .apply(plan(5313, "||before.example^"))
        .await
        .expect("initial generation");
    let before = state.snapshot();
    let generation = before.generation;

    let error = state
        .apply_expecting_with(
            plan(5314, "||commit-fail.example^"),
            Some(generation),
            async { Err(ApplyError::Internal("injected commit failure".to_string())) },
        )
        .await
        .expect_err("commit failure must reject the apply");
    assert!(matches!(error, ApplyError::Internal(_)));
    let after = state.snapshot();
    assert_eq!(after.generation, generation);
    assert_eq!(after.config.dns.port, 5313);
    assert!(
        Arc::ptr_eq(
            before.filter.as_ref().expect("old filter"),
            after.filter.as_ref().expect("current filter")
        ),
        "the old filter must remain active"
    );
}

#[test]
fn tls_error_is_core_owned_and_apply_error_display_is_unchanged() {
    let error = sito_core::error::TlsError::Config("listener rebind failed".to_string());
    let apply: crate::ApplyError = error.into();
    assert_eq!(
        apply.to_string(),
        "TLS configuration error: listener rebind failed"
    );

    let error = sito_core::error::TlsError::Io {
        path: "cert.pem".into(),
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "missing"),
    };
    let apply: crate::ApplyError = error.into();
    assert_eq!(
        apply.to_string(),
        "I/O error reading TLS material from 'cert.pem': missing"
    );
    assert!(std::error::Error::source(&apply).is_some());
}
