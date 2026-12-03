#![cfg(test)]

use super::canonical_config_path;
use super::startup::should_gate_dns;
use super::*;
use std::path::Path;

#[test]
fn test_retention_startup_delay_schedules_recent_success() {
    let interval_ms = 24 * 3600 * 1000;
    let now = 1_700_000_000_000i64;

    // No prior success: run immediately.
    assert_eq!(retention_startup_delay_ms(None, now, interval_ms), 0);

    // Recent success: normally wait until last_success + interval, but cap
    // the delay so a process restarting more often still runs retention.
    let recent = now - 12 * 3600 * 1000;
    let delay = retention_startup_delay_ms(Some(recent), now, interval_ms);
    assert_eq!(delay, RETENTION_STARTUP_CATCHUP_MAX_DELAY_MS);

    // Success older than the interval: run immediately.
    let old = now - interval_ms - 1;
    assert_eq!(retention_startup_delay_ms(Some(old), now, interval_ms), 0);

    // A recent success schedules a sweep (delay is not "skip forever").
    assert!(delay > 0);
}

#[test]
fn test_canonical_config_path_for_relative_default() {
    let resolved = canonical_config_path(Path::new("config.toml"));
    assert!(
        resolved.is_absolute(),
        "relative paths must become absolute: {resolved:?}"
    );
    assert_eq!(
        resolved.file_name(),
        Some(std::ffi::OsStr::new("config.toml"))
    );
    assert!(
        resolved.parent().is_some_and(|p| !p.as_os_str().is_empty()),
        "the watcher needs a watchable parent directory"
    );
}

#[test]
fn test_canonical_config_path_existing_file() {
    let dir = std::env::temp_dir().join(format!("sito_cfg_path_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("config.toml");
    std::fs::write(&file, "config_version = 2\n").unwrap();
    let resolved = canonical_config_path(&file);
    assert!(resolved.is_absolute());
    assert_eq!(
        resolved.file_name(),
        Some(std::ffi::OsStr::new("config.toml"))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn scoped_clients(servers: &[&str]) -> sito_clients::ClientsConfig {
    let mut clients = sito_clients::ClientsConfig::default();
    clients.entries.push(sito_clients::ClientEntryConfig {
        name: "corp".to_string(),
        ids: Vec::new(),
        group: "default".to_string(),
        ignore_query_log: false,
        ignore_stats: false,
        use_global_upstreams: false,
        upstreams: Some(servers.iter().map(|server| (*server).to_string()).collect()),
        upstream_weights: Default::default(),
        trusted: false,
    });
    clients
}

/// Plain-DNS UDP mock that answers every query with a fixed A record and
/// counts received queries.
async fn spawn_scoped_udp_upstream() -> (String, Arc<std::sync::atomic::AtomicU32>) {
    use sito_proto::{Message, RData, Record, ResponseCode, decode_message, encode_message};

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counter = Arc::clone(&calls);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            counter.fetch_add(1, Ordering::SeqCst);
            let Ok(query) = decode_message(&buf[..len]) else {
                continue;
            };
            let mut resp = Message::response(query.metadata.id, query.metadata.op_code);
            resp.queries = query.queries.clone();
            resp.metadata.response_code = ResponseCode::NoError;
            resp.answers.push(Record::from_rdata(
                query.queries[0].name().clone(),
                60,
                RData::A(sito_proto::rdata::A(std::net::Ipv4Addr::new(1, 1, 1, 1))),
            ));
            if let Ok(encoded) = encode_message(&resp) {
                let _ = socket.send_to(&encoded, peer).await;
            }
        }
    });
    (format!("udp://{addr}"), calls)
}

/// Plain-DNS UDP target that counts queries but never answers, so the manager
/// records consecutive timeouts and marks it Down.
async fn spawn_scoped_blackhole_upstream() -> (String, Arc<std::sync::atomic::AtomicU32>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counter = Arc::clone(&calls);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((len, _peer)) = socket.recv_from(&mut buf).await {
            let _ = len;
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    (format!("udp://{addr}"), calls)
}

fn scoped_test_query(id: u16) -> sito_proto::Message {
    use std::str::FromStr;

    use sito_proto::{Message, MessageType, Name, OpCode, Query, RecordType};

    let mut query = Message::new(id, MessageType::Query, OpCode::Query);
    query.queries.push(Query::query(
        Name::from_str("scoped.example.").unwrap(),
        RecordType::A,
    ));
    query
}

/// Important 3: changing a global upstream setting such as
/// `allow_private_targets` must rebuild per-client scoped managers on a hot
/// reload instead of reusing the old SSRF policy.
#[tokio::test]
async fn test_scoped_upstream_reload_rebuilds_on_allow_private_targets_change() {
    let mut config = Config::default();
    config.upstream.servers = vec!["1.1.1.1".to_string()];
    let clients = scoped_clients(&["udp://127.0.0.1:53"]);

    let first = build_scoped_upstreams(&config, &clients, &ScopedUpstreams::default())
        .await
        .expect("first scope must build");
    assert_eq!(first.len(), 1);
    let first_key = first.keys().next().unwrap().clone();
    let first_manager = first.values().next().unwrap().clone();

    config.upstream.allow_private_targets = true;
    let second = build_scoped_upstreams(&config, &clients, &first)
        .await
        .expect("reloaded scope must build");
    assert_eq!(second.len(), 1);
    let second_key = second.keys().next().unwrap().clone();
    let second_manager = second.values().next().unwrap().clone();

    assert_ne!(
        first_key, second_key,
        "the reuse key must include allow_private_targets"
    );
    assert!(
        !Arc::ptr_eq(&first_manager, &second_manager),
        "a changed SSRF policy must not reuse the stale scoped manager"
    );
}

/// F1: per-client scoped upstream lists resolve weights as explicit >
/// inherited global (by matching target name) > default 1.
#[tokio::test]
async fn test_scoped_upstreams_resolve_explicit_and_inherited_weights() {
    let mut config = Config::default();
    config.upstream.servers = vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()];
    config.upstream.weights = vec![100, 1];
    let mut clients = scoped_clients(&["1.1.1.1", "udp://127.0.0.1:53", "udp://127.0.0.2:53"]);
    clients.entries[0]
        .upstream_weights
        .insert("udp://127.0.0.1:53".to_string(), 7);

    let first = build_scoped_upstreams(&config, &clients, &ScopedUpstreams::default())
        .await
        .expect("scoped upstreams must build");
    assert_eq!(first.len(), 1);
    let first_key = first.keys().next().unwrap().clone();
    let first_manager = first.values().next().unwrap().clone();
    assert_eq!(
        first_manager.weights(),
        vec![100, 7, 1],
        "explicit weight wins, a matching global server inherits by name, and unknown servers default to 1"
    );

    // Changing only the global weight list changes the inherited weight, so
    // the scope key changes and the manager is rebuilt with the new value.
    config.upstream.weights = vec![1, 100];
    let second = build_scoped_upstreams(&config, &clients, &first)
        .await
        .expect("scoped upstreams must rebuild/reuse");
    assert_eq!(second.len(), 1);
    let second_key = second.keys().next().unwrap().clone();
    let second_manager = second.values().next().unwrap().clone();
    assert_ne!(
        second_key, first_key,
        "an inherited global weight change must change the scoped reuse key"
    );
    assert!(
        !Arc::ptr_eq(&first_manager, &second_manager),
        "an inherited global weight change must rebuild the scoped manager"
    );
    assert_eq!(second_manager.weights(), vec![1, 7, 1]);

    // Same servers, different explicit weights => distinct managers so one
    // client cannot silently inherit another client's weighting.
    let mut other = clients.clone();
    other.entries[0]
        .upstream_weights
        .insert("udp://127.0.0.2:53".to_string(), 50);
    let third = build_scoped_upstreams(&config, &other, &ScopedUpstreams::default())
        .await
        .expect("weighted scope must build");
    assert_ne!(third.keys().next().unwrap(), &second_key);
    assert_eq!(third.values().next().unwrap().weights(), vec![1, 7, 50]);
}

/// F1: a scoped client's resolved `upstream_weights` drive load-balance
/// distribution end to end through the manager built by `build_scoped_upstreams`.
#[tokio::test]
async fn test_scoped_upstream_weights_distribute_load_balance() {
    const SAMPLES: u32 = 4_000;
    let (heavy, heavy_calls) = spawn_scoped_udp_upstream().await;
    let (light, light_calls) = spawn_scoped_udp_upstream().await;

    let mut config = Config::default();
    config.upstream.strategy = sito_core::config::UpstreamStrategy::LoadBalance;
    config.upstream.timeout_ms = 1_000;
    let mut clients = scoped_clients(&[&heavy, &light]);
    clients.entries[0].upstream_weights.insert(heavy.clone(), 3);

    let scoped = build_scoped_upstreams(&config, &clients, &ScopedUpstreams::default())
        .await
        .expect("weighted scoped upstreams must build");
    let manager = scoped.values().next().unwrap().clone();
    assert_eq!(manager.weights(), vec![3, 1]);

    for id in 0..SAMPLES {
        manager
            .resolve(&scoped_test_query(id as u16))
            .await
            .expect("both scoped upstreams answer");
    }
    let heavy = heavy_calls.load(Ordering::SeqCst);
    let light = light_calls.load(Ordering::SeqCst);
    assert_eq!(heavy + light, SAMPLES, "one scoped candidate per query");
    let share = f64::from(heavy) / f64::from(SAMPLES);
    assert!(
        (0.72..=0.78).contains(&share),
        "scoped weights 3:1 must select the heavy upstream ~75% (got {share})"
    );
}

/// F1: a scoped weight change rebuilds the manager under a new key but carries
/// the previous health state by server name; a Down upstream stays ineligible
/// regardless of its weight.
#[tokio::test]
async fn test_scoped_weight_rebuild_carries_health_and_skips_down() {
    let (dead, dead_calls) = spawn_scoped_blackhole_upstream().await;
    let (live, live_calls) = spawn_scoped_udp_upstream().await;

    let mut config = Config::default();
    config.upstream.strategy = sito_core::config::UpstreamStrategy::LoadBalance;
    config.upstream.timeout_ms = 100;
    let mut clients = scoped_clients(&[&dead, &live]);
    clients.entries[0]
        .upstream_weights
        .insert(dead.clone(), 100);

    let first = build_scoped_upstreams(&config, &clients, &ScopedUpstreams::default())
        .await
        .expect("scoped upstreams must build");
    let first_key = first.keys().next().unwrap().clone();
    let first_manager = first.values().next().unwrap().clone();

    // The high-weight blackhole is picked first until passive health marks it
    // Down; every query still succeeds through the live fallback.
    for id in 0..15 {
        first_manager
            .resolve(&scoped_test_query(id))
            .await
            .expect("live scoped fallback answers");
    }
    let statuses = first_manager.statuses().await;
    assert_eq!(
        statuses
            .iter()
            .find(|(name, _)| name == &dead)
            .map(|(_, status)| *status),
        Some(sito_upstream::HealthStatus::Down),
        "the blackhole must be marked Down: {statuses:?}"
    );

    // The weight edit changes the reuse key and builds a new manager.
    clients.entries[0].upstream_weights.insert(dead.clone(), 1);
    let second = build_scoped_upstreams(&config, &clients, &first)
        .await
        .expect("weighted rebuild must build");
    let second_key = second.keys().next().unwrap().clone();
    let second_manager = second.values().next().unwrap().clone();
    assert_ne!(second_key, first_key, "weight change must change the key");
    assert_eq!(second_manager.weights(), vec![1, 1]);
    assert_eq!(
        second_manager
            .statuses()
            .await
            .iter()
            .find(|(name, _)| name == &dead)
            .map(|(_, status)| *status),
        Some(sito_upstream::HealthStatus::Down),
        "health must carry over to the rebuilt manager by server name"
    );

    // A Down server must not receive traffic at any weight.
    let dead_before = dead_calls.load(Ordering::SeqCst);
    let live_before = live_calls.load(Ordering::SeqCst);
    for id in 0..10 {
        second_manager
            .resolve(&scoped_test_query(id))
            .await
            .expect("live scoped upstream answers");
    }
    assert_eq!(
        dead_calls.load(Ordering::SeqCst),
        dead_before,
        "a Down upstream must not be tried even after a weight-triggered rebuild"
    );
    assert_eq!(
        live_calls.load(Ordering::SeqCst),
        live_before + 10,
        "every query must use the live scoped upstream"
    );
}

/// F1 regression: two clients may share a server list with different weights.
/// A weight-only rebuild for one client must carry that client's health, not
/// another client's manager chosen by map iteration order.
#[tokio::test]
async fn test_scoped_weight_rebuild_uses_client_specific_health_source() {
    let (dead, _dead_calls) = spawn_scoped_blackhole_upstream().await;
    let (live, _live_calls) = spawn_scoped_udp_upstream().await;

    let mut config = Config::default();
    config.upstream.strategy = sito_core::config::UpstreamStrategy::LoadBalance;
    config.upstream.timeout_ms = 100;
    let mut clients = scoped_clients(&[&dead, &live]);
    clients.entries[0].name = "alpha".to_string();
    clients.entries[0]
        .upstream_weights
        .insert(dead.clone(), 100);

    // Same servers, different weights => a distinct manager/key.
    let mut beta = clients.entries[0].clone();
    beta.name = "beta".to_string();
    beta.upstream_weights.clear();
    beta.upstream_weights.insert(live.clone(), 100);
    clients.entries.push(beta);

    let first = build_scoped_upstreams(&config, &clients, &ScopedUpstreams::default())
        .await
        .expect("two scoped clients must build");
    let alpha_key = first.client_keys.get("alpha").unwrap().clone();
    let beta_key = first.client_keys.get("beta").unwrap().clone();
    assert_ne!(alpha_key, beta_key, "different weights must be distinct");
    let alpha = first.managers.get(&alpha_key).unwrap().clone();
    let beta = first.managers.get(&beta_key).unwrap().clone();

    // Drive only alpha until its blackhole is Down; beta stays healthy.
    for id in 0..15 {
        alpha
            .resolve(&scoped_test_query(id))
            .await
            .expect("live fallback answers");
    }
    assert_eq!(
        alpha
            .statuses()
            .await
            .iter()
            .find(|(name, _)| name == &dead)
            .map(|(_, status)| *status),
        Some(sito_upstream::HealthStatus::Down)
    );
    assert_eq!(
        beta.statuses()
            .await
            .iter()
            .find(|(name, _)| name == &dead)
            .map(|(_, status)| *status),
        Some(sito_upstream::HealthStatus::Healthy),
        "the other client's manager must stay untouched"
    );

    // Rebuild alpha with a new weight; beta is unchanged.
    clients.entries[0].upstream_weights.insert(dead.clone(), 1);
    let second = build_scoped_upstreams(&config, &clients, &first)
        .await
        .expect("weighted rebuild must build");
    let new_alpha_key = second.client_keys.get("alpha").unwrap().clone();
    assert_ne!(new_alpha_key, alpha_key, "alpha's weight changed");
    assert_eq!(
        second.client_keys.get("beta"),
        Some(&beta_key),
        "beta's unchanged scope must reuse its key"
    );
    assert!(
        Arc::ptr_eq(second.managers.get(&beta_key).unwrap(), &beta),
        "beta's manager must be reused unchanged"
    );
    assert_eq!(
        second
            .managers
            .get(&new_alpha_key)
            .unwrap()
            .statuses()
            .await
            .iter()
            .find(|(name, _)| name == &dead)
            .map(|(_, status)| *status),
        Some(sito_upstream::HealthStatus::Down),
        "alpha must inherit its own Down state, not beta's healthy state"
    );
}

/// The reuse key must also change when inherited connection settings change,
/// not only when the server list changes.
#[test]
fn test_scoped_upstream_key_includes_inherited_settings() {
    use sito_runtime::scoped_upstream_key;

    let mut config = Config::default();
    let servers = vec!["tls://dns.example".to_string()];
    let weights = vec![1];
    let base = scoped_upstream_key(&config, &servers, &weights);

    config.upstream.bootstrap = vec!["1.1.1.1".parse().unwrap()];
    assert_ne!(base, scoped_upstream_key(&config, &servers, &weights));

    let mut config = Config::default();
    config.upstream.timeout_ms += 1;
    assert_ne!(base, scoped_upstream_key(&config, &servers, &weights));

    let mut config = Config::default();
    config.upstream.strategy = sito_core::config::UpstreamStrategy::Parallel;
    assert_ne!(base, scoped_upstream_key(&config, &servers, &weights));

    let mut config = Config::default();
    config.upstream.pool_size += 1;
    assert_ne!(base, scoped_upstream_key(&config, &servers, &weights));

    let mut config = Config::default();
    config.upstream.allow_private_targets = true;
    assert_ne!(base, scoped_upstream_key(&config, &servers, &weights));

    // Resolved weights are part of the key: clients sharing a server list but
    // weighting it differently must not share one manager.
    let config = Config::default();
    assert_ne!(
        base,
        scoped_upstream_key(&config, &servers, &[2]),
        "different resolved weights must not reuse a scoped manager"
    );
    assert_eq!(
        base,
        scoped_upstream_key(&config, &servers, &[1]),
        "equal resolved weights must keep the key stable"
    );
}

/// I5 regression: the production `init_ha` call site records the
/// `replication_disabled` no-op for a master with a zero replication port.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_init_ha_records_master_replication_disabled_noop() {
    let dir = std::env::temp_dir().join(format!("sito_init_ha_{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut config = Config::default();
    config.server.role = "master".to_string();
    config.server.data_dir = dir.clone();
    config.ha = None;

    let metrics = sito_stats::MetricsRegistry::new("1.9.0", "test");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let runtime = init_ha(&config, &dir.join("config.toml"), &metrics, &shutdown_rx)
        .expect("init_ha must succeed for a master with replication disabled");
    assert!(runtime.coordinator.is_some());

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(
            r#"sito_ha_startup_noop_total{role="master",reason="replication_disabled"} 1"#
        ),
        "the production startup path must expose the no-op: {rendered}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression: the parsed `[ha.promotion]` identity (not the raw
/// `Option<toml::Value>`) must be bound to the coordinator on the normal
/// restore path. This only compiles and runs with `--features ha`, which is
/// why the default test build missed the original field-access error.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_init_ha_binds_promotion_identity_for_state_restore() {
    let dir = std::env::temp_dir().join(format!(
        "sito_init_ha_identity_{}_{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.toml");

    let mut config = Config::default();
    config.server.role = "master".to_string();
    config.server.instance_name = "identity-master".to_string();
    config.server.data_dir = dir.clone();
    config.ha = Some(
        toml::from_str(
            r#"
replication_port = 0

[promotion]
enabled = false
cluster_id = "home-dns"
node_id = "node-a"
"#,
        )
        .unwrap(),
    );
    std::fs::write(&config_path, toml::to_string_pretty(&config).unwrap()).unwrap();

    let metrics = sito_stats::MetricsRegistry::new("2.0.0", "test");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let first = init_ha(&config, &config_path, &metrics, &shutdown_rx)
        .expect("the first init must publish and persist a state file");
    assert!(first.coordinator.is_some());
    drop(first);

    let state_path = dir.join("ha_state.toml");
    let base: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();

    for (field, value, expected) in [
        ("cluster_id", "other-cluster", "belongs to cluster"),
        ("node_id", "node-b", "belongs to node"),
    ] {
        let mut foreign = base.clone();
        foreign[field] = serde_json::Value::String(value.to_string());
        std::fs::write(&state_path, serde_json::to_vec_pretty(&foreign).unwrap()).unwrap();

        let error = init_ha(&config, &config_path, &metrics, &shutdown_rx)
            .err()
            .expect("a foreign promotion identity must be refused on restore");
        let message = error.to_string();
        assert!(
            message.contains(expected),
            "{field} mismatch must be attributed to the configured identity: {message}"
        );
        assert!(
            message.contains("home-dns") || message.contains("node-a"),
            "the error must name the configured identity: {message}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression: a master restart with a persisted `ha_state.toml` used to
/// resume the old bundle and never compare it with `config.toml`, leaving
/// every slave on stale configuration. A changed config must republish at
/// `N + 1`; an unchanged config must resume the existing sequence.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_master_restart_republishes_changed_config() {
    let dir =
        std::env::temp_dir().join(format!("sito_init_ha_reconcile_{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("config.toml");

    let mut config = Config::default();
    config.server.role = "master".to_string();
    config.server.instance_name = "master-reconcile".to_string();
    config.server.data_dir = dir.clone();
    config.ha = None;
    config.upstream.servers = vec!["1.1.1.1".to_string()];
    std::fs::write(&config_path, toml::to_string_pretty(&config).unwrap()).unwrap();

    let metrics = sito_stats::MetricsRegistry::new("1.9.0", "test");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);

    let first = init_ha(&config, &config_path, &metrics, &shutdown_rx)
        .expect("first master startup must publish v1");
    let first_coordinator = first.coordinator.expect("master coordinator");
    assert_eq!(
        first_coordinator.current_version.load(Ordering::SeqCst),
        1,
        "a fresh master must start at version 1"
    );
    drop(first_coordinator);

    // Restarting with an unchanged config must not churn the sequence.
    let unchanged = init_ha(&config, &config_path, &metrics, &shutdown_rx)
        .expect("unchanged restart must succeed");
    let unchanged_coordinator = unchanged.coordinator.expect("master coordinator");
    assert_eq!(
        unchanged_coordinator.current_version.load(Ordering::SeqCst),
        1,
        "an unchanged config must resume the persisted version"
    );
    let unchanged_bundle = unchanged_coordinator
        .active_bundle
        .lock()
        .unwrap()
        .clone()
        .expect("restored bundle");
    assert!(
        unchanged_bundle.config_toml.contains("1.1.1.1"),
        "an unchanged restart must keep the persisted bundle"
    );
    drop(unchanged_coordinator);

    // Editing the master config and restarting must publish N + 1 so
    // connected slaves pick up the new shared configuration.
    config.upstream.servers = vec!["9.9.9.9".to_string()];
    std::fs::write(&config_path, toml::to_string_pretty(&config).unwrap()).unwrap();
    let changed = init_ha(&config, &config_path, &metrics, &shutdown_rx)
        .expect("changed restart must republish the bundle");
    let changed_coordinator = changed.coordinator.expect("master coordinator");
    assert_eq!(
        changed_coordinator.current_version.load(Ordering::SeqCst),
        2,
        "a changed config must republish at N + 1"
    );
    let changed_bundle = changed_coordinator
        .active_bundle
        .lock()
        .unwrap()
        .clone()
        .expect("republished bundle");
    assert!(
        changed_bundle.config_toml.contains("9.9.9.9"),
        "the republished bundle must carry the current config: {}",
        changed_bundle.config_toml
    );
    assert!(
        !changed_bundle.config_toml.contains("1.1.1.1"),
        "the republished bundle must not carry the stale config: {}",
        changed_bundle.config_toml
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_bundled_registries_load_without_panicking() {
    // Startup must use the fallible loaders: corrupt embedded data has to
    // surface as a startup error, not a panic. This pins that the shipped
    // bundled data loads cleanly through that path.
    let (parental, services) = load_bundled_registries().expect("embedded bundled lists must load");
    assert!(
        !parental.lists().is_empty(),
        "parental lists must be present"
    );
    assert!(
        services.service_count() > 0,
        "service rules must be present"
    );
}

/// Regression (P1-12/Important 2): TLS-ALPN-01 must only be offered when
/// DoH actually bound TCP 443. A failed/absent bind or a custom DoH port
/// must fall back to HTTP-01.
#[test]
fn test_acme_challenge_availability_requires_bound_443() {
    let dir = std::env::temp_dir().join(format!(
        "sito_acme_bind_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let (cert_pem, key_pem) =
        generate_self_signed_cert(&["localhost".to_string()]).expect("self-signed cert");
    std::fs::write(&cert, cert_pem).unwrap();
    std::fs::write(&key, key_pem).unwrap();
    let manager = TlsAcceptorManager::new(
        load_server_config(&cert, &key, &[], vec![b"acme-tls/1".to_vec()]).expect("TLS config"),
    );

    let mut config = Config::default();
    config.dns.doh_port = 443;
    let availability = AcmeChallengeAvailability::default();

    // The ACME manager starts before the DNS bind: nothing is available.
    assert!(!availability.options().tls_alpn_available);

    record_doh_listener_binding(&availability, &config, Some(&manager), false);
    assert!(
        !availability.options().tls_alpn_available,
        "a failed/absent 443 bind must not enable TLS-ALPN-01"
    );

    config.dns.doh_port = 8443;
    record_doh_listener_binding(&availability, &config, Some(&manager), true);
    assert!(
        !availability.options().tls_alpn_available,
        "TLS-ALPN-01 needs port 443, not just any bound TLS listener"
    );

    config.dns.doh_port = 443;
    record_doh_listener_binding(&availability, &config, Some(&manager), true);
    assert!(
        availability.options().tls_alpn_available,
        "a bound 443 DoH listener with acme-tls/1 enables TLS-ALPN-01"
    );

    record_doh_listener_binding(&availability, &config, None, true);
    assert!(!availability.options().tls_alpn_available);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression (P1-12/P2-13): a restart must prefer the stored ACME
/// certificate over static `[tls]` files, but a bootstrap placeholder must
/// not displace a real static pair.
#[test]
fn test_choose_tls_material_prefers_acme_certificate_on_restart() {
    let static_pair = Some((
        PathBuf::from("/etc/sito/static-cert.pem"),
        PathBuf::from("/etc/sito/static-key.pem"),
    ));
    let acme_pair = Some((
        PathBuf::from("/var/lib/sito/acme/cert.pem"),
        PathBuf::from("/var/lib/sito/acme/key.pem"),
    ));
    let static_pair_value = static_pair.clone().expect("static pair");
    let acme_pair_value = acme_pair.clone().expect("acme pair");

    assert_eq!(
        choose_tls_material(static_pair.clone(), acme_pair.clone(), true, true, false),
        TlsStartupMaterial::Pair(acme_pair_value.0.clone(), acme_pair_value.1.clone()),
        "a usable ACME certificate must win over static material after restart"
    );
    assert_eq!(
        choose_tls_material(static_pair.clone(), acme_pair.clone(), false, true, true),
        TlsStartupMaterial::Pair(static_pair_value.0.clone(), static_pair_value.1.clone()),
        "a bootstrap placeholder must not displace a real static pair"
    );
    assert_eq!(
        choose_tls_material(None, acme_pair.clone(), false, true, false),
        TlsStartupMaterial::Disabled,
        "D12: bootstrap must not be served by default"
    );
    assert_eq!(
        choose_tls_material(None, acme_pair.clone(), false, true, true),
        TlsStartupMaterial::GenerateBootstrap,
        "opting in allows a fresh bootstrap while ACME issues"
    );
    assert_eq!(
        choose_tls_material(None, None, false, true, false),
        TlsStartupMaterial::Disabled,
        "ACME-only with no certificate is fail-closed by default"
    );
    assert_eq!(
        choose_tls_material(None, None, false, true, true),
        TlsStartupMaterial::GenerateBootstrap,
        "ACME-only with the opt-in generates a bootstrap certificate"
    );
    assert_eq!(
        choose_tls_material(static_pair.clone(), None, false, true, false),
        TlsStartupMaterial::Pair(static_pair_value.0.clone(), static_pair_value.1.clone()),
        "without ACME material the static pair is used while issuance runs"
    );
    assert_eq!(
        choose_tls_material(static_pair.clone(), acme_pair.clone(), false, false, false),
        TlsStartupMaterial::Pair(static_pair_value.0.clone(), static_pair_value.1.clone()),
        "with ACME disabled only static material is used"
    );
}

/// Regression (deferred D2): unparseable ACME material must not be
/// selected at startup. It must fall back to a valid static pair when one
/// exists, and otherwise take the bootstrap/renewal path instead of
/// passing the pair to the TLS builder (which would abort startup).
#[test]
fn test_unparseable_acme_material_falls_back_to_static_pair() {
    let dir = std::env::temp_dir().join(format!(
        "sito_acme_truncated_startup_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    let acme_cert = dir.join("cert.pem");
    let acme_key = dir.join("key.pem");
    std::fs::write(&acme_cert, b"-----BEGIN CERTIFICATE-----\ntruncated\n")
        .expect("write truncated cert");
    write_secret_file(&acme_key, b"not a private key").expect("write bad key");

    let config = AcmeServiceConfig::new(
        "admin@example.test".to_string(),
        vec!["dns.example.test".to_string()],
        dir.clone(),
    );
    assert!(
        !config.stored_pair_is_usable(),
        "truncated ACME material must never be considered usable"
    );
    assert!(
        !acme_startup_pair_usable(false, &config),
        "a missing pair must not be selected"
    );
    assert!(
        !acme_startup_pair_usable(true, &config),
        "an existing but unusable pair must not be selected"
    );
    assert!(
        sito_transport::certificate_needs_renewal(&config),
        "the renewal path must still run for truncated material"
    );

    let acme_pair = Some((acme_cert, acme_key));
    let static_pair = Some((
        PathBuf::from("/etc/sito/static-cert.pem"),
        PathBuf::from("/etc/sito/static-key.pem"),
    ));
    let static_value = static_pair.clone().expect("static pair");
    assert_eq!(
        choose_tls_material(
            static_pair.clone(),
            acme_pair.clone(),
            config.stored_pair_is_usable(),
            true,
            false
        ),
        TlsStartupMaterial::Pair(static_value.0.clone(), static_value.1.clone()),
        "unparseable ACME material must not displace a valid static pair"
    );
    assert_eq!(
        choose_tls_material(None, acme_pair.clone(), false, true, false),
        TlsStartupMaterial::Disabled,
        "ACME-only with unusable material is fail-closed without the opt-in"
    );
    assert_eq!(
        choose_tls_material(None, acme_pair, false, true, true),
        TlsStartupMaterial::GenerateBootstrap,
        "the opt-in replaces unusable material with a fresh bootstrap pair"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Critical 1 regression: a CA-issued certificate with only ~5 days left
/// has a ~90-day lifetime. It must not be classified as a bootstrap
/// placeholder and must not be overwritten during startup selection.
#[test]
fn test_short_remaining_validity_does_not_trigger_bootstrap_replacement() {
    let dir = std::env::temp_dir().join(format!(
        "sito_acme_short_remaining_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");

    let ca_key = rcgen::KeyPair::generate().expect("CA key");
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "sito test CA");
    let now = time::OffsetDateTime::now_utc();
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["dns.example.test".to_string()]).expect("leaf params");
    leaf_params.not_before = now - time::Duration::days(85);
    leaf_params.not_after = now + time::Duration::days(5);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
        .expect("leaf cert");

    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, leaf_cert.pem()).expect("write cert");
    write_secret_file(&key_path, leaf_key.serialize_pem().as_bytes()).expect("write key");

    let config = AcmeServiceConfig::new(
        "admin@example.test".to_string(),
        vec!["dns.example.test".to_string()],
        dir.clone(),
    )
    .with_renew_before_days(30);
    assert!(
        !config.is_bootstrap_cert(),
        "remaining validity must not classify a CA certificate as bootstrap"
    );

    let acme_pair = Some((cert_path.clone(), key_path.clone()));
    let acme_pair_value = acme_pair.clone().expect("acme pair");
    assert!(
        acme_startup_pair_usable(true, &config),
        "a still-valid CA-issued pair must be selected at startup"
    );
    let acme_pair_usable = acme_startup_pair_usable(true, &config);
    assert_eq!(
        choose_tls_material(None, acme_pair.clone(), acme_pair_usable, true, false),
        TlsStartupMaterial::Pair(acme_pair_value.0.clone(), acme_pair_value.1.clone()),
        "a still-valid CA certificate must be retained even though renewal is due"
    );

    // An actually expired CA certificate is not served, but is not
    // overwritten either: encrypted listeners are disabled by default.
    let expired_key = rcgen::KeyPair::generate().expect("expired leaf key");
    let mut expired_params = rcgen::CertificateParams::new(vec!["dns.example.test".to_string()])
        .expect("expired leaf params");
    expired_params.not_before = now - time::Duration::days(90);
    expired_params.not_after = now - time::Duration::hours(1);
    let expired_cert = expired_params
        .signed_by(
            &expired_key,
            &rcgen::Issuer::from_params(&ca_params, &ca_key),
        )
        .expect("expired leaf cert");
    std::fs::write(&cert_path, expired_cert.pem()).expect("write expired cert");
    write_secret_file(&key_path, expired_key.serialize_pem().as_bytes())
        .expect("write expired key");
    assert!(
        config.stored_cert_is_expired(),
        "the expired certificate must be detected"
    );
    assert_eq!(
        choose_tls_material(None, acme_pair, false, true, false),
        TlsStartupMaterial::Disabled,
        "an expired CA certificate must not be replaced or served without opt-in"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression (P0-1): invalid configured certificate material must abort
/// startup for the encrypted listeners instead of silently running without
/// them.
#[tokio::test]
async fn test_invalid_tls_material_is_fatal() {
    let dir = std::env::temp_dir().join(format!(
        "sito_tls_fatal_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut config = Config::default();
    config.tls = Some(sito_core::config::TlsConfig {
        cert: Some(dir.join("missing-cert.pem")),
        key: Some(dir.join("missing-key.pem")),
        sni_certs: Vec::new(),
    });

    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let acceptors = tokio::sync::Mutex::new(None);
    let challenges = AcmeChallengeAvailability::default();
    let readiness = sito_api::ReadinessState::default();
    let cert_validity_cache = Arc::new(sito_transport::CertificateValidityCache::new());
    let result = init_tls_and_acme(
        &config,
        &shutdown_rx,
        &acceptors,
        &challenges,
        &readiness,
        &cert_validity_cache,
    )
    .await;
    assert!(
        result.is_err(),
        "unreadable certificate material must fail startup, not disable encrypted listeners"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_tls_acceptors_rebuilt_from_updated_config() {
    // The setup wizard can configure TLS after startup; re-initializing
    // must populate the acceptors so encrypted listeners bind immediately.
    let (cert_pem, key_pem) =
        generate_self_signed_cert(&["localhost".to_string()]).expect("self-signed cert");
    let dir = std::env::temp_dir().join(format!("sito_tls_reinit_{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert_pem).unwrap();
    std::fs::write(&key_path, key_pem).unwrap();

    let mut config = Config::default();
    config.tls = Some(sito_core::config::TlsConfig {
        cert: Some(cert_path),
        key: Some(key_path),
        sni_certs: Vec::new(),
    });

    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let acceptors = tokio::sync::Mutex::new(None);
    let challenges = AcmeChallengeAvailability::default();
    let readiness = sito_api::ReadinessState::default();
    let cert_validity_cache = Arc::new(sito_transport::CertificateValidityCache::new());
    let watchers = init_tls_and_acme(
        &config,
        &shutdown_rx,
        &acceptors,
        &challenges,
        &readiness,
        &cert_validity_cache,
    )
    .await
    .expect("TLS initialization");

    let snapshot = acceptors
        .lock()
        .await
        .clone()
        .expect("acceptors must be stored");
    assert!(snapshot.dot.is_some(), "DoT acceptor must exist");
    assert!(snapshot.doh.is_some(), "DoH acceptor must exist");
    assert!(snapshot.doq.is_some(), "DoQ acceptor must exist");
    assert!(snapshot.doh3.is_some(), "DoH3 acceptor must exist");

    drop(watchers);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A persisted config does not by itself mean setup finished: an active setup
/// token must keep DNS gated after a failed first-boot refresh and restart.
#[test]
fn test_active_setup_token_keeps_dns_gated_with_persisted_config() {
    assert!(should_gate_dns(true, false, false));
    assert!(
        should_gate_dns(false, true, true),
        "an active setup token must gate DNS when config.toml exists"
    );
    assert!(
        !should_gate_dns(false, true, false),
        "a programmatic in-memory config stays ungated unless the caller requests setup mode"
    );
    assert!(!should_gate_dns(false, false, true));
}

/// Regression: the DNS warning must not claim listeners exist during
/// setup-pending mode, and the post-wizard transition must use the
/// configuration the wizard actually wrote.
#[test]
fn test_exposure_warning_phases_suppress_dns_while_setup_pending() {
    // 2.0 safe default binds the admin UI loopback; explicitly expose it
    // here so the phase separation is still exercised.
    let mut default = Config::default();
    let mut web = default.get_web_config();
    web.bind = "0.0.0.0".parse().expect("valid wildcard");
    default.set_web_config(web);
    let startup = exposure_warnings_for_phase(&default, ExposurePhase::Startup);
    assert_eq!(
        startup.len(),
        1,
        "setup-pending startup must warn only for the admin UI: {startup:?}"
    );
    assert!(startup[0].contains("admin web UI"));
    assert!(
        !startup.iter().any(|w| w.contains("DNS listeners")),
        "DNS is not bound during setup-pending mode: {startup:?}"
    );

    let dns_starting = exposure_warnings_for_phase(&default, ExposurePhase::DnsListeners);
    assert_eq!(
        dns_starting.len(),
        1,
        "the DNS transition must emit exactly the DNS warning: {dns_starting:?}"
    );
    assert!(dns_starting[0].contains("DNS listeners"));

    // The wizard may change dns.bind to loopback; the transition warning
    // must use the then-current configuration, not the startup defaults.
    let mut completed = Config::default();
    completed.dns.bind = vec!["127.0.0.1".parse().expect("valid loopback")];
    assert!(
        exposure_warnings_for_phase(&completed, ExposurePhase::DnsListeners).is_empty(),
        "a loopback DNS bind must not warn after setup completes"
    );
}

fn no_acceptors() -> ListenerAcceptors {
    ListenerAcceptors {
        dot: None,
        doh: None,
        doq: None,
        doh3: None,
        acme_challenges: AcmeChallengeAvailability::default(),
    }
}

/// P2-87: configured TLS material without an acceptor must make TLS readiness
/// false instead of silently serving plain DNS only.
#[test]
fn test_publish_tls_readiness_marks_configured_material_without_acceptor_unavailable() {
    let readiness = sito_api::ReadinessState::default();

    let mut config = Config::default();
    config.dns.tls = Some(sito_core::config::TlsConfig {
        cert: Some(Path::new("/etc/sito/certs/dns.crt").to_path_buf()),
        key: Some(Path::new("/etc/sito/certs/dns.key").to_path_buf()),
        sni_certs: Vec::new(),
    });
    publish_tls_readiness(
        &readiness,
        &config,
        Some(&no_acceptors()),
        None,
        &sito_transport::CertificateValidityCache::new(),
    );
    let tls = readiness.tls();
    assert!(
        !tls.ready,
        "configured TLS material without an acceptor is not ready"
    );
    assert_eq!(tls.code, Some("tls_acceptor_unavailable"));

    // No explicit TLS material: the TLS component is not applicable even
    // though the default config lists encrypted listener ports.
    let config = Config::default();
    publish_tls_readiness(
        &readiness,
        &config,
        Some(&no_acceptors()),
        None,
        &sito_transport::CertificateValidityCache::new(),
    );
    assert!(readiness.tls().ready);
}

/// An ACME-only deployment that intentionally waits for its first real
/// certificate is covered by ACME readiness, not by a broken-TLS reason.
#[test]
fn test_publish_tls_readiness_allows_acme_without_static_material() {
    let readiness = sito_api::ReadinessState::default();
    let mut config = Config::default();
    config.acme = Some(sito_core::config::AcmeConfig {
        enabled: true,
        email: Some("admin@example.com".to_string()),
        domains: vec!["dns.example.com".to_string()],
        allow_bootstrap_cert: false,
        ..Default::default()
    });
    publish_tls_readiness(
        &readiness,
        &config,
        Some(&no_acceptors()),
        None,
        &sito_transport::CertificateValidityCache::new(),
    );
    assert!(
        readiness.tls().ready,
        "ACME issuance readiness owns the waiting state"
    );

    // A TLS initialization failure always makes the TLS component unavailable,
    // even in an ACME deployment.
    let error = anyhow::anyhow!("certificate parse failure");
    publish_tls_readiness(
        &readiness,
        &config,
        Some(&no_acceptors()),
        Some(&error),
        &sito_transport::CertificateValidityCache::new(),
    );
    let tls = readiness.tls();
    assert!(!tls.ready);
    assert_eq!(tls.code, Some("tls_init_failed"));
}

/// D12 static TLS ladder: valid serves, expiring is degraded, expired is
/// not-ready.
#[test]
fn test_static_tls_certificate_readiness_ladder() {
    let ready = tls_certificate_readiness(sito_transport::CertificateValidity::Valid {
        days_remaining: 90,
    });
    assert!(ready.ready);
    assert!(ready.code.is_none());

    let expiring = tls_certificate_readiness(sito_transport::CertificateValidity::Expiring {
        days_remaining: 10,
    });
    assert!(expiring.ready, "an expiring certificate still serves");
    assert_eq!(expiring.code, Some("tls_cert_expiring"));

    let expired = tls_certificate_readiness(sito_transport::CertificateValidity::Expired);
    assert!(!expired.ready);
    assert_eq!(expired.code, Some("tls_cert_expired"));

    let missing = tls_certificate_readiness(sito_transport::CertificateValidity::Missing);
    assert!(
        missing.ready,
        "a live acceptor still serves after the file disappears"
    );
}

/// A scoped-upstream construction failure must fail the staged apply in
/// `ConfigApplyHooks::prepare`, before anything is published. It must never
/// log a warning and let the client fall back to the global upstreams.
#[tokio::test]
async fn test_scoped_upstream_construction_failure_aborts_prepare() {
    use sito_api::config_apply::ConfigApplyHooks;
    use sito_clients::{ClientRegistry, ParentalRegistry, ServiceRegistry};
    use sito_filter::HostsFilterEngine;
    use sito_rewrites::{RewriteTable, RewritesConfig};
    use std::sync::atomic::AtomicUsize;

    let temp_dir = std::env::temp_dir().join(format!(
        "sito_scoped_prepare_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();

    let mut config = Config::default();
    config.server.data_dir = temp_dir.clone();
    config.upstream.servers = vec!["1.1.1.1".to_string()];
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;

    let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(100));
    let upstream = Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let filter =
        Arc::new(HostsFilterEngine::init(config.filtering.clone(), temp_dir.clone()).await);
    let pipeline = Arc::new(DnsPipeline::new(
        Arc::new(ArcSwap::new(Arc::new(config.clone()))),
        filter,
        Arc::new(DnsCache::new(config.dns.cache.clone())),
        upstream,
        Arc::new(DnssecValidator::from_config(&config.dns.dnssec)),
        Arc::new(ArcSwap::new(Arc::new(ClientRegistry::new(
            sito_clients::ClientsConfig::default(),
        )))),
        Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load")),
        Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load")),
        Arc::new(ArcSwap::new(Arc::new(RewriteTable::new(
            RewritesConfig::default(),
        )))),
        Arc::new(AtomicUsize::new(0)),
    ));
    let hooks = ServerApplyHooks {
        dnssec: Arc::new(ArcSwap::new(Arc::new(DnssecValidator::from_config(
            &config.dns.dnssec,
        )))),
        dnssec_chain_cache: Arc::new(sito_dnssec::ChainCache::new(None)),
        scoped_upstreams: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        scoped_upstream_clients: Arc::new(ArcSwap::from_pointee(HashMap::new())),
        rate_limiters: Arc::new(Mutex::new(Vec::new())),
        listener_manager: Arc::new(tokio::sync::Mutex::new(None)),
        listener_acceptors: Arc::new(tokio::sync::Mutex::new(None)),
        pipeline,
        readiness: Arc::new(sito_api::ReadinessState::default()),
        cert_validity_cache: Arc::new(sito_transport::CertificateValidityCache::new()),
    };

    for upstreams in [None, Some(vec!["ftp://unsupported.example".to_string()])] {
        let clients = sito_clients::ClientsConfig {
            entries: vec![sito_clients::ClientEntryConfig {
                name: "scoped-client".to_string(),
                ids: vec!["10.0.0.1".to_string()],
                group: "default".to_string(),
                ignore_query_log: false,
                ignore_stats: false,
                use_global_upstreams: false,
                upstreams,
                upstream_weights: Default::default(),
                trusted: false,
            }],
            ..Default::default()
        };
        let error = hooks
            .prepare(&config, &clients)
            .await
            .expect_err("an unbuildable scope must abort the staged apply");
        let rendered = error.to_string();
        assert!(
            rendered.contains("scoped-client"),
            "the apply error must name the offending client: {rendered}"
        );
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

/// D12 runtime ladder: a static certificate that expires while the process is
/// running must make `/health` not-ready, and a replacement must clear the
/// reason without a rebind or restart. The health path re-evaluates the file
/// through the mtime/size cache, so this uses the same helper `/health` calls.
#[test]
fn test_static_tls_readiness_follows_runtime_certificate_changes() {
    fn write_cert(cert_path: &Path, key_path: &Path, not_before_days: i64, not_after_days: i64) {
        let now = time::OffsetDateTime::now_utc();
        let key = rcgen::KeyPair::generate().expect("key pair");
        let mut params = rcgen::CertificateParams::new(vec!["dns.example.com".to_string()])
            .expect("certificate params");
        params.not_before = now + time::Duration::days(not_before_days);
        params.not_after = now + time::Duration::days(not_after_days);
        let cert = params.self_signed(&key).expect("self-signed cert");
        std::fs::write(cert_path, cert.pem()).expect("write cert");
        std::fs::write(key_path, key.serialize_pem()).expect("write key");
    }

    let dir = std::env::temp_dir().join(format!(
        "sito_tls_runtime_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");

    let mut config = Config::default();
    config.dns.tls = Some(sito_core::config::TlsConfig {
        cert: Some(cert_path.clone()),
        key: Some(key_path.clone()),
        sni_certs: Vec::new(),
    });
    let readiness = sito_api::ReadinessState::default();
    readiness.set_tls_ready();
    let cache = sito_transport::CertificateValidityCache::new();

    write_cert(&cert_path, &key_path, -1, 90);
    sito_api::refresh_tls_certificate_readiness(&readiness, &config, &cache);
    assert!(readiness.tls().ready);
    assert!(readiness.tls().code.is_none());

    write_cert(&cert_path, &key_path, -2, 10);
    std::thread::sleep(Duration::from_millis(20));
    sito_api::refresh_tls_certificate_readiness(&readiness, &config, &cache);
    assert!(
        readiness.tls().ready,
        "an expiring certificate still serves"
    );
    assert_eq!(readiness.tls().code, Some("tls_cert_expiring"));

    write_cert(&cert_path, &key_path, -2, -1);
    std::thread::sleep(Duration::from_millis(20));
    sito_api::refresh_tls_certificate_readiness(&readiness, &config, &cache);
    assert!(
        !readiness.tls().ready,
        "an expired certificate is not ready"
    );
    assert_eq!(readiness.tls().code, Some("tls_cert_expired"));

    // A watcher reload replaces the file; readiness must recover immediately.
    write_cert(&cert_path, &key_path, -1, 90);
    std::thread::sleep(Duration::from_millis(20));
    sito_api::refresh_tls_certificate_readiness(&readiness, &config, &cache);
    assert!(readiness.tls().ready);
    assert!(
        readiness.tls().code.is_none(),
        "a replaced valid certificate must clear the stale reason"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Removing `[tls]` material (or leaving only half of the pair) must clear a
/// stale certificate reason from the previous configuration. Returning early
/// used to leave `/health` not-ready forever after the operator removed TLS.
#[test]
fn test_refresh_tls_readiness_clears_stale_cert_reason_when_material_removed() {
    let readiness = sito_api::ReadinessState::default();
    let cache = sito_transport::CertificateValidityCache::new();

    readiness.set_tls_unavailable("tls_cert_expired", "previously expired");
    let config = Config::default();
    sito_api::refresh_tls_certificate_readiness(&readiness, &config, &cache);
    assert!(readiness.tls().ready);
    assert!(readiness.tls().code.is_none());

    readiness.set_tls_degraded("tls_cert_expiring", "previously expiring");
    let mut incomplete = Config::default();
    incomplete.dns.tls = Some(sito_core::config::TlsConfig {
        cert: Some(Path::new("/etc/sito/certs/dns.crt").to_path_buf()),
        key: None,
        sni_certs: Vec::new(),
    });
    sito_api::refresh_tls_certificate_readiness(&readiness, &incomplete, &cache);
    assert!(readiness.tls().ready);
    assert!(
        readiness.tls().code.is_none(),
        "an incomplete pair must not retain a certificate reason"
    );
}

fn listener_test_acceptors(alpn: Vec<Vec<u8>>, dir: &Path) -> TlsAcceptorManager {
    let (cert_pem, key_pem) = generate_self_signed_cert(&["localhost".to_string()]).unwrap();
    std::fs::create_dir_all(dir).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, cert_pem).unwrap();
    std::fs::write(&key, key_pem).unwrap();
    let config = load_server_config(&cert, &key, &[], alpn).unwrap();
    TlsAcceptorManager::new(config)
}

async fn listener_test_pipeline(config: &Config, dir: &Path) -> Arc<DnsPipeline> {
    listener_test_pipeline_with_rewrites(
        config,
        dir,
        sito_rewrites::RewriteTable::new(sito_rewrites::RewritesConfig::default()),
    )
    .await
}

async fn listener_test_pipeline_with_rewrites(
    config: &Config,
    dir: &Path,
    rewrites: sito_rewrites::RewriteTable,
) -> Arc<DnsPipeline> {
    use sito_clients::{ClientRegistry, ParentalRegistry, ServiceRegistry};
    use sito_filter::HostsFilterEngine;
    use std::sync::atomic::AtomicUsize;

    std::fs::create_dir_all(dir).unwrap();
    let mut config = config.clone();
    config.server.data_dir = dir.to_path_buf();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;
    if config.upstream.servers.is_empty() {
        config.upstream.servers = vec!["1.1.1.1".to_string()];
    }

    let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(100));
    let upstream = Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let filter =
        Arc::new(HostsFilterEngine::init(config.filtering.clone(), dir.to_path_buf()).await);
    Arc::new(DnsPipeline::new(
        Arc::new(ArcSwap::new(Arc::new(config.clone()))),
        filter,
        Arc::new(DnsCache::new(config.dns.cache.clone())),
        upstream,
        Arc::new(DnssecValidator::from_config(&config.dns.dnssec)),
        Arc::new(ArcSwap::new(Arc::new(ClientRegistry::new(
            sito_clients::ClientsConfig::default(),
        )))),
        Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load")),
        Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load")),
        Arc::new(ArcSwap::new(Arc::new(rewrites))),
        Arc::new(AtomicUsize::new(0)),
    ))
}

/// P2-20: a configured DoQ listener whose port cannot bind must make listener
/// startup fail instead of logging and reporting ready without the endpoint.
#[tokio::test]
async fn test_configured_doq_bind_failure_is_visible() {
    let port = sito_test_support::reserve_udp_port_number().unwrap();
    let occupied = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();

    let mut config = Config::default();
    config.dns.bind = vec![std::net::Ipv4Addr::LOCALHOST.into()];
    config.dns.port = sito_test_support::reserve_port_number().unwrap();
    config.dns.dot_port = 0;
    config.dns.doh_port = 0;
    config.dns.doq_port = port;
    config.dns.doh3_port = 0;

    let dir = std::env::temp_dir().join(format!(
        "sito_doq_bind_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let acceptors = listener_test_acceptors(vec![b"doq".to_vec()], &dir);
    let pipeline = listener_test_pipeline(&config, &dir).await;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let error = start_dns_listeners(
        &config,
        pipeline,
        &shutdown_tx,
        shutdown_rx,
        None,
        None,
        Some(acceptors),
        None,
        AcmeChallengeAvailability::default(),
    )
    .await
    .expect_err("a configured DoQ bind failure must abort listener startup");
    let rendered = error.to_string();
    assert!(
        rendered.contains("DoQ") && rendered.contains(&port.to_string()),
        "the startup error must name the configured DoQ listener: {rendered}"
    );

    let _ = shutdown_tx.send(true);
    drop(occupied);
    let _ = std::fs::remove_dir_all(dir);
}

/// P2-20: a configured DoH3 listener that cannot bind must abort startup, and
/// DoH must not run advertising Alt-Svc for an endpoint that never bound.
#[tokio::test]
async fn test_doh_alt_svc_not_advertised_when_doh3_fails() {
    let doh3_port = sito_test_support::reserve_udp_port_number().unwrap();
    let occupied = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, doh3_port))
        .await
        .unwrap();
    let doh_port = sito_test_support::reserve_port_number().unwrap();

    let mut config = Config::default();
    config.dns.bind = vec![std::net::Ipv4Addr::LOCALHOST.into()];
    config.dns.port = sito_test_support::reserve_port_number().unwrap();
    config.dns.dot_port = 0;
    config.dns.doh_port = doh_port;
    config.dns.doq_port = 0;
    config.dns.doh3_port = doh3_port;

    let dir = std::env::temp_dir().join(format!(
        "sito_doh3_bind_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let doh_acceptor =
        listener_test_acceptors(vec![b"h2".to_vec(), b"http/1.1".to_vec()], &dir.join("doh"));
    let doh3_acceptor = listener_test_acceptors(vec![b"h3".to_vec()], &dir.join("doh3"));
    let pipeline = listener_test_pipeline(&config, &dir).await;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let error = start_dns_listeners(
        &config,
        pipeline,
        &shutdown_tx,
        shutdown_rx,
        None,
        Some(doh_acceptor),
        None,
        Some(doh3_acceptor),
        AcmeChallengeAvailability::default(),
    )
    .await
    .expect_err("a configured DoH3 bind failure must abort listener startup");
    let rendered = error.to_string();
    assert!(
        rendered.contains("DoH3"),
        "the startup error must name the configured DoH3 listener: {rendered}"
    );

    // DoH3 is started before DoH, so the failed bind prevents the DoH listener
    // from existing at all: there is no endpoint left to advertise Alt-Svc.
    let doh_addr = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, doh_port));
    let connect = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::net::TcpStream::connect(doh_addr),
    )
    .await;
    assert!(
        matches!(connect, Ok(Err(_)) | Err(_)),
        "DoH must not be serving (or advertising Alt-Svc) after the DoH3 bind failure"
    );

    let _ = shutdown_tx.send(true);
    drop(occupied);
    let _ = std::fs::remove_dir_all(dir);
}

/// S1: a rebind that fails after the new generation partially bound its DNS
/// listeners must stop and drain those tasks before restoring the previous
/// generation. Otherwise the orphaned UDP/TCP tasks keep holding the attempted
/// DNS port that the operator was told was not applied.
#[tokio::test]
async fn test_partial_listener_start_cleans_up_before_revert() {
    let dir = std::env::temp_dir().join(format!(
        "sito_listener_partial_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));

    let mut initial = Config::default();
    initial.dns.bind = vec![std::net::Ipv4Addr::LOCALHOST.into()];
    initial.dns.dot_port = 0;
    initial.dns.doh_port = 0;
    initial.dns.doq_port = 0;
    initial.dns.doh3_port = 0;
    let mut initial_lease = sito_test_support::reserve_tcp_udp_port().expect("reserve DNS port");
    initial.dns.port = initial_lease.port();
    initial_lease.release_sockets();

    let pipeline = listener_test_pipeline(&initial, &dir).await;
    let rate_limiters = Arc::new(std::sync::Mutex::new(Vec::new()));
    let acceptors = ListenerAcceptors {
        dot: None,
        doh: None,
        doq: None,
        doh3: None,
        acme_challenges: AcmeChallengeAvailability::default(),
    };
    let mut manager =
        DnsListenerManager::start(&initial, pipeline.clone(), acceptors, rate_limiters.clone())
            .await
            .expect("the initial listener generation must start");

    // Hold the DoT port that the new generation will try to bind. UDP and TCP
    // for the new DNS port bind first, so the rebind fails only after leaving
    // a partially started generation behind.
    let occupied_dot = sito_test_support::reserve_port().expect("reserve the occupied DoT port");
    let mut attempted_lease =
        sito_test_support::reserve_tcp_udp_port().expect("reserve the attempted DNS port");
    let attempted_port = attempted_lease.port();
    attempted_lease.release_sockets();

    let mut rebind = initial.clone();
    rebind.dns.port = attempted_port;
    rebind.dns.dot_port = occupied_dot.port();
    let dot_acceptor = listener_test_acceptors(vec![b"dot".to_vec()], &dir.join("dot"));
    let rebind_acceptors = ListenerAcceptors {
        dot: Some(dot_acceptor),
        doh: None,
        doq: None,
        doh3: None,
        acme_challenges: AcmeChallengeAvailability::default(),
    };

    manager
        .restart(&rebind, pipeline, rebind_acceptors, rate_limiters)
        .await
        .expect_err("the occupied DoT port must fail the rebind");

    // The partially started generation must be fully drained before `restart`
    // returns: the attempted DNS port is immediately bindable again.
    let probe = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, attempted_port))
        .await
        .expect("the attempted DNS port must be free after the partial start is cleaned up");
    drop(probe);

    // The revert restored the previous generation, which is the only task set
    // left serving DNS.
    assert!(
        manager.is_running(),
        "the reverted listener generation must be running"
    );
    assert_eq!(manager.plan.port, initial.dns.port);

    manager.stop().await;
    drop(occupied_dot);
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(feature = "ha")]
#[test]
fn test_slave_acl_gate_requires_an_applied_bundle() {
    let tracker = sito_ha::SlaveStatusTracker::new("fresh".to_string(), 0, None);
    assert!(
        slave_acl_unprovisioned("slave", Some(&tracker)),
        "a fresh slave must not bind DNS before the first bundle"
    );
    assert!(
        !slave_acl_unprovisioned("master", Some(&tracker)),
        "the gate only applies to the slave role"
    );

    tracker
        .persist_watermark(1, 0, &"ab".repeat(32))
        .expect("persist watermark");
    assert!(
        !slave_acl_unprovisioned("slave", Some(&tracker)),
        "a restart/apply with a watermark serves the persisted ACL"
    );
}

#[cfg(feature = "ha")]
#[test]
fn test_acl_deny_effective_uses_typed_clients_table() {
    let mut config = sito_core::config::Config::default();
    assert!(!acl_deny_effective(&config));
    config.clients = Some(
        "default_policy = \"deny\"\n"
            .parse::<toml::Table>()
            .map(toml::Value::Table)
            .unwrap(),
    );
    assert!(acl_deny_effective(&config));
}

#[cfg(feature = "ha")]
#[test]
fn test_ha_dns_gate_waits_for_setup_and_applied_bundle() {
    let fresh = sito_ha::SlaveStatusTracker::new("fresh-gated".to_string(), 0, None);
    assert!(
        !dns_start_ready(true, true, Some(&fresh)),
        "a fresh slave must not serve DNS before the first applied bundle"
    );
    assert!(
        !dns_start_ready(false, true, Some(&fresh)),
        "a bundle alone must not bypass setup gating"
    );
    assert!(
        !dns_start_ready(true, true, None),
        "a missing tracker must fail closed"
    );

    // A rejected bundle or a failed watermark write leaves version 0 / no
    // watermark: the gate stays closed.
    let rejected = sito_ha::SlaveStatusTracker::new("rejected-gated".to_string(), 0, None);
    assert!(!dns_start_ready(true, true, Some(&rejected)));

    // A valid applied+watermarked bundle opens the gate.
    fresh
        .persist_watermark(1, 0, &"ab".repeat(32))
        .expect("watermark");
    assert!(
        dns_start_ready(true, true, Some(&fresh)),
        "setup complete plus a watermarked bundle may start listeners"
    );
    assert!(
        dns_start_ready(true, false, Some(&fresh)),
        "a non-gated slave is unaffected by the bundle gate"
    );
}
/// ADR-0010 Critical regression: enabling promotion on a master must not
/// restore/publish/mutate before the lease is acquired. With an unreachable
/// witness the daemon starts read-only, the API gate blocks mutations, and no
/// configuration version is published.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_promotion_enabled_master_starts_read_only_without_publishing() {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "sito_promotion_daemon_{}_{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let certs = sito_ha::generate_ha_certs(&dir.join("certs"), true, false).unwrap();
    let token_file = dir.join("witness.token");
    let mut token = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&token_file)
        .unwrap();
    token.write_all(b"test-token-0123456789abcdef").unwrap();
    drop(token);

    let config_path = dir.join("config.toml");
    let mut config = Config::default();
    config.server.role = "master".to_string();
    config.server.instance_name = "promotion-master".to_string();
    config.server.data_dir = dir.clone();
    config.ha = Some(
        toml::from_str(&format!(
            r#"
replication_port = 0

[promotion]
enabled = true
candidate = false
cluster_id = "home-dns"
node_id = "node-a"
lease_ttl_secs = 30
renew_interval_secs = 10
reconcile_window_secs = 10

[promotion.witness]
url = "https://127.0.0.1:1"
ca = "{}"
token_file = "{}"
"#,
            certs.ca_cert_path.display(),
            token_file.display()
        ))
        .unwrap(),
    );
    std::fs::write(&config_path, toml::to_string_pretty(&config).unwrap()).unwrap();

    let metrics = sito_stats::MetricsRegistry::new("2.0.0", "test");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let runtime = init_ha(&config, &config_path, &metrics, &shutdown_rx)
        .expect("promotion-enabled master must start read-only, not exit");
    runtime.start_master_promotion(
        Arc::new(arc_swap::ArcSwap::from_pointee(config.clone())),
        &shutdown_rx,
    );

    assert!(
        runtime.write_gate.blocked().is_some(),
        "an enabled master must be read-only until it acquires and publishes"
    );
    let coordinator = runtime.coordinator.clone().expect("coordinator");
    assert_eq!(
        coordinator.get_current_version(),
        0,
        "no configuration may be published before the lease"
    );
    assert!(
        coordinator.active_bundle.lock().unwrap().is_none(),
        "no active bundle may exist before the lease"
    );
    assert!(
        !dir.join("ha_state.toml").exists(),
        "no ha_state.toml may be written before the lease"
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

/// ADR-0010 daemon integration: with a reachable witness, an enabled master
/// acquires the lease, quiesces, reconciles and publishes; only then does the
/// API write gate open.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_promotion_enabled_master_acquires_and_publishes() {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "sito_promotion_daemon_ok_{}_{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let certs = sito_ha::generate_ha_certs(&dir.join("certs"), true, false).unwrap();
    let token_file = dir.join("witness.token");
    let mut token = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&token_file)
        .unwrap();
    token.write_all(b"test-token-0123456789abcdef").unwrap();
    drop(token);

    let witness = sito_ha::start_witness_server(
        sito_ha::WitnessConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            cluster_id: "home-dns".to_string(),
            cert: certs.master_cert_path.clone().unwrap(),
            key: certs.master_key_path.clone().unwrap(),
            token_file: token_file.clone(),
            state_dir: dir.join("witness-state"),
        },
        std::sync::Arc::new(sito_ha::SystemClock),
    )
    .await
    .expect("witness starts");
    let witness_addr = witness.local_addr();

    let config_path = dir.join("config.toml");
    let mut config = Config::default();
    config.server.role = "master".to_string();
    config.server.instance_name = "promotion-master".to_string();
    config.server.data_dir = dir.clone();
    config.ha = Some(
        toml::from_str(&format!(
            r#"
replication_port = 0

[promotion]
enabled = true
candidate = false
cluster_id = "home-dns"
node_id = "node-a"
lease_ttl_secs = 5
renew_interval_secs = 1
reconcile_window_secs = 1

[promotion.witness]
url = "https://{witness_addr}"
ca = "{}"
token_file = "{}"
"#,
            certs.ca_cert_path.display(),
            token_file.display()
        ))
        .unwrap(),
    );
    std::fs::write(&config_path, toml::to_string_pretty(&config).unwrap()).unwrap();

    let metrics = sito_stats::MetricsRegistry::new("2.0.0", "test");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let runtime = init_ha(&config, &config_path, &metrics, &shutdown_rx)
        .expect("promotion-enabled master starts");
    runtime.start_master_promotion(
        Arc::new(arc_swap::ArcSwap::from_pointee(config.clone())),
        &shutdown_rx,
    );
    let coordinator = runtime.coordinator.clone().expect("coordinator");
    assert!(runtime.write_gate.blocked().is_some());

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if coordinator.get_current_version() == 1 && runtime.write_gate.blocked().is_none() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "daemon did not acquire/publish before the deadline (version {}, gate {:?})",
            coordinator.get_current_version(),
            runtime.write_gate.blocked()
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(coordinator.get_current_version(), 1);
    assert_eq!(coordinator.get_current_term(), 1);
    assert!(runtime.write_gate.blocked().is_none());
    assert!(
        std::fs::read_to_string(dir.join("ha_state.toml"))
            .unwrap()
            .contains("\"publication_state\": \"published\"")
    );

    let _ = shutdown_tx.send(true);
    witness.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// ADR-0010 daemon integration: a durable fence marker makes the node refuse
/// to acquire/publish across a restart and keeps the write gate closed.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_promotion_fenced_master_restart_stays_read_only() {
    let dir = std::env::temp_dir().join(format!(
        "sito_promotion_fenced_{}_{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let certs = sito_ha::generate_ha_certs(&dir.join("certs"), true, false).unwrap();
    let token_file = dir.join("witness.token");
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut token = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&token_file)
            .unwrap();
        token.write_all(b"test-token-0123456789abcdef").unwrap();
    }
    let fence = serde_json::json!({
        "protocol_version": 2,
        "cluster_id": "home-dns",
        "node_id": "node-a",
        "fenced_term": 4,
        "reason": "lease_lost",
        "fenced_at_unix_ms": 1,
        "reconciled": false
    });
    std::fs::write(
        dir.join("ha_fence.json"),
        serde_json::to_vec_pretty(&fence).unwrap(),
    )
    .unwrap();

    let config_path = dir.join("config.toml");
    let mut config = Config::default();
    config.server.role = "master".to_string();
    config.server.data_dir = dir.clone();
    config.ha = Some(
        toml::from_str(&format!(
            r#"
replication_port = 0

[promotion]
enabled = true
candidate = false
cluster_id = "home-dns"
node_id = "node-a"

[promotion.witness]
url = "https://127.0.0.1:1"
ca = "{}"
token_file = "{}"
"#,
            certs.ca_cert_path.display(),
            token_file.display()
        ))
        .unwrap(),
    );
    std::fs::write(&config_path, toml::to_string_pretty(&config).unwrap()).unwrap();

    let metrics = sito_stats::MetricsRegistry::new("2.0.0", "test");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let runtime = init_ha(&config, &config_path, &metrics, &shutdown_rx)
        .expect("fenced master must stay read-only, not exit");
    runtime.start_master_promotion(
        Arc::new(arc_swap::ArcSwap::from_pointee(config.clone())),
        &shutdown_rx,
    );
    let coordinator = runtime.coordinator.clone().expect("coordinator");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if runtime.write_gate.blocked() == Some(("ha_promotion_fenced".to_string(), true)) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "fenced restart never reported the durable fence: {:?}",
            runtime.write_gate.blocked()
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(coordinator.get_current_version(), 0);
    assert!(runtime.write_gate.blocked().is_some());

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

/// C3b2b2 Critical 1: a promoted slave writes through the shared coordinator
/// slot, not the (still `None`) configured-master field, and the published
/// baseline used by the renewal loop advances.
#[cfg(feature = "ha")]
#[tokio::test]
async fn promoted_slave_api_publish_uses_the_shared_coordinator() {
    use chrono::Utc;
    use sito_ha::master::ActiveSlave;
    use sito_ha::{PromotionBookkeeping, PublicationBaseline};

    let dir = sito_api::test_support::temp_dir("sito_promoted_publish");
    let ctx = sito_api::test_support::mock_context(&dir).await;
    let mut config = (*ctx.config.load_full()).clone();
    config.server.role = "slave".to_string();
    ctx.config.store(Arc::new(config.clone()));
    std::fs::write(
        ctx.config_path.clone(),
        toml::to_string_pretty(&config).unwrap(),
    )
    .unwrap();

    let key = Arc::new(sito_ha::Ed25519SigningKey::generate().unwrap());
    let coordinator = sito_ha::MasterCoordinator::new(
        "promoted-master".to_string(),
        1,
        key,
        sito_stats::MetricsRegistry::new("2.0.0", "test"),
    )
    .with_state_path(dir.join("ha_state.toml"));
    coordinator.set_term(3);
    coordinator.set_promotion_bookkeeping(Some(PromotionBookkeeping::published(
        PublicationBaseline::new(1, &"ab".repeat(32)).unwrap(),
    )));
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    coordinator.slaves.lock().unwrap().insert(
        "slave-1".to_string(),
        ActiveSlave {
            instance: "slave-1".to_string(),
            remote_addr: "127.0.0.1:1000".parse().unwrap(),
            synced_version: 1,
            last_ping: std::time::Instant::now(),
            connected_at: Utc::now(),
            last_stats: None,
            sender: tx,
            capabilities: vec![],
            have_term: 1,
            have_version: 1,
            have_bundle_hash: Some("ab".repeat(32)),
            connection_id: 1,
        },
    );
    ctx.promoted_master_coordinator
        .lock()
        .unwrap()
        .replace(coordinator.clone());
    ctx.ha_write_gate.mark_effective_master();
    ctx.ha_write_gate.allow();

    let outcome = ctx
        .publish_bundle()
        .await
        .expect("promoted slave publish must reach the shared coordinator");
    assert_eq!(coordinator.get_current_version(), 2);
    assert!(matches!(
        outcome,
        sito_ha::PublishOutcome::Published { version: 2, .. }
    ));
    let push = rx.try_recv().expect("slave receives the pushed bundle");
    assert!(matches!(
        push,
        sito_ha::HaMessage::ConfigPush { version: 2, .. }
    ));
    let baseline = coordinator
        .promotion_bookkeeping()
        .expect("promotion bookkeeping");
    assert_eq!(
        baseline.published_version, 2,
        "the renewal baseline advances with the normal publish"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// C3b2b2 Critical 2: watcher/retry publishes are refused while the gate is
/// blocked, and a corrupt state file is never overwritten.
#[cfg(feature = "ha")]
#[tokio::test]
async fn watcher_and_retry_publish_are_refused_while_read_only() {
    let dir = sito_api::test_support::temp_dir("sito_publish_gate_refuse");
    let mut ctx = sito_api::test_support::mock_context(&dir).await;
    let mut config = (*ctx.config.load_full()).clone();
    config.server.role = "master".to_string();
    ctx.config.store(Arc::new(config.clone()));
    std::fs::write(
        ctx.config_path.clone(),
        toml::to_string_pretty(&config).unwrap(),
    )
    .unwrap();

    let state_path = dir.join("ha_state.toml");
    std::fs::write(&state_path, b"corrupt-state-must-not-be-overwritten").unwrap();
    let key = Arc::new(sito_ha::Ed25519SigningKey::generate().unwrap());
    let coordinator = sito_ha::MasterCoordinator::new(
        "master".to_string(),
        1,
        key,
        sito_stats::MetricsRegistry::new("2.0.0", "test"),
    )
    .with_state_path(state_path.clone());
    ctx.master_coordinator = Some(coordinator.clone());
    ctx.ha_write_gate.block("ha_promotion_quiescing");

    let error = ctx
        .publish_bundle()
        .await
        .expect_err("watcher publish must be refused while read-only");
    assert!(
        error.to_string().contains("ha_promotion_read_only"),
        "{error}"
    );
    let (retry_result, retry_delay) = ctx.publish_bundle_with_retry().await;
    assert!(retry_result.is_err());
    assert!(
        retry_delay.is_none(),
        "a blocked node must not schedule a background publish retry"
    );
    assert_eq!(coordinator.get_current_version(), 1);
    assert_eq!(
        std::fs::read(&state_path).unwrap(),
        b"corrupt-state-must-not-be-overwritten",
        "a read-only node must not rewrite/corrupt ha_state.toml"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// C3b2b2 Important 1: a fenced configured master stops accepting new slaves.
#[cfg(feature = "ha")]
#[tokio::test]
async fn fenced_configured_master_stops_its_listener() {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "sito_fenced_master_listener_{}_{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let certs = sito_ha::generate_ha_certs(&dir.join("certs"), true, false).unwrap();
    let token_file = dir.join("witness.token");
    let mut token = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&token_file)
        .unwrap();
    token.write_all(b"test-token-0123456789abcdef").unwrap();
    drop(token);
    let fence = serde_json::json!({
        "protocol_version": 2,
        "cluster_id": "home-dns",
        "node_id": "node-a",
        "fenced_term": 2,
        "reason": "lease_lost",
        "fenced_at_unix_ms": 1,
        "reconciled": false
    });
    std::fs::write(
        dir.join("ha_fence.json"),
        serde_json::to_vec_pretty(&fence).unwrap(),
    )
    .unwrap();

    let mut replication = sito_test_support::reserve_port().unwrap();
    let port = replication.port();
    replication.release_listener();
    let config_path = dir.join("config.toml");
    let mut config = Config::default();
    config.server.role = "master".to_string();
    config.server.data_dir = dir.clone();
    config.ha = Some(
        toml::from_str(&format!(
            r#"
replication_port = {port}
allow_insecure_ws = true
slave_token = "test-token"

[promotion]
enabled = true
candidate = false
cluster_id = "home-dns"
node_id = "node-a"

[promotion.witness]
url = "https://127.0.0.1:1"
ca = "{}"
token_file = "{}"
"#,
            certs.ca_cert_path.display(),
            token_file.display()
        ))
        .unwrap(),
    );
    std::fs::write(&config_path, toml::to_string_pretty(&config).unwrap()).unwrap();

    let metrics = sito_stats::MetricsRegistry::new("2.0.0", "test");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let runtime = init_ha(&config, &config_path, &metrics, &shutdown_rx)
        .expect("fenced master starts read-only");

    let addr = std::net::SocketAddr::new("127.0.0.1".parse().unwrap(), port);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut listener_was_up = false;
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            listener_was_up = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        listener_was_up,
        "precondition: the configured master listener must start before fencing"
    );

    runtime.start_master_promotion(
        Arc::new(arc_swap::ArcSwap::from_pointee(config.clone())),
        &shutdown_rx,
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if tokio::net::TcpStream::connect(addr).await.is_err() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a fenced configured master kept accepting new slave connections"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Test hooks for the HA push/applier tests: the lock ordering under test is
/// in `HaConfigApplier`, not in the listener/DNSSEC components, so the hooks
/// are deliberately inert.
#[cfg(feature = "ha")]
struct HaTestNoopHooks;

#[cfg(feature = "ha")]
impl sito_api::config_apply::ConfigApplyHooks for HaTestNoopHooks {
    fn prepare<'a>(
        &'a self,
        cfg: &'a Config,
        _clients: &'a sito_clients::ClientsConfig,
    ) -> sito_api::config_apply::PrepareFuture<'a> {
        Box::pin(async move {
            Ok(sito_api::config_apply::PreparedHooks {
                dnssec_policy: sito_runtime::DnssecPolicy::from_config(&cfg.dns.dnssec),
                commit: Box::new(()),
            })
        })
    }

    fn commit(
        &self,
        _prepared: sito_api::config_apply::PreparedHooks,
    ) -> sito_api::config_apply::ApplyFuture<'_> {
        Box::pin(async { Ok(()) })
    }
}

/// T11: the HA push merges the pushed bundle with the live node-local snapshot
/// while holding `apply_lock`, and persists under the same guard. A node-local
/// edit that starts during the merge must block instead of committing in the
/// window between the snapshot read and the persist; once it runs it applies on
/// top of the pushed configuration. Logging is node-local and excluded from the
/// shared digest, so a silently reverted edit would not even be flagged as
/// drift.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_ha_push_merge_holds_apply_lock_and_preserves_concurrent_local_edit() {
    use sito_api::config_apply::FilterApply;
    use sito_ha::SlaveConfigApplier as _;

    let dir = sito_api::test_support::temp_dir("sito_ha_push_apply_lock_race");
    let ctx = sito_api::test_support::mock_context(&dir).await;

    // Start from a known node-local log level and persist it.
    let mut seeded = (**ctx.config.load()).clone();
    seeded.server.log_level = "info".to_string();
    ctx.set_config(seeded.clone());
    tokio::fs::write(&ctx.config_path, toml::to_string_pretty(&seeded).unwrap())
        .await
        .unwrap();

    let applier = Arc::new(HaConfigApplier::new(ctx.clone(), Arc::new(HaTestNoopHooks)));
    applier.mark_listeners_ready();

    let (merge_entered_tx, merge_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

    // The production applier invokes this only after acquiring `apply_lock`,
    // with the live node-local snapshot. It pauses so the test can start a
    // concurrent local edit while the push "merge" is in flight.
    let merge: sito_ha::PushMerge<'_> = Box::new(move |live: &Config| {
        let live = live.clone();
        Box::pin(async move {
            let _ = merge_entered_tx.send(());
            release_rx.await.expect("test releases the merge");
            // Keep node-local fields from the live snapshot, take a shared
            // field from the "pushed" bundle, and persist exactly that.
            let mut config = live;
            config.upstream.servers = vec!["9.9.9.9".to_string()];
            let document = toml::to_string_pretty(&config).expect("serialize merged config");
            Ok(sito_ha::MergedPushConfig { config, document })
        })
    });

    let push_applier = applier.clone();
    let push = tokio::spawn(async move {
        push_applier
            .apply_and_persist(merge)
            .await
            .map(|applied| applied.document)
    });

    tokio::time::timeout(Duration::from_secs(5), merge_entered_rx)
        .await
        .expect("the push must enter its merge")
        .expect("merge signal");
    assert!(
        ctx.apply_lock.try_lock().is_err(),
        "the production applier must hold apply_lock while merging the push"
    );

    // Real node-local write path (same ordering as the config/UI handlers):
    // acquire the apply lock, re-read the current config, edit one node-local
    // field, then apply and persist under the already-held lock.
    let edit_ctx = ctx.clone();
    let mut edit = tokio::spawn(async move {
        let _guard = edit_ctx.lock_config_apply().await;
        let mut candidate = (**edit_ctx.config.load()).clone();
        candidate.server.log_level = "debug".to_string();
        sito_api::config_apply::apply_and_persist_config_locked(
            &edit_ctx,
            &candidate,
            FilterApply::Sync,
            None,
        )
        .await
        .map(|_| ())
        .map_err(|e| e.detail)
    });

    // While the push merge holds the lock the local edit must not commit.
    tokio::select! {
        result = &mut edit => panic!(
            "node-local edit committed during the push merge instead of blocking on apply_lock: {result:?}"
        ),
        () = tokio::time::sleep(Duration::from_millis(250)) => {}
    }

    release_tx.send(()).expect("release the push merge");
    let document = push.await.expect("push task").expect("push must apply");
    assert!(
        document.contains("log_level = \"info\""),
        "the push merge must use the live node-local snapshot: {document}"
    );
    edit.await
        .expect("edit task")
        .expect("local edit must apply");

    // Both writes survive: the shared field from the push and the node-local
    // edit applied after it, instead of the push silently reverting the edit.
    let persisted =
        Config::from_toml_str(&tokio::fs::read_to_string(&ctx.config_path).await.unwrap())
            .expect("persisted config parses");
    assert_eq!(persisted.upstream.servers, vec!["9.9.9.9".to_string()]);
    assert_eq!(
        persisted.server.log_level, "debug",
        "the concurrent node-local edit must survive the push"
    );
    assert_eq!(ctx.config.load().server.log_level, "debug");
    assert_eq!(
        ctx.config.load().upstream.servers,
        vec!["9.9.9.9".to_string()]
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

/// T11: a stale node-local snapshot read taken *before* `apply_lock` must not
/// win over a local edit committed under the lock. The test holds the lock,
/// starts the push (a buggy pre-lock read captures `info` and then blocks),
/// commits a real node-local edit directly under the held guard, releases, and
/// requires the push's persisted result to keep the edit.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_ha_push_does_not_use_a_snapshot_read_before_apply_lock() {
    use sito_api::config_apply::FilterApply;
    use sito_ha::SlaveConfigApplier as _;

    let dir = sito_api::test_support::temp_dir("sito_ha_push_stale_snapshot");
    let ctx = sito_api::test_support::mock_context(&dir).await;
    let mut seeded = (**ctx.config.load()).clone();
    seeded.server.log_level = "info".to_string();
    ctx.set_config(seeded.clone());
    tokio::fs::write(&ctx.config_path, toml::to_string_pretty(&seeded).unwrap())
        .await
        .unwrap();

    let applier = Arc::new(HaConfigApplier::new(ctx.clone(), Arc::new(HaTestNoopHooks)));
    applier.mark_listeners_ready();

    // The push merge keeps node-local fields from whatever snapshot it is
    // given and takes the shared upstream list from the pushed bundle.
    let merge: sito_ha::PushMerge<'_> = Box::new(move |live: &Config| {
        let config = live.clone();
        Box::pin(async move {
            let mut config = config;
            config.upstream.servers = vec!["9.9.9.9".to_string()];
            let document = toml::to_string_pretty(&config).expect("serialize merged config");
            Ok(sito_ha::MergedPushConfig { config, document })
        })
    });

    // Hold the same lock every node-local write uses. A correct applier blocks
    // here before reading the live snapshot; a stale pre-lock read happens now.
    let guard = ctx.lock_config_apply().await;
    let push_applier = applier.clone();
    let push = tokio::spawn(async move {
        push_applier
            .apply_and_persist(merge)
            .await
            .map(|applied| applied.document)
    });
    // Give the spawned task time to run up to its lock acquisition (or, under
    // the stale-read mutation, to capture the pre-edit snapshot and block).
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Commit the node-local edit directly under the held guard, exactly as the
    // config/UI handlers do after acquiring apply_lock.
    let mut candidate = (**ctx.config.load()).clone();
    candidate.server.log_level = "debug".to_string();
    sito_api::config_apply::apply_and_persist_config_locked(
        &ctx,
        &candidate,
        FilterApply::Sync,
        None,
    )
    .await
    .expect("local edit applies under the held guard");
    drop(guard);

    let document = push.await.expect("push task").expect("push must apply");
    assert!(
        document.contains("log_level = \"debug\""),
        "the push must merge the post-edit snapshot, not a pre-lock read: {document}"
    );
    let persisted =
        Config::from_toml_str(&tokio::fs::read_to_string(&ctx.config_path).await.unwrap())
            .expect("persisted config parses");
    assert_eq!(persisted.upstream.servers, vec!["9.9.9.9".to_string()]);
    assert_eq!(
        persisted.server.log_level, "debug",
        "a pre-lock snapshot read must not overwrite the concurrent local edit"
    );
    assert_eq!(ctx.config.load().server.log_level, "debug");
    assert_eq!(
        ctx.config.load().upstream.servers,
        vec!["9.9.9.9".to_string()]
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

/// S5: the production applier exposes a restore path that puts both the live
/// configuration and `config.toml` back to the state captured before a push.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_ha_applier_restore_previous_config_and_document() {
    use sito_ha::SlaveConfigApplier as _;

    let dir = sito_api::test_support::temp_dir("sito_ha_restore_previous");
    let ctx = sito_api::test_support::mock_context(&dir).await;

    let mut previous = (**ctx.config.load()).clone();
    previous.upstream.servers = vec!["8.8.8.8".to_string()];
    previous.filtering.custom_rules = vec!["||previous-rule.example^".to_string()];
    ctx.set_config(previous.clone());
    let previous_document = toml::to_string_pretty(&previous).unwrap();
    tokio::fs::write(&ctx.config_path, &previous_document)
        .await
        .unwrap();

    let applier = HaConfigApplier::new(ctx.clone(), Arc::new(HaTestNoopHooks));
    applier.mark_listeners_ready();

    let merge: sito_ha::PushMerge<'_> = Box::new(|live: &Config| {
        let mut config = live.clone();
        config.upstream.servers = vec!["9.9.9.9".to_string()];
        Box::pin(async move {
            let document = toml::to_string_pretty(&config).expect("serialize merged config");
            Ok(sito_ha::MergedPushConfig { config, document })
        })
    });

    let applied = applier
        .apply_and_persist(merge)
        .await
        .expect("the push must apply");
    assert_eq!(
        ctx.config.load().upstream.servers,
        vec!["9.9.9.9".to_string()]
    );

    applier
        .restore_previous(applied)
        .await
        .expect("the previous configuration and document must be restored");

    assert_eq!(
        ctx.config.load().upstream.servers,
        vec!["8.8.8.8".to_string()],
        "the live configuration must be restored"
    );
    assert_eq!(
        tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
        previous_document,
        "the exact previous document must be restored"
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

/// S5: a restore that cannot read the previous document must not delete it and
/// must publish a stable `ha_watermark_diverged` listener readiness reason.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_ha_applier_restore_failure_marks_ha_watermark_diverged() {
    use sito_ha::SlaveConfigApplier as _;

    let dir = sito_api::test_support::temp_dir("sito_ha_restore_diverged");
    let ctx = sito_api::test_support::mock_context(&dir).await;
    let mut previous = (**ctx.config.load()).clone();
    previous.upstream.servers = vec!["8.8.8.8".to_string()];
    let previous_document = toml::to_string_pretty(&previous).unwrap();
    ctx.set_config(previous.clone());
    tokio::fs::write(&ctx.config_path, &previous_document)
        .await
        .unwrap();

    let applier = HaConfigApplier::new(ctx.clone(), Arc::new(HaTestNoopHooks));
    applier.mark_listeners_ready();

    let error = applier
        .restore_previous(sito_ha::AppliedPush {
            config: previous.clone(),
            document: previous_document.clone(),
            previous: sito_ha::PreviousPushState {
                config: previous,
                document: sito_ha::PreviousPushDocument::Unreadable(
                    "permission denied while reading config.toml".to_string(),
                ),
            },
        })
        .await
        .expect_err("an unreadable previous document must fail the restore");
    assert!(
        error.contains("could not be read"),
        "the restore error must explain the unreadable document: {error}"
    );

    let listeners = ctx.readiness.listeners();
    assert!(!listeners.ready, "the node must not claim readiness");
    assert_eq!(listeners.code, Some("ha_watermark_diverged"));
    assert_eq!(
        tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
        previous_document,
        "an unreadable previous document must never be deleted or overwritten by a failed restore"
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

/// S5 containment: a node-local edit that lands between the push apply and the
/// watermark failure must survive. The applier detects that the live state and
/// file no longer equal the applied push, refuses the rollback, and reports
/// `ha_watermark_diverged`.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_ha_applier_refuses_restore_over_local_edit() {
    use sito_ha::SlaveConfigApplier as _;

    let dir = sito_api::test_support::temp_dir("sito_ha_restore_local_edit");
    let ctx = sito_api::test_support::mock_context(&dir).await;

    let mut previous = (**ctx.config.load()).clone();
    previous.upstream.servers = vec!["8.8.8.8".to_string()];
    previous.filtering.enabled = true;
    previous.filtering.custom_rules = vec!["||previous-rule.example^".to_string()];
    ctx.set_config(previous.clone());
    tokio::fs::write(&ctx.config_path, toml::to_string_pretty(&previous).unwrap())
        .await
        .unwrap();

    let applier = HaConfigApplier::new(ctx.clone(), Arc::new(HaTestNoopHooks));
    applier.mark_listeners_ready();

    let merge: sito_ha::PushMerge<'_> = Box::new(|live: &Config| {
        let mut config = live.clone();
        config.upstream.servers = vec!["9.9.9.9".to_string()];
        Box::pin(async move {
            let document = toml::to_string_pretty(&config).expect("serialize merged config");
            Ok(sito_ha::MergedPushConfig { config, document })
        })
    });
    let applied = applier
        .apply_and_persist(merge)
        .await
        .expect("the push must apply");

    // A node-local write commits in the window between `apply_and_persist`
    // returning (lock released) and the watermark failure trigger.
    let mut edited = (**ctx.config.load()).clone();
    edited.server.log_level = "debug".to_string();
    {
        let _guard = ctx.lock_config_apply().await;
        sito_api::config_apply::apply_and_persist_config_locked(
            &ctx,
            &edited,
            sito_api::config_apply::FilterApply::Sync,
            None,
        )
        .await
        .expect("the local edit must apply");
    }

    let error = applier
        .restore_previous(applied)
        .await
        .expect_err("a restore over a newer local edit must be refused");
    assert!(
        error.contains("changed") && error.contains("refusing"),
        "the refusal must explain the preserved newer state: {error}"
    );

    let live = ctx.config.load();
    assert_eq!(
        live.server.log_level, "debug",
        "the local edit must survive"
    );
    assert_eq!(
        live.upstream.servers,
        vec!["9.9.9.9".to_string()],
        "the older pushed configuration must not be overwritten back to the previous bundle"
    );
    let persisted =
        Config::from_toml_str(&tokio::fs::read_to_string(&ctx.config_path).await.unwrap())
            .expect("persisted config parses");
    assert_eq!(persisted.server.log_level, "debug");
    assert_eq!(persisted.upstream.servers, vec!["9.9.9.9".to_string()]);

    let listeners = ctx.readiness.listeners();
    assert!(!listeners.ready);
    assert_eq!(listeners.code, Some("ha_watermark_diverged"));

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

/// S5: a slave with no previous `config.toml` restores the previous live
/// configuration and removes the document the unacknowledged push created.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_ha_watermark_failure_restores_missing_previous_document() {
    let dir = sito_api::test_support::temp_dir("sito_ha_restore_missing_document");
    let ctx = sito_api::test_support::mock_context(&dir).await;
    assert!(
        !ctx.config_path.exists(),
        "the test needs a slave that has never written config.toml"
    );
    let previous_config = (**ctx.config.load()).clone();

    let watermark_dir = dir.join("watermarks");
    tokio::fs::create_dir_all(&watermark_dir).await.unwrap();
    let tracker = sito_ha::SlaveStatusTracker::new("missing-doc-fold".to_string(), 0, None)
        .with_watermark_path(watermark_dir.join("ha_watermark.toml"))
        .unwrap();

    let applier = Arc::new(HaConfigApplier::new(ctx.clone(), Arc::new(HaTestNoopHooks)));
    applier.mark_listeners_ready();
    let handles = sito_ha::SlaveAppHandles {
        runtime: ctx.runtime.clone(),
        filter: ctx.filter.clone(),
        metrics: ctx.metrics.clone(),
        // The merge path must not read a node-local file that does not exist;
        // the applier itself still uses `ctx.config_path` for apply/persist.
        config_path: None,
        applier,
    };

    // Sabotage only the watermark path so the apply persists and then fails
    // before the ACK.
    tokio::fs::remove_dir_all(&watermark_dir).await.unwrap();
    tokio::fs::write(&watermark_dir, b"not-a-directory")
        .await
        .unwrap();

    let signing_key = sito_ha::Ed25519SigningKey::generate().unwrap();
    let bundle = sito_ha::ConfigBundle {
        config_digest: String::new(),
        signing_key_fingerprint: String::new(),
        protocol_version: sito_ha::PROTOCOL_VERSION,
        version: 7,
        term: 0,
        timestamp: 1,
        config_toml:
            "config_version = 2\n[server]\nrole = \"slave\"\n[upstream]\nservers = [\"9.9.9.9\"]\n"
                .to_string(),
        custom_rules: vec![],
        rewrites: None,
        clients: None,
        lists: vec![],
    };
    let push = sito_ha::build_and_sign_push(&bundle, &signing_key).unwrap();
    let error = sito_ha::apply_config_push(&push, &tracker, &handles, &signing_key.public_key())
        .await
        .expect_err("the watermark write must fail");
    assert!(matches!(error, sito_ha::HaError::Rollback(_)));
    assert_eq!(tracker.get_version(), 0);
    assert_eq!(
        ctx.config.load().upstream.servers,
        previous_config.upstream.servers,
        "the previous live configuration must be re-applied"
    );
    assert!(
        !ctx.config_path.exists(),
        "restoring a missing previous document must remove the pushed file"
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

/// S5 residual (accepted best-effort): the filter engine deliberately refuses
/// `filtering.enabled = true` with zero sources once rules are loaded. A
/// rollback to such a previous config is refused and reported as divergence;
/// the pushed rules are not silently replaced with an empty snapshot.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_ha_restore_zero_source_previous_config_reports_divergence() {
    use sito_ha::SlaveConfigApplier as _;

    let dir = sito_api::test_support::temp_dir("sito_ha_restore_zero_sources");
    let ctx = sito_api::test_support::mock_context(&dir).await;

    let mut previous = (**ctx.config.load()).clone();
    previous.upstream.servers = vec!["8.8.8.8".to_string()];
    previous.filtering.enabled = true;
    previous.filtering.custom_rules.clear();
    ctx.set_config(previous.clone());
    tokio::fs::write(&ctx.config_path, toml::to_string_pretty(&previous).unwrap())
        .await
        .unwrap();

    let applier = HaConfigApplier::new(ctx.clone(), Arc::new(HaTestNoopHooks));
    applier.mark_listeners_ready();

    let merge: sito_ha::PushMerge<'_> = Box::new(|live: &Config| {
        let mut config = live.clone();
        config.upstream.servers = vec!["9.9.9.9".to_string()];
        config.filtering.custom_rules = vec!["||pushed-rule.example^".to_string()];
        Box::pin(async move {
            let document = toml::to_string_pretty(&config).expect("serialize merged config");
            Ok(sito_ha::MergedPushConfig { config, document })
        })
    });
    let applied = applier
        .apply_and_persist(merge)
        .await
        .expect("the push with a rule must apply");

    let error = applier
        .restore_previous(applied)
        .await
        .expect_err("the filter engine refuses a zero-source reload");
    assert!(
        !error.is_empty(),
        "the refusal must carry the filter reason: {error}"
    );

    let live = ctx.config.load();
    assert_eq!(
        live.filtering.custom_rules,
        vec!["||pushed-rule.example^".to_string()],
        "the residual must not force an empty filter snapshot"
    );
    assert_eq!(live.upstream.servers, vec!["9.9.9.9".to_string()]);
    let listeners = ctx.readiness.listeners();
    assert!(!listeners.ready);
    assert_eq!(listeners.code, Some("ha_watermark_diverged"));

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

/// Sends one real UDP DNS query to `127.0.0.1:port` and returns the first A
/// answer, or `None` when nothing answers within the timeout (the fail-closed
/// observation when no listener is bound).
#[cfg(feature = "ha")]
async fn r16_udp_query_answer(port: u16, qname: &str) -> Option<String> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    use std::str::FromStr;

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.ok()?;
    let mut query = Message::new(0x5231, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(Query::query(Name::from_str(qname).ok()?, RecordType::A));
    socket
        .send_to(&query.to_vec().ok()?, ("127.0.0.1", port))
        .await
        .ok()?;
    let mut buf = [0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_millis(400), socket.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let response = Message::from_vec(&buf[..len]).ok()?;
    response
        .answers
        .iter()
        .find_map(|record| match &record.data {
            RData::A(a) => Some(a.0.to_string()),
            _ => None,
        })
}

/// R-16: the HA DNS gate is exercised over a real `DnsListenerManager` and a
/// real UDP socket. A fresh/ACL-unprovisioned slave (setup pending or setup
/// complete without an applied bundle) binds no listener and answers nothing;
/// after the first durable bundle watermark the gate opens and a local rewrite
/// answers over the socket; a restart restored from the watermark gate-opens
/// without a new push.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_r16_ha_dns_gate_over_real_listener_socket() {
    use std::net::Ipv4Addr;

    let dir = std::env::temp_dir().join(format!(
        "sito_r16_socket_{}_{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut port_reservation = sito_test_support::reserve_tcp_udp_port().unwrap();
    let mut config = Config::default();
    config.dns.bind = vec![Ipv4Addr::LOCALHOST.into()];
    config.dns.port = port_reservation.port();
    // Let the real listeners bind a port that no other test can steal; the
    // reservation keeps it out of the pool until this lease is dropped.
    port_reservation.release_sockets();
    config.dns.dot_port = 0;
    config.dns.doh_port = 0;
    config.dns.doq_port = 0;
    config.dns.doh3_port = 0;
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;

    let pipeline = listener_test_pipeline_with_rewrites(
        &config,
        &dir,
        sito_rewrites::RewriteTable::new(sito_rewrites::RewritesConfig {
            auto_ptr: false,
            ttl: 60,
            entries: vec![sito_rewrites::RewriteEntryConfig {
                domain: "printer.lan".to_string(),
                r#type: "A".to_string(),
                answer: "192.0.2.77".to_string(),
                exception_clients: Vec::new(),
            }],
        }),
    )
    .await;

    let acceptors = ListenerAcceptors {
        dot: None,
        doh: None,
        doq: None,
        doh3: None,
        acme_challenges: AcmeChallengeAvailability::default(),
    };
    let rate_limiters: Arc<Mutex<Vec<Arc<sito_transport::RateLimiter>>>> =
        Arc::new(Mutex::new(Vec::new()));

    let watermark_path = dir.join("ha_watermark.toml");
    let tracker = sito_ha::SlaveStatusTracker::new("r16-socket".to_string(), 0, None)
        .with_watermark_path(watermark_path.clone())
        .unwrap();
    tracker.mark_acl_unprovisioned();

    // Setup pending, no bundle: the real startup predicate keeps listeners
    // unbound. Setup alone is also insufficient for a slave without a bundle.
    assert!(!dns_start_ready(false, true, Some(&tracker)));
    assert!(
        !dns_start_ready(true, true, Some(&tracker)),
        "setup completion alone must not open the HA DNS gate"
    );
    assert!(
        r16_udp_query_answer(config.dns.port, "printer.lan.")
            .await
            .is_none(),
        "an unprovisioned slave must not answer DNS before the first bundle"
    );

    // First valid bundle applied durably: the watermark opens the gate.
    tracker.persist_watermark(1, 0, &"ab".repeat(32)).unwrap();
    tracker.mark_synced(1);
    tracker.signal_dns_ready();
    assert!(dns_start_ready(true, true, Some(&tracker)));
    assert!(
        watermark_path.exists(),
        "the gate must only open after a durable watermark"
    );

    let mut manager = DnsListenerManager::start(
        &config,
        pipeline.clone(),
        acceptors.clone(),
        rate_limiters.clone(),
    )
    .await
    .expect("the real listener must bind once the gate is open");
    assert_eq!(
        r16_udp_query_answer(config.dns.port, "printer.lan.")
            .await
            .expect("an open gate must answer the local rewrite over UDP"),
        "192.0.2.77"
    );
    manager.stop().await;

    // Restart with the watermark: a fresh tracker restores the applied bundle
    // from disk and the gate opens without a new push.
    let restarted = sito_ha::SlaveStatusTracker::new("r16-socket".to_string(), 0, None)
        .with_watermark_path(watermark_path)
        .unwrap();
    assert!(restarted.has_applied_bundle());
    assert!(
        dns_start_ready(true, true, Some(&restarted)),
        "a restart restored from the watermark must serve DNS"
    );
    let mut manager = DnsListenerManager::start(&config, pipeline, acceptors, rate_limiters)
        .await
        .expect("the restarted listener must bind");
    assert_eq!(
        r16_udp_query_answer(config.dns.port, "printer.lan.")
            .await
            .expect("the restarted gate must answer"),
        "192.0.2.77"
    );
    manager.stop().await;

    let _ = std::fs::remove_dir_all(&dir);
}

/// R-16: a rejected (invalid ACL) first bundle must not open the DNS gate. The
/// real `apply_config_push` path is used against the production
/// `HaConfigApplier`; duplicate canonical ACL prefixes are rejected while the
/// merged document is validated, so nothing is applied/persisted, no watermark
/// is written and the startup gate stays closed. A valid bundle is then applied
/// as a positive control: it succeeds and opens the gate, proving the rejection
/// above is the ACL error and not an unrelated harness failure.
#[cfg(feature = "ha")]
#[tokio::test]
async fn test_r16_invalid_acl_bundle_keeps_dns_gate_closed() {
    let dir = sito_api::test_support::temp_dir("sito_r16_invalid_acl");
    let ctx = sito_api::test_support::mock_context(&dir).await;

    // A real node-local document and live configuration must exist: the push
    // merge reads/validates it before the ACL-typed document is accepted.
    let live_doc = "config_version = 2\n[server]\nrole = \"slave\"\n[filtering]\nenabled = false\n";
    ctx.set_config(Config::from_toml_str(live_doc).expect("node-local config"));
    tokio::fs::write(&ctx.config_path, live_doc)
        .await
        .expect("write node-local config");

    let applier = Arc::new(HaConfigApplier::new(ctx.clone(), Arc::new(HaTestNoopHooks)));
    applier.mark_listeners_ready();
    let handles = sito_ha::SlaveAppHandles {
        runtime: ctx.runtime.clone(),
        filter: ctx.filter.clone(),
        metrics: ctx.metrics.clone(),
        config_path: Some(ctx.config_path.clone()),
        applier,
    };
    let watermark_path = dir.join("ha_watermark.toml");
    let tracker = sito_ha::SlaveStatusTracker::new("r16-acl".to_string(), 0, None)
        .with_watermark_path(watermark_path.clone())
        .expect("tracker");

    let pushed_doc =
        "config_version = 2\n[server]\nrole = \"slave\"\n[filtering]\nenabled = false\n";
    let signing_key = sito_ha::Ed25519SigningKey::generate().unwrap();

    // Duplicate canonical prefixes are an ACL configuration error.
    let invalid = sito_ha::ConfigBundle {
        version: 1,
        timestamp: 1,
        config_toml: pushed_doc.to_string(),
        clients: Some(
            toml::from_str(
                "default_policy = \"deny\"\n[acl]\nallow = [\"198.51.100.0/24\", \"198.51.100.0/24\"]\n",
            )
            .unwrap(),
        ),
        ..Default::default()
    };
    let push = sito_ha::build_and_sign_push(&invalid, &signing_key).unwrap();
    let error = sito_ha::apply_config_push(&push, &tracker, &handles, &signing_key.public_key())
        .await
        .expect_err("an invalid ACL bundle must be rejected");
    assert!(
        error.to_string().contains("duplicate canonical prefix"),
        "the rejection must be the ACL validation error, not a harness/IO error: {error}"
    );
    assert_eq!(tracker.get_version(), 0);
    assert!(
        tracker.get_watermark().is_none(),
        "a rejected bundle must not record a watermark"
    );
    assert!(
        !watermark_path.exists(),
        "a rejected bundle must not write a durable watermark"
    );
    assert!(
        !tracker.has_applied_bundle(),
        "a rejected bundle must not create an applied bundle"
    );
    assert!(
        !dns_start_ready(true, true, Some(&tracker)),
        "the DNS gate must stay closed after a rejected ACL bundle"
    );

    // Positive control: the same harness applies a valid ACL bundle and opens
    // the gate. If the ACL check were bypassed, the invalid bundle above would
    // reach this path instead of being rejected.
    let valid = sito_ha::ConfigBundle {
        version: 2,
        timestamp: 2,
        config_toml: pushed_doc.to_string(),
        clients: Some(
            toml::from_str("default_policy = \"deny\"\n[acl]\nallow = [\"198.51.100.0/24\"]\n")
                .unwrap(),
        ),
        ..Default::default()
    };
    let push = sito_ha::build_and_sign_push(&valid, &signing_key).unwrap();
    sito_ha::apply_config_push(&push, &tracker, &handles, &signing_key.public_key())
        .await
        .expect("a valid ACL bundle must apply");
    assert!(
        watermark_path.exists(),
        "the valid bundle must write the durable watermark"
    );
    assert!(tracker.has_applied_bundle());
    assert!(
        dns_start_ready(true, true, Some(&tracker)),
        "a valid applied bundle must open the DNS gate"
    );

    let _ = tokio::fs::remove_dir_all(&dir).await;
}
