//! `sito`
//!
//! Fast, memory-efficient, filtering DNS resolver server and CLI.

pub mod cli;
pub mod config_auto_migrate;
pub mod container_entrypoint;
mod db_anonymize;
mod db_maintenance;
mod db_startup;
pub mod logging;
pub mod pipeline;
pub mod server;
pub mod service_lock;

pub use cli::{Cli, Commands, run_check_config};
pub use pipeline::DnsPipeline;
pub use server::{run_server_full, run_server_with_shutdown};

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use sito_cache::DnsCache;
    use sito_clients::{
        ClientEntryConfig, ClientRegistry, ClientsConfig, ParentalRegistry, ServiceRegistry,
    };
    use sito_core::client::ClientContext;
    use sito_core::config::Config;
    use sito_filter::HostsFilterEngine;
    use sito_proto::rdata::A;
    use sito_rewrites::{RewriteTable, RewritesConfig};
    use sito_transport::QueryHandler;
    use sito_upstream::{BootstrapResolver, UpstreamManager};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    #[test]
    fn test_check_config_validation() {
        let temp_dir = std::env::temp_dir().join(format!("sito_check_cfg_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let valid_path = temp_dir.join("valid.toml");
        std::fs::write(
            &valid_path,
            "config_version = 2\n[server]\nrole = \"master\"\n",
        )
        .unwrap();
        assert!(run_check_config(&valid_path).is_ok());

        let invalid_path = temp_dir.join("invalid.toml");
        std::fs::write(
            &invalid_path,
            "config_version = 2\n[server]\nrole = \"unsupported_role\"\n",
        )
        .unwrap();
        assert!(run_check_config(&invalid_path).is_err());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// `check-config` must reject a rewrite entry that config/API validation
    /// would reject instead of silently dropping it from the table.
    #[test]
    fn test_check_config_rejects_invalid_rewrite_entry() {
        let temp_dir = std::env::temp_dir().join(format!(
            "sito_check_cfg_rewrites_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let bad_path = temp_dir.join("bad_rewrite.toml");
        std::fs::write(
            &bad_path,
            "config_version = 2\n[server]\nrole = \"master\"\n[rewrites]\nentries = [{ domain = \"bad..name\", type = \"A\", answer = \"192.168.1.1\" }]\n",
        )
        .unwrap();
        let err = run_check_config(&bad_path).expect_err("check-config must reject a bad rewrite");
        let message = err.to_string();
        assert!(
            message.contains("[rewrites]") && message.contains("entry 0"),
            "the error must name the section and entry: {message}"
        );

        let valid_path = temp_dir.join("valid_rewrite.toml");
        std::fs::write(
            &valid_path,
            "config_version = 2\n[server]\nrole = \"master\"\n[rewrites]\nentries = [{ domain = \"*.home.arpa\", type = \"A\", answer = \"192.168.1.1\", exception_clients = [\"10.0.0.0/8\"] }]\n",
        )
        .unwrap();
        run_check_config(&valid_path).expect("a valid rewrite entry must pass check-config");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A binary built without the `ha` feature must fail `check-config` for a
    /// document that configures HA. The dependency crate already rejects it;
    /// this pins the end-to-end CLI path operators and packaging scripts use.
    #[cfg(not(feature = "ha"))]
    #[test]
    fn test_check_config_rejects_ha_without_feature() {
        let temp_dir = std::env::temp_dir().join(format!(
            "sito_check_cfg_no_ha_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let ha_path = temp_dir.join("ha.toml");
        std::fs::write(
            &ha_path,
            "config_version = 2\n[server]\nrole = \"master\"\n[ha]\nreplication_port = 8953\n",
        )
        .unwrap();
        let err = run_check_config(&ha_path).expect_err("a no-HA build must reject [ha]");
        let message = err.to_string();
        assert!(
            message.contains("[ha]"),
            "the error must name the rejected section: {message}"
        );
        assert!(
            message.contains("--features ha"),
            "the error must tell the operator how to enable HA: {message}"
        );

        let slave_path = temp_dir.join("slave.toml");
        std::fs::write(
            &slave_path,
            "config_version = 2\n[server]\nrole = \"slave\"\n",
        )
        .unwrap();
        let err =
            run_check_config(&slave_path).expect_err("a no-HA build must reject role = slave");
        let message = err.to_string();
        assert!(
            message.contains("server.role") && message.contains("slave"),
            "the error must name the rejected field and value: {message}"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// The same HA document must stay valid when the binary includes the
    /// feature: `check-config` behaviour with HA on is unchanged.
    #[cfg(feature = "ha")]
    #[test]
    fn test_check_config_accepts_ha_with_feature() {
        let temp_dir = std::env::temp_dir().join(format!(
            "sito_check_cfg_ha_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let ha_path = temp_dir.join("ha.toml");
        std::fs::write(
            &ha_path,
            "config_version = 2\n[server]\nrole = \"master\"\n[ha]\nreplication_port = 8953\nallow_insecure_ws = true\nslave_token = \"secret\"\n",
        )
        .unwrap();
        run_check_config(&ha_path).expect("an HA-enabled build must accept a valid [ha] section");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_pipeline_blocking_caching_and_upstream() {
        let temp_dir = std::env::temp_dir().join(format!("sito_pipe_test_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        // 1. Start mock upstream UDP server
        let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
                if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                    let mut resp =
                        Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.queries = query.queries.clone();
                    if let Some(q) = query.queries.first() {
                        let record = Record::from_rdata(
                            q.name().clone(),
                            300,
                            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                        );
                        resp.answers.push(record);
                    }
                    let encoded = sito_proto::encode_message(&resp).unwrap();
                    let _ = mock_socket.send_to(&encoded, src).await;
                }
            }
        });

        // 2. Setup config
        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        config.upstream.servers = vec![mock_addr.to_string()];
        // This test exercises blocking/cache/upstream, not DNSSEC.
        config.dns.dnssec.validate = false;
        config.filtering.custom_rules = vec!["0.0.0.0 ads.example.com".to_string()];

        let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(500));
        let upstream = Arc::new(
            UpstreamManager::from_config(&config.upstream, &bootstrap)
                .await
                .unwrap(),
        );
        let cache = Arc::new(DnsCache::new(config.dns.cache.clone()));
        let filter = Arc::new(
            HostsFilterEngine::init(config.filtering.clone(), config.server.data_dir.clone()).await,
        );
        let in_flight = Arc::new(AtomicUsize::new(0));
        let dnssec = Arc::new(sito_dnssec::DnssecValidator::from_config(
            &config.dns.dnssec,
        ));

        let clients = Arc::new(ClientRegistry::new(ClientsConfig::default()));
        let parental =
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load"));
        let services =
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load"));
        let rewrites = Arc::new(RewriteTable::new(RewritesConfig::default()));

        let stats_db = sito_stats::StatsDb::in_memory().await.unwrap();
        let querylog_writer = sito_stats::QueryLogWriter::spawn(stats_db.clone(), 100);
        let metrics = sito_stats::MetricsRegistry::new("1.2.1", "test");

        let pipeline = DnsPipeline::new(
            Arc::new(arc_swap::ArcSwap::new(Arc::new(config.clone()))),
            filter,
            cache.clone(),
            upstream,
            dnssec,
            Arc::new(arc_swap::ArcSwap::new(clients.clone())),
            parental,
            services,
            Arc::new(arc_swap::ArcSwap::new(rewrites.clone())),
            in_flight,
        )
        .with_stats(querylog_writer.sender(), metrics);

        let client = ClientContext::new("127.0.0.1".parse().unwrap());

        // 3. Test blocked domain query (A record)
        let mut query_blocked = Message::new(101, MessageType::Query, OpCode::Query);
        query_blocked.queries.push(Query::query(
            Name::from_str("ads.example.com.").unwrap(),
            RecordType::A,
        ));

        let resp_blocked = pipeline
            .handle(query_blocked, client.clone())
            .await
            .unwrap();
        assert_eq!(resp_blocked.metadata.id, 101);
        assert_eq!(resp_blocked.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp_blocked.answers.len(), 1);
        assert_eq!(
            resp_blocked.answers[0].data,
            RData::A(A(Ipv4Addr::UNSPECIFIED))
        );

        // 4. Test allowed domain query (miss, upstream resolved, cached)
        let mut query_allowed = Message::new(202, MessageType::Query, OpCode::Query);
        let allowed_name = Name::from_str("example.com.").unwrap();
        query_allowed
            .queries
            .push(Query::query(allowed_name.clone(), RecordType::A));

        let resp_allowed = pipeline
            .handle(query_allowed.clone(), client.clone())
            .await
            .unwrap();
        assert_eq!(resp_allowed.metadata.id, 202);
        assert_eq!(resp_allowed.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp_allowed.answers.len(), 1);
        assert_eq!(
            resp_allowed.answers[0].data,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34)))
        );

        // Verify real upstream identifier was recorded in query log
        querylog_writer.sender().flush().await;
        let logs = stats_db
            .query_logs(&sito_stats::QueryLogFilter::default())
            .await
            .unwrap();
        let upstream_log = logs
            .items
            .iter()
            .find(|e| e.qname == "example.com")
            .expect("should find example.com query log");
        assert_eq!(upstream_log.upstream, Some(mock_addr.to_string()));

        // 5. Test second query -> cache hit
        let mut query_cached = Message::new(303, MessageType::Query, OpCode::Query);
        query_cached
            .queries
            .push(Query::query(allowed_name, RecordType::A));

        let resp_cached = pipeline.handle(query_cached, client).await.unwrap();
        assert_eq!(resp_cached.metadata.id, 303);
        assert_eq!(resp_cached.answers.len(), 1);
        assert_eq!(
            resp_cached.answers[0].data,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34)))
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_pipeline_important_allow_overrides_block() {
        let temp_dir =
            std::env::temp_dir().join(format!("sito_important_pipe_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        // 1. Mock upstream
        let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
                if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                    let mut resp =
                        Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.queries = query.queries.clone();
                    if let Some(q) = query.queries.first() {
                        resp.answers.push(Record::from_rdata(
                            q.name().clone(),
                            300,
                            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                        ));
                    }
                    let encoded = sito_proto::encode_message(&resp).unwrap();
                    let _ = mock_socket.send_to(&encoded, src).await;
                }
            }
        });

        // 2. Config: standard block + important allow for the same domain, and a
        //    $dnsrewrite rule for another domain.
        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        config.upstream.servers = vec![mock_addr.to_string()];
        // This test exercises filter precedence, not DNSSEC.
        config.dns.dnssec.validate = false;
        config.filtering.custom_rules = vec![
            "||ads.example.com^".to_string(),
            "@@||ads.example.com^$important".to_string(),
            "||rewrite.test^$dnsrewrite=1.2.3.4".to_string(),
        ];

        let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(500));
        let upstream = Arc::new(
            UpstreamManager::from_config(&config.upstream, &bootstrap)
                .await
                .unwrap(),
        );
        let cache = Arc::new(DnsCache::new(config.dns.cache.clone()));
        let filter = Arc::new(
            HostsFilterEngine::init(config.filtering.clone(), config.server.data_dir.clone()).await,
        );
        let in_flight = Arc::new(AtomicUsize::new(0));
        let dnssec = Arc::new(sito_dnssec::DnssecValidator::from_config(
            &config.dns.dnssec,
        ));
        let clients = Arc::new(ClientRegistry::new(ClientsConfig::default()));
        let parental =
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load"));
        let services =
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load"));
        let rewrites = Arc::new(RewriteTable::new(RewritesConfig::default()));

        let pipeline = DnsPipeline::new(
            Arc::new(arc_swap::ArcSwap::new(Arc::new(config.clone()))),
            filter,
            cache,
            upstream,
            dnssec,
            Arc::new(arc_swap::ArcSwap::new(clients.clone())),
            parental,
            services,
            Arc::new(arc_swap::ArcSwap::new(rewrites.clone())),
            in_flight,
        );

        let client = ClientContext::new("127.0.0.1".parse().unwrap());

        // $important allow must override the standard block (upstream answer).
        let mut query_allowed = Message::new(401, MessageType::Query, OpCode::Query);
        query_allowed.queries.push(Query::query(
            Name::from_str("ads.example.com.").unwrap(),
            RecordType::A,
        ));
        let resp = pipeline
            .handle(query_allowed, client.clone())
            .await
            .unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.answers[0].data,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
            "$important allowlist must bypass the standard blocklist"
        );

        // $dnsrewrite must synthesize a response (no upstream involvement).
        let mut query_rewrite = Message::new(402, MessageType::Query, OpCode::Query);
        query_rewrite.queries.push(Query::query(
            Name::from_str("rewrite.test.").unwrap(),
            RecordType::A,
        ));
        let resp_rw = pipeline.handle(query_rewrite, client).await.unwrap();
        assert_eq!(resp_rw.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp_rw.answers.len(), 1);
        assert_eq!(
            resp_rw.answers[0].data,
            RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
            "$dnsrewrite must synthesize the configured address"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_per_client_upstreams_and_ignore_stats() {
        async fn spawn_mock(ip: Ipv4Addr) -> SocketAddr {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok((len, src)) = socket.recv_from(&mut buf).await {
                    if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                        let mut resp =
                            Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                        resp.metadata.response_code = ResponseCode::NoError;
                        resp.queries = query.queries.clone();
                        if let Some(q) = query.queries.first() {
                            resp.answers.push(Record::from_rdata(
                                q.name().clone(),
                                300,
                                RData::A(A(ip)),
                            ));
                        }
                        let encoded = sito_proto::encode_message(&resp).unwrap();
                        let _ = socket.send_to(&encoded, src).await;
                    }
                }
            });
            addr
        }

        async fn resolve_ip(pipeline: &DnsPipeline, name: &str, client_ip: &str) -> Ipv4Addr {
            let mut query = Message::new(7, MessageType::Query, OpCode::Query);
            query
                .queries
                .push(Query::query(Name::from_str(name).unwrap(), RecordType::A));
            let resp = pipeline
                .handle(query, ClientContext::new(client_ip.parse().unwrap()))
                .await
                .unwrap();
            match resp.answers[0].data {
                RData::A(a) => a.0,
                ref other => panic!("expected A record, got {other:?}"),
            }
        }

        let temp_dir = std::env::temp_dir().join(format!("sito_scoped_up_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let addr_a = spawn_mock(Ipv4Addr::new(1, 1, 1, 1)).await;
        let addr_b = spawn_mock(Ipv4Addr::new(2, 2, 2, 2)).await;
        let addr_global = spawn_mock(Ipv4Addr::new(9, 9, 9, 9)).await;

        let mut base = Config::default();
        base.server.data_dir = temp_dir.clone();
        base.upstream.servers = vec![addr_global.to_string()];
        // This test exercises per-client upstream routing, not filtering/DNSSEC.
        base.filtering.enabled = false;
        base.dns.dnssec.validate = false;
        let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(500));

        let global_upstream = Arc::new(
            UpstreamManager::from_config(&base.upstream, &bootstrap)
                .await
                .unwrap(),
        );
        let clients_cfg = ClientsConfig {
            entries: vec![
                ClientEntryConfig {
                    name: "client-a".to_string(),
                    ids: vec!["10.0.0.1".to_string()],
                    group: "default".to_string(),
                    ignore_query_log: false,
                    ignore_stats: true,
                    use_global_upstreams: false,
                    upstreams: Some(vec![addr_a.to_string()]),
                    upstream_weights: Default::default(),
                    trusted: false,
                },
                ClientEntryConfig {
                    name: "client-b".to_string(),
                    ids: vec!["10.0.0.2".to_string()],
                    group: "default".to_string(),
                    ignore_query_log: false,
                    ignore_stats: false,
                    use_global_upstreams: false,
                    upstreams: Some(vec![addr_b.to_string()]),
                    upstream_weights: Default::default(),
                    trusted: false,
                },
            ],
            ..Default::default()
        };

        // Build the map exactly as the server does, instead of hand-keying it:
        // the production key is an inherited-upstream fingerprint, and a plain
        // `servers.join(",")` lookup silently falls back to the global manager.
        let scoped = crate::server::build_scoped_upstreams(
            &base,
            &clients_cfg,
            &crate::server::ScopedUpstreams::default(),
        )
        .await
        .expect("the production scoped-upstream builder must accept valid scopes");

        let filter =
            Arc::new(HostsFilterEngine::init(base.filtering.clone(), temp_dir.clone()).await);
        let cache = Arc::new(DnsCache::new(base.dns.cache.clone()));
        let dnssec = Arc::new(sito_dnssec::DnssecValidator::from_config(&base.dns.dnssec));
        let clients = Arc::new(ClientRegistry::new(clients_cfg));
        let parental =
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load"));
        let services =
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load"));
        let rewrites = Arc::new(RewriteTable::new(RewritesConfig::default()));
        let stats_db = sito_stats::StatsDb::in_memory().await.unwrap();
        let writer = sito_stats::QueryLogWriter::spawn(stats_db.clone(), 100);
        let metrics = sito_stats::MetricsRegistry::new("test", "test");

        let pipeline = DnsPipeline::new(
            Arc::new(arc_swap::ArcSwap::new(Arc::new(base.clone()))),
            filter,
            cache,
            global_upstream,
            dnssec,
            Arc::new(arc_swap::ArcSwap::new(clients.clone())),
            parental,
            services,
            Arc::new(arc_swap::ArcSwap::new(rewrites.clone())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_scoped_upstreams(Arc::new(scoped.managers))
        .with_stats(writer.sender(), metrics.clone());

        assert_eq!(
            resolve_ip(&pipeline, "a.test.", "10.0.0.1").await,
            Ipv4Addr::new(1, 1, 1, 1)
        );
        assert_eq!(
            resolve_ip(&pipeline, "b.test.", "10.0.0.2").await,
            Ipv4Addr::new(2, 2, 2, 2)
        );
        // Unknown client falls back to the global upstream.
        assert_eq!(
            resolve_ip(&pipeline, "g.test.", "10.0.0.3").await,
            Ipv4Addr::new(9, 9, 9, 9)
        );

        // The same name resolved from two scopes must not share cached answers.
        assert_eq!(
            resolve_ip(&pipeline, "same.test.", "10.0.0.1").await,
            Ipv4Addr::new(1, 1, 1, 1)
        );
        assert_eq!(
            resolve_ip(&pipeline, "same.test.", "10.0.0.2").await,
            Ipv4Addr::new(2, 2, 2, 2)
        );

        // client-a sets ignore_stats: only b.test, g.test and same.test (client-b)
        // contribute; the two client-a queries are excluded.
        assert_eq!(
            metrics.get_queries_and_blocked().0,
            3,
            "ignore_stats clients must not contribute Prometheus counters"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_pipeline_cname_uncloaking() {
        use hickory_proto::rr::rdata::CNAME;

        let temp_dir = std::env::temp_dir().join(format!("sito_cname_test_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        // 1. Start mock upstream that returns a CNAME chain
        let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
                if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                    let mut resp =
                        Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.queries = query.queries.clone();
                    if let Some(q) = query.queries.first() {
                        let cname_target = Name::from_str("cloaked.adnetwork.com.").unwrap();
                        let cname_record = Record::from_rdata(
                            q.name().clone(),
                            300,
                            RData::CNAME(CNAME(cname_target.clone())),
                        );
                        let a_record = Record::from_rdata(
                            cname_target,
                            300,
                            RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
                        );
                        resp.answers.push(cname_record);
                        resp.answers.push(a_record);
                    }
                    let encoded = sito_proto::encode_message(&resp).unwrap();
                    let _ = mock_socket.send_to(&encoded, src).await;
                }
            }
        });

        // 2. Setup config with blocked domain matching CNAME target
        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        config.upstream.servers = vec![mock_addr.to_string()];
        config.filtering.cname_cloaking = true;
        config.filtering.custom_rules = vec!["||adnetwork.com^".to_string()];

        let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(500));
        let upstream = Arc::new(
            UpstreamManager::from_config(&config.upstream, &bootstrap)
                .await
                .unwrap(),
        );
        let cache = Arc::new(DnsCache::new(config.dns.cache.clone()));
        let filter = Arc::new(
            HostsFilterEngine::init(config.filtering.clone(), config.server.data_dir.clone()).await,
        );
        let in_flight = Arc::new(AtomicUsize::new(0));
        let dnssec = Arc::new(sito_dnssec::DnssecValidator::from_config(
            &config.dns.dnssec,
        ));

        let clients = Arc::new(ClientRegistry::new(ClientsConfig::default()));
        let parental =
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load"));
        let services =
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load"));
        let rewrites = Arc::new(RewriteTable::new(RewritesConfig::default()));

        let pipeline = DnsPipeline::new(
            Arc::new(arc_swap::ArcSwap::new(Arc::new(config.clone()))),
            filter,
            cache,
            upstream,
            dnssec,
            Arc::new(arc_swap::ArcSwap::new(clients.clone())),
            parental,
            services,
            Arc::new(arc_swap::ArcSwap::new(rewrites.clone())),
            in_flight,
        );

        let client = ClientContext::new("127.0.0.1".parse().unwrap());

        // 3. Query track.company.com (not directly blocked, but points via CNAME to adnetwork.com)
        let mut query = Message::new(555, MessageType::Query, OpCode::Query);
        query.queries.push(Query::query(
            Name::from_str("track.company.com.").unwrap(),
            RecordType::A,
        ));

        let resp = pipeline.handle(query, client).await.unwrap();
        assert_eq!(resp.metadata.id, 555);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        // Answer was replaced with blocked 0.0.0.0 response via CNAME uncloaking!
        assert_eq!(resp.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_server_run_and_graceful_shutdown() {
        // Ports are probed and released before the server binds them; under
        // parallel test load another process can steal the port in that
        // window. Retry the whole scenario a few times before failing.
        for attempt in 0..3 {
            if run_graceful_shutdown_once().await.is_ok() {
                return;
            }
            eprintln!(
                "graceful-shutdown scenario attempt {} lost its probe port; retrying",
                attempt + 1
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        panic!("server startup/shutdown failed after 3 attempts (probe port race)");
    }

    async fn run_graceful_shutdown_once() -> Result<(), ()> {
        // Reserve through the shared broker: DNS binds UDP and TCP on the same
        // number, so a UDP-only probe can collide with a parallel test.
        let mut dns_lease = sito_test_support::reserve_tcp_udp_port().expect("reserve DNS port");
        let port = dns_lease.port();
        let mut web_lease = sito_test_support::reserve_port().expect("reserve web port");
        let web_port = web_lease.port();
        dns_lease.release_sockets();
        web_lease.release_listener();

        let temp_dir = std::env::temp_dir().join(format!(
            "sito_srv_test_{}_{}_{}",
            std::process::id(),
            port,
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        config.dns.bind = vec!["127.0.0.1".parse().unwrap()];
        config.dns.port = port;
        let mut web_cfg = config.get_web_config();
        web_cfg.bind = "127.0.0.1".parse().unwrap();
        web_cfg.port = web_port;
        config.set_web_config(web_cfg);
        config.upstream.servers = vec!["127.0.0.1:1".to_string()]; // mock unreachable upstream

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

        let server_task = tokio::spawn(async move {
            Box::pin(run_server_with_shutdown(config, Some(shutdown_rx))).await
        });

        // Verify listener responds via UDP with retry loop (allowing server time to finish startup on busy CI runners)
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = SocketAddr::new("127.0.0.1".parse().unwrap(), port);
        client_sock.connect(server_addr).await.unwrap();

        let mut query = Message::new(999, MessageType::Query, OpCode::Query);
        query.queries.push(Query::query(
            Name::from_str("blocked.test.").unwrap(),
            RecordType::A,
        ));
        let wire = sito_proto::encode_message(&query).unwrap();

        let mut received = false;
        let mut resp_buf = [0u8; 512];
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if client_sock.send(&wire).await.is_ok()
                && let Ok(Ok(len)) = tokio::time::timeout(
                    Duration::from_millis(100),
                    client_sock.recv(&mut resp_buf),
                )
                .await
                && len > 0
            {
                received = true;
                break;
            }
        }
        if !received {
            let _ = shutdown_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
            let _ = std::fs::remove_dir_all(&temp_dir);
            return Err(());
        }

        // Trigger shutdown
        let _ = shutdown_tx.send(());

        // Await server task completion with timeout
        let result = tokio::time::timeout(Duration::from_secs(6), server_task).await;
        assert!(result.is_ok(), "Server failed to shut down within timeout");
        assert!(result.unwrap().unwrap().is_ok());

        // Verify that querylog writer flushed all buffered logs to disk before exiting
        let stats_path = temp_dir.join("stats.db");
        if stats_path.exists() {
            let stats_db = sito_stats::StatsDb::open(&stats_path).await.unwrap();
            let logs = stats_db
                .query_logs(&sito_stats::QueryLogFilter::default())
                .await
                .unwrap();
            assert!(
                !logs.items.is_empty(),
                "Query log batch should be flushed on graceful shutdown"
            );
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[tokio::test]
    async fn test_curated_list_refresh_replaces_bundled_data() {
        let temp_dir = std::env::temp_dir().join(format!(
            "sito_list_refresh_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let source_path = temp_dir.join("adult.txt");
        std::fs::write(&source_path, "refreshed.example\nsub.refreshed.example\n").unwrap();

        let mut lists_cfg = sito_clients::ListCategoriesConfig::default();
        lists_cfg.categories.insert(
            "adult".to_string(),
            sito_clients::ListSourceConfig {
                url: format!("file://{}", source_path.display()),
                refresh_hours: None,
                license: Some("CC0-1.0".to_string()),
            },
        );
        lists_cfg.validate().unwrap();

        let store = Arc::new(sito_clients::RuntimeLists::from_arcs(
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load")),
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load")),
        ));
        assert!(store.parental().matches_category("adult", "pornhub.com"));

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let refresh_handle = tokio::spawn(crate::server::run_list_refresh(
            lists_cfg,
            store.clone(),
            temp_dir.clone(),
            shutdown_rx,
        ));

        let mut refreshed = false;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if store
                .parental()
                .matches_category("adult", "sub.refreshed.example")
            {
                refreshed = true;
                break;
            }
        }
        assert!(refreshed, "curated list refresh did not apply");
        assert!(
            store
                .parental()
                .matches_category("adult", "refreshed.example")
        );
        assert!(
            !store.parental().matches_category("adult", "pornhub.com"),
            "refreshed list must replace the bundled fallback"
        );
        let status = store
            .statuses()
            .into_iter()
            .find(|status| status.category == "adult")
            .expect("adult status");
        assert!(!status.bundled);
        assert_eq!(status.entries, 2);
        assert_eq!(
            status.source_url.as_deref(),
            Some(format!("file://{}", source_path.display()).as_str())
        );
        assert!(status.last_refresh_unix.is_some());

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), refresh_handle).await;
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_dns_listener_rebinds_on_port_change() {
        async fn query_port(port: u16) -> bool {
            let Ok(sock) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
                return false;
            };
            if sock
                .connect(SocketAddr::new("127.0.0.1".parse().unwrap(), port))
                .await
                .is_err()
            {
                return false;
            }
            let mut query = Message::new(1001, MessageType::Query, OpCode::Query);
            query.queries.push(Query::query(
                Name::from_str("blocked.test.").unwrap(),
                RecordType::A,
            ));
            let Ok(wire) = sito_proto::encode_message(&query) else {
                return false;
            };
            if sock.send(&wire).await.is_err() {
                return false;
            }
            let mut buf = [0u8; 512];
            matches!(
                tokio::time::timeout(Duration::from_millis(200), sock.recv(&mut buf)).await,
                Ok(Ok(len)) if len > 0
            )
        }

        // The DNS listener binds UDP and TCP on the same number.
        let mut first_lease =
            sito_test_support::reserve_tcp_udp_port().expect("reserve first rebind port");
        let first_port = first_lease.port();
        let mut second_lease =
            sito_test_support::reserve_tcp_udp_port().expect("reserve second rebind port");
        let second_port = second_lease.port();
        let mut web_lease = sito_test_support::reserve_port().expect("reserve web port");
        let web_port = web_lease.port();
        first_lease.release_sockets();
        second_lease.release_sockets();
        web_lease.release_listener();

        let temp_dir = std::env::temp_dir().join(format!(
            "sito_rebind_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        // This test exercises listener rebinding, not filtering.
        config.filtering.enabled = false;
        config.dns.bind = vec!["127.0.0.1".parse().unwrap()];
        config.dns.port = first_port;
        let mut web_cfg = config.get_web_config();
        web_cfg.bind = "127.0.0.1".parse().unwrap();
        web_cfg.port = web_port;
        config.set_web_config(web_cfg);
        config.upstream.servers = vec!["127.0.0.1:1".to_string()];

        // The config file is written only after startup: the watcher must pick
        // up a newly created file and rebind to its port.
        let config_path = temp_dir.join("config.toml");

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let server_config = config.clone();
        let server_task = tokio::spawn(async move {
            Box::pin(run_server_with_shutdown(server_config, Some(shutdown_rx))).await
        });

        // Wait for the initial listener to come up.
        let mut up = false;
        for _ in 0..100 {
            if server_task.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            if query_port(first_port).await {
                up = true;
                break;
            }
        }
        if !up && server_task.is_finished() {
            let result = server_task.await;
            panic!("server exited early: {result:?}");
        }
        assert!(up, "server did not start listening on the initial port");

        // Change the DNS port; the watcher must rebind without a restart.
        config.dns.port = second_port;
        std::fs::write(
            &config_path,
            toml::to_string_pretty(&config).expect("serialize config"),
        )
        .unwrap();

        let mut rebound = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if query_port(second_port).await {
                rebound = true;
                break;
            }
        }
        assert!(rebound, "server did not rebind to the new DNS port");

        // Point the config at an occupied UDP port: the rebind must fail and
        // the previous listeners must be restored.
        let blocker = sito_test_support::reserve_udp_port().expect("reserve blocked port");
        let blocked_port = blocker.port();
        config.dns.port = blocked_port;
        std::fs::write(
            &config_path,
            toml::to_string_pretty(&config).expect("serialize config"),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(
            query_port(second_port).await,
            "previous listeners must be restored after a failed rebind"
        );

        // A later valid change must still apply: a failed rebind must not
        // permanently orphan the listener manager.
        let mut third_lease =
            sito_test_support::reserve_tcp_udp_port().expect("reserve third rebind port");
        let third_port = third_lease.port();
        third_lease.release_sockets();
        config.dns.port = third_port;
        std::fs::write(
            &config_path,
            toml::to_string_pretty(&config).expect("serialize config"),
        )
        .unwrap();
        let mut rebound_again = false;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if query_port(third_port).await {
                rebound_again = true;
                break;
            }
        }
        assert!(
            rebound_again,
            "a failed rebind must not permanently orphan the listener manager"
        );
        drop(blocker);

        let _ = shutdown_tx.send(());
        let result = tokio::time::timeout(Duration::from_secs(8), server_task).await;
        assert!(result.is_ok(), "server failed to shut down after rebind");
        assert!(result.unwrap().unwrap().is_ok());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_pipeline_picks_up_rewrite_change_without_restart() {
        use arc_swap::ArcSwap;

        let temp_dir =
            std::env::temp_dir().join(format!("sito_rewrite_swap_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        config.upstream.servers = vec!["127.0.0.1:1".to_string()];
        config.filtering.enabled = false;

        let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(500));
        let upstream = Arc::new(
            UpstreamManager::from_config(&config.upstream, &bootstrap)
                .await
                .unwrap(),
        );
        let cache = Arc::new(DnsCache::new(config.dns.cache.clone()));
        let filter_engine = Arc::new(
            HostsFilterEngine::init(config.filtering.clone(), config.server.data_dir.clone()).await,
        );
        let dnssec = Arc::new(sito_dnssec::DnssecValidator::from_config(
            &config.dns.dnssec,
        ));
        let client_registry = Arc::new(ArcSwap::new(Arc::new(ClientRegistry::new(
            ClientsConfig::default(),
        ))));
        let parental_registry =
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load"));
        let service_registry =
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load"));
        let rewrites = Arc::new(ArcSwap::new(Arc::new(RewriteTable::new(
            RewritesConfig::default(),
        ))));
        let in_flight = Arc::new(AtomicUsize::new(0));

        let config_arc = Arc::new(ArcSwap::new(Arc::new(config.clone())));

        let pipeline = DnsPipeline::new(
            config_arc,
            filter_engine,
            cache,
            upstream,
            dnssec,
            client_registry,
            parental_registry,
            service_registry,
            rewrites.clone(),
            in_flight,
        );

        let client = ClientContext::new("127.0.0.1".parse().unwrap());
        let mut query = Message::new(101, MessageType::Query, OpCode::Query);
        query.queries.push(Query::query(
            Name::from_str("router.lan.").unwrap(),
            RecordType::A,
        ));

        // Before update: rewrites table is empty; upstream 127.0.0.1:1 fails or SERVFAIL
        let resp = pipeline
            .handle(query.clone(), client.clone())
            .await
            .unwrap();
        assert_ne!(resp.metadata.response_code, ResponseCode::NoError);

        // Update rewrites table dynamically via ArcSwap
        let new_rewrites = RewritesConfig {
            auto_ptr: true,
            entries: vec![sito_rewrites::RewriteEntryConfig {
                domain: "router.lan".to_string(),
                r#type: "A".to_string(),
                answer: "192.168.1.1".to_string(),
                exception_clients: vec![],
            }],
            ..Default::default()
        };
        pipeline
            .runtime()
            .set_rewrites(RewriteTable::new(new_rewrites));

        // After update: query resolves immediately without pipeline restart!
        let resp2 = pipeline.handle(query, client).await.unwrap();
        assert_eq!(resp2.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp2.answers.len(), 1);
        assert_eq!(
            resp2.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 168, 1, 1)))
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_pipeline_negative_caching_nxdomain() {
        use sito_proto::rdata::SOA;

        let temp_dir = std::env::temp_dir().join(format!("sito_nx_test_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    res = mock_socket.recv_from(&mut buf) => {
                        if let Ok((len, src)) = res
                            && let Ok(query) = sito_proto::decode_message(&buf[..len])
                        {
                            let mut resp =
                                Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                            resp.metadata.response_code = ResponseCode::NXDomain;
                            resp.queries = query.queries.clone();
                            resp.authorities.push(Record::from_rdata(
                                Name::from_str("example.com.").unwrap(),
                                300,
                                RData::SOA(SOA::new(
                                    Name::from_str("ns1.example.com.").unwrap(),
                                    Name::from_str("admin.example.com.").unwrap(),
                                    2_026_090_601,
                                    7200,
                                    3600,
                                    1_209_600,
                                    60, // minimum TTL = 60s
                                )),
                            ));
                            let encoded = sito_proto::encode_message(&resp).unwrap();
                            let _ = mock_socket.send_to(&encoded, src).await;
                        }
                    }
                }
            }
        });

        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        config.upstream.servers = vec![mock_addr.to_string()];
        // This test exercises negative caching, not filtering/DNSSEC.
        config.filtering.enabled = false;
        config.dns.dnssec.validate = false;
        config.dns.cache.enabled = true;
        config.dns.cache.min_ttl = 10;
        config.dns.cache.negative_ttl_max = 300;

        let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(500));
        let upstream = Arc::new(
            UpstreamManager::from_config(&config.upstream, &bootstrap)
                .await
                .unwrap(),
        );
        let cache = Arc::new(DnsCache::new(config.dns.cache.clone()));
        let filter = Arc::new(
            HostsFilterEngine::init(config.filtering.clone(), config.server.data_dir.clone()).await,
        );
        let in_flight = Arc::new(AtomicUsize::new(0));
        let dnssec = Arc::new(sito_dnssec::DnssecValidator::from_config(
            &config.dns.dnssec,
        ));
        let clients = Arc::new(ClientRegistry::new(ClientsConfig::default()));
        let parental =
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load"));
        let services =
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load"));
        let rewrites = Arc::new(RewriteTable::new(RewritesConfig::default()));

        let pipeline = DnsPipeline::new(
            Arc::new(arc_swap::ArcSwap::new(Arc::new(config.clone()))),
            filter,
            cache.clone(),
            upstream,
            dnssec,
            Arc::new(arc_swap::ArcSwap::new(clients.clone())),
            parental,
            services,
            Arc::new(arc_swap::ArcSwap::new(rewrites.clone())),
            in_flight,
        );

        let client = ClientContext::new("127.0.0.1".parse().unwrap());
        let nx_name = Name::from_str("nxdomain.example.com.").unwrap();
        let mut query1 = Message::new(1, MessageType::Query, OpCode::Query);
        query1
            .queries
            .push(Query::query(nx_name.clone(), RecordType::A));

        // First query: resolved via upstream -> NXDomain
        let resp1 = pipeline.handle(query1, client.clone()).await.unwrap();
        assert_eq!(resp1.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(resp1.authorities.len(), 1);
        assert_eq!(resp1.authorities[0].ttl, 300);

        // Shutdown upstream so any subsequent resolution would fail
        let _ = shutdown_tx.send(());
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Second query: served from cache!
        let mut query2 = Message::new(2, MessageType::Query, OpCode::Query);
        query2
            .queries
            .push(Query::query(nx_name.clone(), RecordType::A));
        let resp2 = pipeline.handle(query2, client.clone()).await.unwrap();
        assert_eq!(resp2.metadata.id, 2);
        assert_eq!(resp2.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(resp2.authorities.len(), 1);
        let ttl_first = resp2.authorities[0].ttl;
        assert!(ttl_first <= 60);

        // Sleep to verify decrementing TTL on negative cache hit
        tokio::time::sleep(Duration::from_millis(1100)).await;

        let mut query3 = Message::new(3, MessageType::Query, OpCode::Query);
        query3.queries.push(Query::query(nx_name, RecordType::A));
        let resp3 = pipeline.handle(query3, client).await.unwrap();
        assert_eq!(resp3.metadata.id, 3);
        assert_eq!(resp3.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(resp3.authorities.len(), 1);
        let ttl_second = resp3.authorities[0].ttl;
        assert!(
            ttl_second < ttl_first,
            "Negative TTL must decrement over time (first: {ttl_first}, second: {ttl_second})"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_pipeline_cname_uncloaking_applies_to_cache_hits() {
        use hickory_proto::rr::rdata::CNAME;

        let temp_dir = std::env::temp_dir().join(format!("sito_cname_hit_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
                if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                    let mut resp =
                        Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.queries = query.queries.clone();
                    if let Some(q) = query.queries.first() {
                        let target = Name::from_str("cloaked.adnetwork.com.").unwrap();
                        resp.answers.push(Record::from_rdata(
                            q.name().clone(),
                            300,
                            RData::CNAME(CNAME(target.clone())),
                        ));
                        resp.answers.push(Record::from_rdata(
                            target,
                            300,
                            RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
                        ));
                    }
                    let encoded = sito_proto::encode_message(&resp).unwrap();
                    let _ = mock_socket.send_to(&encoded, src).await;
                }
            }
        });

        // Start with no blocking rules so the chain response is cached.
        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        config.upstream.servers = vec![mock_addr.to_string()];
        // This test exercises CNAME uncloaking on cache hits, not DNSSEC.
        config.dns.dnssec.validate = false;
        config.filtering.cname_cloaking = true;
        // Keep filtering active (so CNAME uncloaking runs) with a benign rule.
        config.filtering.custom_rules = vec!["||never-match.invalid^".to_string()];

        let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(500));
        let upstream = Arc::new(
            UpstreamManager::from_config(&config.upstream, &bootstrap)
                .await
                .unwrap(),
        );
        let cache = Arc::new(DnsCache::new(config.dns.cache.clone()));
        let filter = Arc::new(
            HostsFilterEngine::init(config.filtering.clone(), config.server.data_dir.clone()).await,
        );
        let pipeline = DnsPipeline::new(
            Arc::new(arc_swap::ArcSwap::new(Arc::new(config.clone()))),
            Arc::clone(&filter),
            Arc::clone(&cache),
            upstream,
            Arc::new(sito_dnssec::DnssecValidator::from_config(
                &config.dns.dnssec,
            )),
            Arc::new(arc_swap::ArcSwap::new(Arc::new(ClientRegistry::new(
                ClientsConfig::default(),
            )))),
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load")),
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load")),
            Arc::new(arc_swap::ArcSwap::new(Arc::new(RewriteTable::new(
                RewritesConfig::default(),
            )))),
            Arc::new(AtomicUsize::new(0)),
        );

        let client = ClientContext::new("127.0.0.1".parse().unwrap());
        let name = Name::from_str("track.company.com.").unwrap();
        let make_query = |id: u16| {
            let mut q = Message::new(id, MessageType::Query, OpCode::Query);
            q.queries.push(Query::query(name.clone(), RecordType::A));
            q
        };

        // First pass: allowed and cached.
        let first = pipeline
            .handle(make_query(1), client.clone())
            .await
            .unwrap();
        assert!(
            first.answers.iter().any(|record| {
                matches!(&record.data, RData::A(a) if a.0 == Ipv4Addr::new(1, 2, 3, 4))
            }),
            "unblocked CNAME chain must be returned: {:?}",
            first.answers
        );

        // Rules change after the entry was cached.
        let mut blocked = config.filtering.clone();
        blocked.custom_rules = vec!["||adnetwork.com^".to_string()];
        filter.reload_with_config(&blocked).await.unwrap();
        // The query path reads the filter from the coherent runtime snapshot;
        // a direct engine reload is only complete once that snapshot is
        // re-published (the config apply path does both).
        let generation = pipeline.runtime().generation();
        pipeline
            .runtime()
            .publish_filter(
                Some(filter.snapshot()),
                filter.group_snapshots(),
                generation,
            )
            .expect("filter refresh for the current generation");

        // Cache hit must still run the CNAME uncloaking check.
        let second = pipeline.handle(make_query(2), client).await.unwrap();
        assert_eq!(second.metadata.response_code, ResponseCode::NoError);
        assert_eq!(second.answers.len(), 1);
        assert_eq!(
            second.answers[0].data,
            RData::A(A(Ipv4Addr::UNSPECIFIED)),
            "cached CNAME chains must be re-evaluated against current rules"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_pipeline_prefetch_validates_before_cache_insert() {
        let temp_dir =
            std::env::temp_dir().join(format!("sito_prefetch_test_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();
        let upstream_calls = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&upstream_calls);

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
                if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let mut resp =
                        Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                    resp.metadata.response_code = ResponseCode::NoError;
                    // Malicious/compromised upstream: assert AD=1 without any
                    // RRSIG or DNSKEY material.
                    resp.metadata.authentic_data = true;
                    resp.queries = query.queries.clone();
                    if let Some(q) = query.queries.first() {
                        resp.answers.push(Record::from_rdata(
                            q.name().clone(),
                            10,
                            RData::A(A(Ipv4Addr::new(203, 0, 113, 9))),
                        ));
                    }
                    let encoded = sito_proto::encode_message(&resp).unwrap();
                    let _ = mock_socket.send_to(&encoded, src).await;
                }
            }
        });

        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        config.upstream.servers = vec![mock_addr.to_string()];
        config.filtering.enabled = false;
        config.dns.cache.enabled = true;
        config.dns.cache.prefetch = true;
        config.dns.cache.min_ttl = 5;
        config.dns.dnssec.validate = true;

        let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(500));
        let upstream = Arc::new(
            UpstreamManager::from_config(&config.upstream, &bootstrap)
                .await
                .unwrap(),
        );
        let cache = Arc::new(DnsCache::new(config.dns.cache.clone()));
        let filter = Arc::new(
            HostsFilterEngine::init(config.filtering.clone(), config.server.data_dir.clone()).await,
        );
        let dnssec = Arc::new(sito_dnssec::DnssecValidator::from_config(
            &config.dns.dnssec,
        ));
        let clients = Arc::new(ClientRegistry::new(ClientsConfig::default()));
        let parental =
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load"));
        let services =
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load"));
        let rewrites = Arc::new(RewriteTable::new(RewritesConfig::default()));

        let pipeline = DnsPipeline::new(
            Arc::new(arc_swap::ArcSwap::new(Arc::new(config.clone()))),
            filter,
            cache,
            upstream,
            dnssec,
            Arc::new(arc_swap::ArcSwap::new(clients)),
            parental,
            services,
            Arc::new(arc_swap::ArcSwap::new(rewrites)),
            Arc::new(AtomicUsize::new(0)),
        );

        let client = ClientContext::new("127.0.0.1".parse().unwrap());
        let name = Name::from_str("prefetch.example.com.").unwrap();
        let make_query = |id: u16| {
            let mut q = Message::new(id, MessageType::Query, OpCode::Query);
            q.queries.push(Query::query(name.clone(), RecordType::A));
            q
        };

        // Miss: upstream answer must not assert AD (no RRSIGs to validate).
        let first = pipeline
            .handle(make_query(1), client.clone())
            .await
            .unwrap();
        assert!(!first.metadata.authentic_data);

        // Hits 1 and 2 build the prefetch trigger (hits >= 2, TTL <= 10s).
        for id in 2..4 {
            let hit = pipeline
                .handle(make_query(id), client.clone())
                .await
                .unwrap();
            assert!(!hit.metadata.authentic_data);
        }

        // Let the background prefetch validate and replace the entry.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            upstream_calls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "prefetch is expected to have re-queried the upstream"
        );

        // A client signalling AD interest must never be served the attacker's
        // AD=1 from the prefetched entry. Before validation was added here the
        // refreshed response was cached verbatim and served as authentic.
        let mut ad_query = make_query(4);
        ad_query.metadata.authentic_data = true;
        let ad_resp = pipeline.handle(ad_query, client).await.unwrap();
        assert!(
            !ad_resp.metadata.authentic_data,
            "prefetched cache entries must be DNSSEC-validated before insert"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_pipeline_global_filtering_disabled_and_cname_important_allow() {
        use hickory_proto::rr::rdata::CNAME;

        let temp_dir = std::env::temp_dir().join(format!(
            "sito_global_disable_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
                if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                    let mut resp =
                        Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                    resp.metadata.response_code = ResponseCode::NoError;
                    resp.queries = query.queries.clone();
                    if let Some(q) = query.queries.first() {
                        let target = Name::from_str("cloaked.adnetwork.com.").unwrap();
                        resp.answers.push(Record::from_rdata(
                            q.name().clone(),
                            300,
                            RData::CNAME(CNAME(target.clone())),
                        ));
                        resp.answers.push(Record::from_rdata(
                            target,
                            300,
                            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                        ));
                    }
                    let encoded = sito_proto::encode_message(&resp).unwrap();
                    let _ = mock_socket.send_to(&encoded, src).await;
                }
            }
        });

        let mut config = Config::default();
        config.server.data_dir = temp_dir.clone();
        config.upstream.servers = vec![mock_addr.to_string()];
        // This test exercises CNAME filtering precedence, not DNSSEC.
        config.dns.dnssec.validate = false;
        config.dns.cache.enabled = false;
        config.filtering.enabled = false;
        config.filtering.cname_cloaking = true;
        config.filtering.custom_rules = vec![
            "||important-blocked.com^$important".to_string(),
            "||adnetwork.com^".to_string(),
        ];

        let bootstrap = BootstrapResolver::new(vec![], Duration::from_millis(500));
        let upstream = Arc::new(
            UpstreamManager::from_config(&config.upstream, &bootstrap)
                .await
                .unwrap(),
        );
        let cache = Arc::new(DnsCache::new(config.dns.cache.clone()));
        let filter = Arc::new(
            HostsFilterEngine::init(config.filtering.clone(), config.server.data_dir.clone()).await,
        );
        let config_swap = Arc::new(arc_swap::ArcSwap::new(Arc::new(config.clone())));
        let pipeline = DnsPipeline::new(
            Arc::clone(&config_swap),
            Arc::clone(&filter),
            cache,
            upstream,
            Arc::new(sito_dnssec::DnssecValidator::from_config(
                &config.dns.dnssec,
            )),
            Arc::new(arc_swap::ArcSwap::new(Arc::new(ClientRegistry::new(
                ClientsConfig::default(),
            )))),
            Arc::new(ParentalRegistry::try_bundled().expect("bundled parental lists must load")),
            Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load")),
            Arc::new(arc_swap::ArcSwap::new(Arc::new(RewriteTable::new(
                RewritesConfig::default(),
            )))),
            Arc::new(AtomicUsize::new(0)),
        );

        let client = ClientContext::new("127.0.0.1".parse().unwrap());
        let mut q1 = Message::new(1, MessageType::Query, OpCode::Query);
        q1.queries.push(Query::query(
            Name::from_str("important-blocked.com.").unwrap(),
            RecordType::A,
        ));
        // With global filtering.enabled = false, even $important rules and CNAME uncloaking are bypassed
        let r1 = pipeline.handle(q1, client.clone()).await.unwrap();
        assert!(
            r1.answers.iter().any(
                |rec| matches!(&rec.data, RData::A(a) if a.0 == Ipv4Addr::new(93, 184, 216, 34))
            ),
            "global filtering.enabled = false must bypass $important and CNAME uncloaking"
        );

        // Enable filtering and add an $important allow rule on the queried domain;
        // CNAME uncloaking must respect the $important allow rule.
        config.filtering.enabled = true;
        config.filtering.custom_rules = vec![
            "@@||track.company.com^$important".to_string(),
            "||adnetwork.com^".to_string(),
        ];
        filter.reload_with_config(&config.filtering).await.unwrap();
        config_swap.store(Arc::new(config.clone()));

        let mut q2 = Message::new(2, MessageType::Query, OpCode::Query);
        q2.queries.push(Query::query(
            Name::from_str("track.company.com.").unwrap(),
            RecordType::A,
        ));
        let r2 = pipeline.handle(q2, client).await.unwrap();
        assert!(
            r2.answers.iter().any(
                |rec| matches!(&rec.data, RData::A(a) if a.0 == Ipv4Addr::new(93, 184, 216, 34))
            ),
            "@@||...^$important on queried domain must bypass CNAME uncloaking"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
