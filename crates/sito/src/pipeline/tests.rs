#![cfg(test)]

use super::*;
use sito_core::DnssecMode;
use sito_core::client::ClientContext;
use sito_core::config::FilteringConfig;

/// A fetcher that never answers, simulating a black-holed DS/DNSKEY
/// lookup. The deadline wrapper must not wait for it indefinitely.
struct BlockingFetcher;

#[async_trait::async_trait]
impl sito_core::DnssecKeyFetcher for BlockingFetcher {
    async fn query(
        &self,
        _name: &Name,
        _rtype: RecordType,
        _deadline: std::time::Instant,
    ) -> Result<Message, sito_core::error::UpstreamError> {
        std::future::pending::<Result<Message, sito_core::error::UpstreamError>>().await
    }
}

/// Builds an answer with eight CNAME hops and one relevant (unverifiable)
/// RRSIG, so validation reaches the blocking chain fetch.
fn cname_chain_needing_key_fetch(now: u32) -> Message {
    use hickory_proto::dnssec::Algorithm;
    use hickory_proto::dnssec::rdata::{RRSIG, SigInput};
    use hickory_proto::op::Query;
    use hickory_proto::rr::SerialNumber;

    let origin = Name::from_str("timeout.example.").unwrap();
    let qname = Name::from_str("h0.timeout.example.").unwrap();
    let mut response = Message::new(7, MessageType::Response, OpCode::Query);
    response
        .queries
        .push(Query::query(qname.clone(), RecordType::A));
    for hop in 0..8 {
        let current = Name::from_str(&format!("h{hop}.timeout.example.")).unwrap();
        let next = Name::from_str(&format!("h{}.timeout.example.", hop + 1)).unwrap();
        response
            .answers
            .push(Record::from_rdata(current, 300, RData::CNAME(CNAME(next))));
    }
    response.answers.push(Record::from_rdata(
        qname,
        300,
        RData::DNSSEC(hickory_proto::dnssec::rdata::DNSSECRData::RRSIG(
            RRSIG::from_sig(
                SigInput {
                    type_covered: RecordType::CNAME,
                    algorithm: Algorithm::ECDSAP256SHA256,
                    num_labels: 3,
                    original_ttl: 300,
                    sig_expiration: SerialNumber::new(now.saturating_add(300)),
                    sig_inception: SerialNumber::new(now.saturating_sub(300)),
                    key_tag: 1234,
                    signer_name: origin,
                },
                vec![0u8; 64],
            ),
        )),
    ));
    response
}

#[tokio::test]
async fn test_dnssec_validation_deadline_fails_closed_in_validate_mode() {
    let validator = DnssecValidator::new(sito_dnssec::DnssecMode::Validate, Vec::new());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut response = cname_chain_needing_key_fetch(now);

    let outcome = validate_dnssec_with_deadline(
        &validator,
        &mut response,
        Some("blocked"),
        now,
        &BlockingFetcher,
        std::time::Duration::from_millis(25),
    )
    .await;

    assert!(
        matches!(outcome, sito_dnssec::ValidationOutcome::Bogus { .. }),
        "a blocked key fetch must not produce an unvalidated answer: {outcome:?}"
    );
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert!(!response.metadata.authentic_data);
    assert_eq!(response.answers.len(), 0);
}

#[tokio::test]
async fn test_dnssec_validation_deadline_keeps_log_only_response() {
    let validator = DnssecValidator::new(sito_dnssec::DnssecMode::LogOnly, Vec::new());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut response = cname_chain_needing_key_fetch(now);

    let outcome = validate_dnssec_with_deadline(
        &validator,
        &mut response,
        Some("blocked"),
        now,
        &BlockingFetcher,
        std::time::Duration::from_millis(25),
    )
    .await;

    assert_eq!(outcome, sito_dnssec::ValidationOutcome::Indeterminate);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(!response.metadata.authentic_data);
    assert!(!response.answers.is_empty(), "log-only keeps the response");
}

fn rewrite_rule(rcode: &str, rtype: Option<&str>, value: Option<&str>) -> DnsRewriteRule {
    DnsRewriteRule {
        rcode: rcode.to_string(),
        rtype: rtype.map(str::to_string),
        value: value.map(str::to_string),
        bare: false,
    }
}

/// Builds a case-preserving name. Hickory's `Name::from_str` applies IDNA and
/// lowercases labels, which would hide a stored-vs-client question-case
/// regression; wire labels preserve the bytes the client sent.
fn mixed_name(name: &str) -> Name {
    let labels: Vec<Vec<u8>> = name
        .trim_end_matches('.')
        .split('.')
        .map(|label| label.as_bytes().to_vec())
        .collect();
    let mut name = Name::from_labels(labels).unwrap();
    name.set_fqdn(true);
    name
}

fn rewrite_query(name: &str, qtype: RecordType) -> Message {
    use hickory_proto::op::Query;
    let mut query = Message::new(42, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(Query::query(Name::from_str(name).unwrap(), qtype));
    query
}

#[test]
fn test_make_rewrite_response_synthesizes_ptr_txt_and_aggregates() {
    let long_txt = "x".repeat(300);
    let rules = vec![
        rewrite_rule("NOERROR", Some("A"), Some("10.0.0.1")),
        rewrite_rule("NOERROR", Some("A"), Some("10.0.0.2")),
        rewrite_rule("NOERROR", Some("PTR"), Some("printer.lan.")),
        rewrite_rule("NOERROR", Some("TXT"), Some("hello")),
        rewrite_rule("NOERROR", Some("TXT"), Some(&long_txt)),
    ];

    // A questions aggregate every A value and ignore PTR/TXT rewrites.
    let query = rewrite_query("rewrite.example.", RecordType::A);
    let resp = make_rewrite_response(&query, &rules, 7);
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert_eq!(resp.metadata.id, 7);
    assert_eq!(
        resp.answers.len(),
        2,
        "only the two A rewrites are synthesized for an A question"
    );
    let a_values: Vec<_> = resp
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect();
    assert_eq!(
        a_values,
        vec![
            std::net::Ipv4Addr::new(10, 0, 0, 1),
            std::net::Ipv4Addr::new(10, 0, 0, 2)
        ]
    );

    // PTR questions only receive the PTR rewrite.
    let query = rewrite_query("4.3.2.1.in-addr.arpa.", RecordType::PTR);
    let resp = make_rewrite_response(&query, &rules, 8);
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert_eq!(resp.answers.len(), 1, "only the PTR rewrite applies");
    assert!(
        matches!(&resp.answers[0].data, RData::PTR(ptr) if ptr.0.to_ascii().trim_end_matches('.') == "printer.lan"),
        "missing PTR record: {:?}",
        resp.answers
    );

    // TXT questions receive the TXT rewrites with 255-byte chunking.
    let query = rewrite_query("txt.example.", RecordType::TXT);
    let resp = make_rewrite_response(&query, &rules, 9);
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    let txt_chunk_counts: Vec<usize> = resp
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::TXT(txt) => Some(txt.txt_data.len()),
            _ => None,
        })
        .collect();
    assert_eq!(
        txt_chunk_counts,
        vec![1, 2],
        "long TXT is split at 255 bytes"
    );
}

#[test]
fn test_make_rewrite_response_matches_query_type() {
    let rules = vec![rewrite_rule("NOERROR", Some("A"), Some("10.0.0.1"))];

    let query = rewrite_query("host.example.", RecordType::A);
    let resp = make_rewrite_response(&query, &rules, 1);
    assert_eq!(resp.answers.len(), 1, "an A rule answers an A question");

    for qtype in [RecordType::AAAA, RecordType::TXT, RecordType::PTR] {
        let query = rewrite_query("host.example.", qtype);
        let resp = make_rewrite_response(&query, &rules, 2);
        assert_eq!(
            resp.metadata.response_code,
            ResponseCode::NoError,
            "{qtype:?} must be NODATA, not an error"
        );
        assert!(
            resp.answers.is_empty(),
            "{qtype:?} must be NODATA for an A-only rewrite: {:?}",
            resp.answers
        );
    }
}

#[test]
fn test_make_rewrite_response_aggregates_same_type_only() {
    let rules = vec![
        rewrite_rule("NOERROR", Some("A"), Some("10.0.0.1")),
        rewrite_rule("NOERROR", Some("A"), Some("10.0.0.2")),
        rewrite_rule("NOERROR", Some("AAAA"), Some("2001:db8::1")),
        rewrite_rule("NOERROR", Some("TXT"), Some("ignored")),
    ];

    let query = rewrite_query("multi.example.", RecordType::A);
    let resp = make_rewrite_response(&query, &rules, 3);
    assert_eq!(resp.answers.len(), 2, "only the two A rules aggregate");
    assert!(
        resp.answers
            .iter()
            .all(|record| matches!(record.data, RData::A(_))),
        "an A question must not receive AAAA/TXT records: {:?}",
        resp.answers
    );

    let query = rewrite_query("multi.example.", RecordType::AAAA);
    let resp = make_rewrite_response(&query, &rules, 4);
    assert_eq!(resp.answers.len(), 1);
    assert!(matches!(resp.answers[0].data, RData::AAAA(_)));
}

#[test]
fn test_make_rewrite_response_cname_answers_any_type() {
    let rules = vec![rewrite_rule(
        "NOERROR",
        Some("CNAME"),
        Some("target.example.net."),
    )];

    for qtype in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::TXT,
        RecordType::PTR,
    ] {
        let query = rewrite_query("alias.example.", qtype);
        let resp = make_rewrite_response(&query, &rules, 5);
        assert_eq!(
            resp.metadata.response_code,
            ResponseCode::NoError,
            "{qtype:?}"
        );
        assert_eq!(
            resp.answers.len(),
            1,
            "a CNAME rewrite answers any question type ({qtype:?})"
        );
        assert!(
            matches!(&resp.answers[0].data, RData::CNAME(cname) if cname.0.to_ascii().trim_end_matches('.') == "target.example.net"),
            "expected CNAME answer for {qtype:?}: {:?}",
            resp.answers
        );
    }
}

#[test]
fn test_make_rewrite_response_rcode_wins_over_records() {
    let query = rewrite_query("rewrite.example.", RecordType::A);
    let rules = vec![
        rewrite_rule("NOERROR", Some("A"), Some("1.2.3.4")),
        rewrite_rule("NXDOMAIN", None, None),
    ];
    let resp = make_rewrite_response(&query, &rules, 9);
    assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
    assert!(
        resp.answers.is_empty(),
        "NXDOMAIN rewrite must not carry answers: {:?}",
        resp.answers
    );

    // A non-NOERROR rcode wins even when no record matches the qtype.
    let query = rewrite_query("rewrite.example.", RecordType::AAAA);
    let resp = make_rewrite_response(&query, &rules, 10);
    assert_eq!(resp.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(resp.answers.len(), 0);
}

#[tokio::test]
async fn test_pipeline_aggregates_and_cancels_dnsrewrite() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    // This test exercises rewrite aggregation/cancellation, not DNSSEC.
    // Keep validation off so the D-05 delegation probe does not add
    // upstream DNSKEY/DS lookups to the call counts asserted below.
    config.dns.dnssec.validate = false;
    config.filtering.custom_rules = vec![
        "||rewrite-pipeline.example^$dnsrewrite=1.2.3.4".to_string(),
        "||rewrite-pipeline.example^$dnsrewrite=5.6.7.8".to_string(),
        "||rewrite-cancelled.example^$dnsrewrite=1.2.3.4".to_string(),
        "@@||rewrite-cancelled.example^$dnsrewrite".to_string(),
        "||rewrite-important-cancelled.example^$dnsrewrite=9.9.9.9".to_string(),
        "@@||rewrite-important-cancelled.example^$dnsrewrite,important".to_string(),
    ];
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    // Both A values are returned in one synthesized answer.
    let resp = pipeline
        .handle(
            rewrite_query("rewrite-pipeline.example.", RecordType::A),
            client.clone(),
        )
        .await
        .unwrap();
    let a_values: Vec<_> = resp
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect();
    assert_eq!(
        a_values,
        vec![
            std::net::Ipv4Addr::new(1, 2, 3, 4),
            std::net::Ipv4Addr::new(5, 6, 7, 8)
        ]
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "a rewrite must not query upstream"
    );

    // The bare `@@...$dnsrewrite` exception cancels the rewrite and the
    // query is resolved normally.
    let resp = pipeline
        .handle(
            rewrite_query("rewrite-cancelled.example.", RecordType::A),
            client.clone(),
        )
        .await
        .unwrap();
    assert_eq!(resp.answers.len(), 1);
    assert!(
        matches!(resp.answers[0].data, RData::A(A(ip)) if ip == std::net::Ipv4Addr::new(203, 0, 113, 9))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // An `$important` cancellation-only exception outranks a standard
    // rewrite, so the query also resolves upstream.
    let resp = pipeline
        .handle(
            rewrite_query("rewrite-important-cancelled.example.", RecordType::A),
            client,
        )
        .await
        .unwrap();
    assert_eq!(resp.answers.len(), 1);
    assert!(
        matches!(resp.answers[0].data, RData::A(A(ip)) if ip == std::net::Ipv4Addr::new(203, 0, 113, 9))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_pipeline_rewrite_matches_query_type_without_upstream() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.custom_rules = vec![
        "||rewrite-type-pipeline.example^$dnsrewrite=1.2.3.4".to_string(),
        "||rewrite-cname-pipeline.example^$dnsrewrite=cname.example.net".to_string(),
    ];
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    // The rewrite answers an A question and never queries upstream.
    let resp = pipeline
        .handle(
            rewrite_query("rewrite-type-pipeline.example.", RecordType::A),
            client.clone(),
        )
        .await
        .unwrap();
    assert_eq!(resp.answers.len(), 1);
    assert!(
        matches!(resp.answers[0].data, RData::A(A(ip)) if ip == std::net::Ipv4Addr::new(1, 2, 3, 4))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Other qtypes match the rule set but have no applicable value: the
    // answer is NOERROR/NODATA, not an upstream fallback.
    for qtype in [RecordType::AAAA, RecordType::TXT] {
        let resp = pipeline
            .handle(
                rewrite_query("rewrite-type-pipeline.example.", qtype),
                client.clone(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.metadata.response_code,
            ResponseCode::NoError,
            "{qtype:?}"
        );
        assert!(
            resp.answers.is_empty(),
            "{qtype:?} must be NODATA instead of querying upstream: {:?}",
            resp.answers
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "{qtype:?} must not query upstream"
        );
    }

    // A CNAME rewrite answers any question type.
    let resp = pipeline
        .handle(
            rewrite_query("rewrite-cname-pipeline.example.", RecordType::TXT),
            client,
        )
        .await
        .unwrap();
    assert_eq!(resp.answers.len(), 1);
    assert!(
        matches!(&resp.answers[0].data, RData::CNAME(cname) if cname.0.to_ascii().trim_end_matches('.') == "cname.example.net")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A local rewrite owner configured for a single type is authoritative for
/// the name: other query types are answered with NOERROR/NODATA and never
/// reach upstream. An exception client still falls through.
#[tokio::test]
async fn test_local_rewrite_owner_returns_nodata_for_unconfigured_types() {
    use sito_rewrites::{RewriteEntryConfig, RewriteTable, RewritesConfig};
    use std::sync::atomic::Ordering;

    let rewrites = RewriteTable::new(RewritesConfig {
        auto_ptr: false,
        ttl: 60,
        entries: vec![RewriteEntryConfig {
            domain: "printer.lan".to_string(),
            r#type: "A".to_string(),
            answer: "192.168.1.50".to_string(),
            exception_clients: vec!["127.0.0.9".to_string()],
        }],
    });
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.fail_closed = false;
    let (pipeline, calls, temp_dir) = test_pipeline_with_rewrites(config, rewrites).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let resp = pipeline
        .handle(rewrite_query("printer.lan.", RecordType::A), client.clone())
        .await
        .unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert_eq!(resp.answers.len(), 1);
    assert!(
        matches!(resp.answers[0].data, RData::A(A(ip)) if ip == std::net::Ipv4Addr::new(192, 168, 1, 50))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    for qtype in [RecordType::AAAA, RecordType::TXT, RecordType::HTTPS] {
        let resp = pipeline
            .handle(rewrite_query("printer.lan.", qtype), client.clone())
            .await
            .unwrap();
        assert_eq!(
            resp.metadata.response_code,
            ResponseCode::NoError,
            "{qtype:?} must be NOERROR/NODATA"
        );
        assert!(
            resp.answers.is_empty(),
            "{qtype:?} must be NODATA instead of querying upstream: {:?}",
            resp.answers
        );
        assert_eq!(resp.metadata.id, 42, "{qtype:?} must echo the query ID");
        assert_eq!(resp.queries.len(), 1, "{qtype:?} must echo the question");
        assert_eq!(
            resp.queries[0].name(),
            &Name::from_str("printer.lan.").unwrap(),
            "{qtype:?} must echo the query name"
        );
        assert_eq!(resp.queries[0].query_type(), qtype);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "{qtype:?} must not query upstream"
        );
    }

    // An exception client bypasses the local rewrite and resolves upstream.
    let excepted = ClientContext::new("127.0.0.9".parse().unwrap());
    let resp = pipeline
        .handle(rewrite_query("printer.lan.", RecordType::A), excepted)
        .await
        .unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert!(
        matches!(resp.answers[0].data, RData::A(A(ip)) if ip == std::net::Ipv4Addr::new(203, 0, 113, 9)),
        "an excepted client must reach upstream: {:?}",
        resp.answers
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Local TXT rewrites split long and multi-byte values into valid
/// character-strings and survive encode/decode. Empty TXT entries are rejected
/// by config validation and skipped by table construction (covered in
/// `sito-rewrites`).
#[tokio::test]
async fn test_local_rewrite_txt_values_are_chunked() {
    use sito_rewrites::{RewriteEntryConfig, RewriteTable, RewritesConfig};

    let ascii = "a".repeat(300);
    let mut unicode = "b".repeat(254);
    unicode.push('é');
    let rewrites = RewriteTable::new(RewritesConfig {
        auto_ptr: false,
        ttl: 60,
        entries: vec![
            RewriteEntryConfig {
                domain: "long.lan".to_string(),
                r#type: "TXT".to_string(),
                answer: ascii.clone(),
                exception_clients: Vec::new(),
            },
            RewriteEntryConfig {
                domain: "utf8.lan".to_string(),
                r#type: "TXT".to_string(),
                answer: unicode.clone(),
                exception_clients: Vec::new(),
            },
        ],
    });
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.fail_closed = false;
    let (pipeline, _calls, temp_dir) = test_pipeline_with_rewrites(config, rewrites).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    for (domain, expected) in [("long.lan.", ascii), ("utf8.lan.", unicode)] {
        let resp = pipeline
            .handle(rewrite_query(domain, RecordType::TXT), client.clone())
            .await
            .unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        let RData::TXT(txt) = &resp.answers[0].data else {
            panic!("{domain} must answer TXT");
        };
        let strings = txt
            .txt_data
            .iter()
            .map(|chunk| String::from_utf8(chunk.to_vec()).expect("valid UTF-8"))
            .collect::<Vec<_>>();
        assert!(
            strings.iter().all(|chunk| chunk.len() <= 255),
            "{domain} chunks must fit one character-string"
        );
        assert_eq!(strings.concat(), expected, "{domain} must round-trip");

        let encoded = sito_proto::encode_message(&resp)
            .unwrap_or_else(|error| panic!("{domain} TXT response must encode: {error}"));
        let decoded = sito_proto::decode_message(&encoded)
            .unwrap_or_else(|error| panic!("{domain} TXT response must decode: {error}"));
        assert_eq!(decoded.metadata.id, resp.metadata.id);
        assert_eq!(
            decoded.answers.len(),
            1,
            "{domain} must survive encode/decode"
        );
    }

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Safe-search rewriting only applies to address/HTTPS lookups; other query
/// types must resolve normally.
#[tokio::test]
async fn test_safe_search_rewrite_is_limited_to_address_and_https_qtypes() {
    use sito_clients::{ClientEntryConfig, ClientGroupConfig, ClientsConfig};
    use sito_rewrites::{RewriteTable, RewritesConfig};
    use sito_upstream::{BootstrapResolver, UpstreamManager};
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    let (mock_addr, calls) = spawn_mock_upstream(None).await;
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = true;
    config.filtering.fail_closed = false;
    config.filtering.lists.clear();
    config.filtering.custom_rules.clear();
    config.upstream.servers = vec![mock_addr.to_string()];

    let clients = ClientsConfig {
        entries: vec![ClientEntryConfig {
            name: "kid".to_string(),
            ids: vec!["127.0.0.1".to_string()],
            group: "kids".to_string(),
            ignore_query_log: false,
            ignore_stats: false,
            use_global_upstreams: true,
            upstreams: None,
            upstream_weights: Default::default(),
            trusted: false,
        }],
        groups: HashMap::from([(
            "kids".to_string(),
            ClientGroupConfig {
                safe_search: true,
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let validator = sito_dnssec::DnssecValidator::from_config(&config.dns.dnssec);
    let (pipeline, temp_dir) = build_test_pipeline_with_rewrites(
        config,
        upstream,
        validator,
        clients,
        RewriteTable::new(RewritesConfig::default()),
    )
    .await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    for qtype in [RecordType::A, RecordType::AAAA, RecordType::HTTPS] {
        let resp = pipeline
            .handle(rewrite_query("google.com.", qtype), client.clone())
            .await
            .unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(
            resp.answers.iter().any(|record| {
                matches!(&record.data, RData::CNAME(cname)
                    if cname.0.to_ascii().trim_end_matches('.') == "forcesafesearch.google.com")
            }),
            "{qtype:?} must be safe-search rewritten: {:?}",
            resp.answers
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "{qtype:?} must not query upstream"
        );
    }

    let mut expected_calls = 0;
    for qtype in [RecordType::TXT, RecordType::MX, RecordType::CNAME] {
        let resp = pipeline
            .handle(rewrite_query("google.com.", qtype), client.clone())
            .await
            .unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(
            !resp.answers.iter().any(|record| {
                matches!(&record.data, RData::CNAME(cname)
                    if cname.0.to_ascii().trim_end_matches('.') == "forcesafesearch.google.com")
            }),
            "{qtype:?} must not be safe-search rewritten: {:?}",
            resp.answers
        );
        expected_calls += 1;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            expected_calls,
            "{qtype:?} must resolve upstream"
        );
    }

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Collects candidates exactly like [`DnsPipeline::handle`] does and
/// compares the resulting verdicts with the engine's own `evaluate*`
/// wrappers. This guards the WP-18 single-collection refactor against
/// normalization drift and ADR-0007 precedence changes.
#[tokio::test]
async fn test_candidate_path_matches_engine_and_preserves_precedence() {
    let temp_dir =
        std::env::temp_dir().join(format!("sito-pipeline-filter-test-{}", std::process::id()));
    let config = FilteringConfig {
        custom_rules: vec![
            "||blocked.example^".to_string(),
            "@@||sub.blocked.example^".to_string(),
            "||important.sub.blocked.example^$important".to_string(),
            "@@||special.important.sub.blocked.example^$important".to_string(),
            "||xn--mnchen-3ya.de^".to_string(),
        ],
        ..Default::default()
    };
    let engine = HostsFilterEngine::init(config, temp_dir.clone()).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    for domain in [
        "blocked.example.",
        "sub.blocked.example.",
        "important.sub.blocked.example.",
        "special.important.sub.blocked.example.",
        "allowed.example.",
    ] {
        let qname = Name::from_str(domain).unwrap();
        let snapshot = engine.snapshot();
        let normalized = normalized_query_domain(&qname);
        let mut candidates = FilterCandidates::default();
        snapshot.allowlist.collect_candidates(
            &normalized,
            &snapshot.interner,
            &mut candidates.allow,
        );
        snapshot.blocklist.collect_candidates(
            &normalized,
            &snapshot.interner,
            &mut candidates.block,
        );

        let expected_important = engine.evaluate_important(&qname, RecordType::A, &client);
        let actual_important = snapshot.evaluate_important_candidates(
            &normalized,
            RecordType::A,
            &client,
            &candidates.allow,
            &candidates.block,
        );
        assert_eq!(
            expected_important.is_some(),
            actual_important.is_some(),
            "{domain}: important outcome presence"
        );
        if let (Some(expected), Some(actual)) = (&expected_important, &actual_important) {
            assert_eq!(expected.is_blocked(), actual.is_blocked(), "{domain}");
            assert_eq!(expected.is_allowed(), actual.is_allowed(), "{domain}");
        }

        let expected_standard = engine.evaluate_standard(&qname, RecordType::A, &client);
        let actual_standard = snapshot.evaluate_standard_candidates(
            &normalized,
            RecordType::A,
            &client,
            &candidates.allow,
            &candidates.block,
        );
        assert_eq!(
            expected_standard.is_blocked(),
            actual_standard.is_blocked(),
            "{domain}"
        );
        assert_eq!(
            expected_standard.is_allowed(),
            actual_standard.is_allowed(),
            "{domain}"
        );
    }

    // ADR-0007 precedence spot checks.
    let standard_block = Name::from_str("blocked.example.").unwrap();
    assert!(
        engine
            .evaluate_standard(&standard_block, RecordType::A, &client)
            .is_blocked()
    );
    let important_allow = Name::from_str("special.important.sub.blocked.example.").unwrap();
    let snapshot = engine.snapshot();
    let normalized = normalized_query_domain(&important_allow);
    let mut candidates = FilterCandidates::default();
    snapshot
        .allowlist
        .collect_candidates(&normalized, &snapshot.interner, &mut candidates.allow);
    snapshot
        .blocklist
        .collect_candidates(&normalized, &snapshot.interner, &mut candidates.block);
    let important = snapshot
        .evaluate_important_candidates(
            &normalized,
            RecordType::A,
            &client,
            &candidates.allow,
            &candidates.block,
        )
        .expect("important allow must match");
    assert!(important.is_allowed());

    // IDNA/punycode names must normalize exactly like the engine does.
    let idn = Name::from_utf8("münchen.de").unwrap();
    assert_eq!(normalized_query_domain(&idn), "xn--mnchen-3ya.de");
    let snapshot = engine.snapshot();
    let normalized = normalized_query_domain(&idn);
    let mut candidates = FilterCandidates::default();
    snapshot
        .allowlist
        .collect_candidates(&normalized, &snapshot.interner, &mut candidates.allow);
    snapshot
        .blocklist
        .collect_candidates(&normalized, &snapshot.interner, &mut candidates.block);
    assert!(
        snapshot
            .evaluate_standard_candidates(
                &normalized,
                RecordType::A,
                &client,
                &candidates.allow,
                &candidates.block,
            )
            .is_blocked(),
        "IDN query must match the punycode rule"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Spawns a UDP mock upstream that answers every query with an A record and
/// (dishonestly) AD=1, counting upstream calls. When `fail` is set and
/// true, the mock answers `SERVFAIL` instead so callers can exercise the
/// pipeline failure path and then recover by clearing the flag.
async fn spawn_mock_upstream(
    fail: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::sync::atomic::AtomicUsize;

    let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_socket.local_addr().unwrap();
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let call_counter = std::sync::Arc::clone(&calls);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
            if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                call_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let failing = fail
                    .as_ref()
                    .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst));
                let mut resp =
                    Message::new(query.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = if failing {
                    ResponseCode::ServFail
                } else {
                    ResponseCode::NoError
                };
                // A compromised upstream: AD=1 without any signature.
                resp.metadata.authentic_data = true;
                resp.queries = query.queries.clone();
                if !failing && let Some(question) = query.queries.first() {
                    resp.answers.push(Record::from_rdata(
                        question.name().clone(),
                        300,
                        RData::A(A(MOCK_UPSTREAM_A)),
                    ));
                }
                let encoded = sito_proto::encode_message(&resp).unwrap();
                let _ = mock_socket.send_to(&encoded, src).await;
            }
        }
    });
    (mock_addr, calls)
}

/// Builds a pipeline around `upstream` with the standard test registries.
/// A group-only filter configuration must resolve normal queries and block
/// only the group's rule. Before the fix, the empty global source set made
/// the engine unavailable and the pipeline SERVFAILed every client.
#[tokio::test]
async fn test_group_only_filter_configuration_resolves_end_to_end() {
    use sito_clients::{ClientEntryConfig, ClientGroupConfig, ClientsConfig};
    use sito_upstream::{BootstrapResolver, UpstreamManager};
    use std::collections::HashMap;

    let (mock_addr, calls) = spawn_mock_upstream(None).await;
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = true;
    config.filtering.fail_closed = true;
    config.filtering.lists.clear();
    config.filtering.custom_rules.clear();
    config.upstream.servers = vec![mock_addr.to_string()];

    let clients = ClientsConfig {
        entries: vec![ClientEntryConfig {
            name: "kid".to_string(),
            ids: vec!["127.0.0.1".to_string()],
            group: "kids".to_string(),
            ignore_query_log: false,
            ignore_stats: false,
            use_global_upstreams: true,
            upstreams: None,
            upstream_weights: Default::default(),
            trusted: false,
        }],
        groups: HashMap::from([(
            "kids".to_string(),
            ClientGroupConfig {
                custom_rules: vec!["||fortnite.example^".to_string()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let validator = sito_dnssec::DnssecValidator::from_config(&config.dns.dnssec);
    let (pipeline, temp_dir) =
        build_test_pipeline_with_clients(config, upstream, validator, clients).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let blocked = pipeline
        .handle(
            rewrite_query("fortnite.example.", RecordType::A),
            client.clone(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.metadata.response_code, ResponseCode::NoError);
    assert!(
        blocked.answers.iter().any(
            |record| matches!(record.data, RData::A(A(ip)) if ip == std::net::Ipv4Addr::UNSPECIFIED)
        ),
        "the group custom rule must block: {blocked:?}"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a blocked group query must not reach upstream"
    );

    let allowed = pipeline
        .handle(rewrite_query("example.org.", RecordType::A), client)
        .await
        .unwrap();
    assert_eq!(
        allowed.metadata.response_code,
        ResponseCode::NoError,
        "a group-only filter must not SERVFAIL unrelated queries"
    );
    assert_eq!(allowed.answers.len(), 1);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// B1: a client that opted out of the global upstreams must never fall back
/// to them. During a config apply the client policy can observe a generation
/// whose scoped manager map has no entry for the key; that must fail closed
/// instead of silently resolving through the global upstreams.
#[tokio::test]
async fn test_scoped_client_with_missing_generation_map_servfails_without_global_upstream() {
    use sito_clients::{ClientEntryConfig, ClientsConfig};
    use sito_upstream::{BootstrapResolver, UpstreamManager};
    use std::sync::atomic::Ordering;

    let (mock_addr, calls) = spawn_mock_upstream(None).await;
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = false;
    config.filtering.fail_closed = false;
    config.filtering.lists.clear();
    config.filtering.custom_rules.clear();
    config.upstream.servers = vec![mock_addr.to_string()];

    let mut clients = ClientsConfig::default();
    clients.entries.push(ClientEntryConfig {
        name: "scoped".to_string(),
        ids: vec!["127.0.0.1".to_string()],
        group: "default".to_string(),
        ignore_query_log: false,
        ignore_stats: false,
        use_global_upstreams: false,
        upstreams: Some(vec!["192.0.2.53".to_string()]),
        upstream_weights: Default::default(),
        trusted: false,
    });

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let validator = sito_dnssec::DnssecValidator::from_config(&config.dns.dnssec);
    // The scoped map is deliberately empty: no manager was published for the
    // client's upstream key in this generation.
    let (pipeline, temp_dir) =
        build_test_pipeline_with_clients(config, upstream, validator, clients).await;

    let resp = pipeline
        .handle(
            rewrite_query("scoped-missing.example.", RecordType::A),
            ClientContext::new("127.0.0.1".parse().unwrap()),
        )
        .await
        .expect("a fail-closed SERVFAIL is still a response");

    assert_eq!(
        resp.metadata.response_code,
        ResponseCode::ServFail,
        "a scoped client with no manager must fail closed"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the global upstream must not answer for a scoped client"
    );
    assert_eq!(
        pipeline.cache.weighted_size(),
        0,
        "a failed-closed query must not populate the cache"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Deferred D3: a CNAME target blocked by a global standard rule stays
/// blocked when the client's group has a `$dnsrewrite` for the same
/// target. The rewrite cannot be applied to an already-resolved CNAME
/// target, so it must be treated as a no-match instead of suppressing the
/// block. A group allow still overrides the global block, and an important
/// rewrite must fall through to the standard checks rather than acting as
/// a real allow.
#[tokio::test]
async fn test_cname_target_group_rewrite_does_not_suppress_global_block_end_to_end() {
    use sito_clients::{ClientEntryConfig, ClientGroupConfig, ClientsConfig};
    use sito_upstream::{BootstrapResolver, UpstreamManager};
    use std::collections::HashMap;

    let (mock_addr, _calls) = spawn_mock_upstream(None).await;
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = true;
    config.filtering.fail_closed = false;
    config.filtering.lists.clear();
    config.filtering.custom_rules = vec!["||blocked-target.example^".to_string()];
    config.upstream.servers = vec![mock_addr.to_string()];

    let clients = ClientsConfig {
        entries: vec![
            ClientEntryConfig {
                name: "kid".to_string(),
                ids: vec!["127.0.0.1".to_string()],
                group: "kids".to_string(),
                ignore_query_log: false,
                ignore_stats: false,
                use_global_upstreams: true,
                upstreams: None,
                upstream_weights: Default::default(),
                trusted: false,
            },
            ClientEntryConfig {
                name: "friend".to_string(),
                ids: vec!["127.0.0.2".to_string()],
                group: "friends".to_string(),
                ignore_query_log: false,
                ignore_stats: false,
                use_global_upstreams: true,
                upstreams: None,
                upstream_weights: Default::default(),
                trusted: false,
            },
            ClientEntryConfig {
                name: "important-kid".to_string(),
                ids: vec!["127.0.0.3".to_string()],
                group: "important_kids".to_string(),
                ignore_query_log: false,
                ignore_stats: false,
                use_global_upstreams: true,
                upstreams: None,
                upstream_weights: Default::default(),
                trusted: false,
            },
        ],
        groups: HashMap::from([
            (
                "kids".to_string(),
                ClientGroupConfig {
                    custom_rules: vec![
                        "||blocked-target.example^$dnsrewrite=192.0.2.10".to_string(),
                    ],
                    ..Default::default()
                },
            ),
            (
                "friends".to_string(),
                ClientGroupConfig {
                    custom_rules: vec!["@@||blocked-target.example^".to_string()],
                    ..Default::default()
                },
            ),
            (
                "important_kids".to_string(),
                ClientGroupConfig {
                    custom_rules: vec![
                        "||blocked-target.example^$dnsrewrite=192.0.2.10,important".to_string(),
                    ],
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let validator = sito_dnssec::DnssecValidator::from_config(&config.dns.dnssec);
    let (pipeline, temp_dir) =
        build_test_pipeline_with_clients(config, upstream, validator, clients).await;

    let mut response = Message::new(42, MessageType::Response, OpCode::Query);
    response.queries.push(hickory_proto::op::Query::query(
        Name::from_str("alias.example.").unwrap(),
        RecordType::A,
    ));
    response.answers.push(Record::from_rdata(
        Name::from_str("alias.example.").unwrap(),
        300,
        RData::CNAME(CNAME(Name::from_str("blocked-target.example.").unwrap())),
    ));

    let snapshot = pipeline.runtime.snapshot();
    let mut kid = ClientContext::new("127.0.0.1".parse().unwrap());
    let kid_policy = snapshot.clients.resolve(&mut kid, snapshot.clients.now());
    assert!(
        pipeline.cname_target_blocked(&response, RecordType::A, &kid, &kid_policy),
        "a group rewrite must not suppress a global block on a CNAME target"
    );

    let mut important_kid = ClientContext::new("127.0.0.3".parse().unwrap());
    let important_kid_policy = snapshot
        .clients
        .resolve(&mut important_kid, snapshot.clients.now());
    assert!(
        pipeline.cname_target_blocked(
            &response,
            RecordType::A,
            &important_kid,
            &important_kid_policy,
        ),
        "an important rewrite must fall through to the standard block"
    );

    let mut friend = ClientContext::new("127.0.0.2".parse().unwrap());
    let friend_policy = snapshot
        .clients
        .resolve(&mut friend, snapshot.clients.now());
    assert!(
        !pipeline.cname_target_blocked(&response, RecordType::A, &friend, &friend_policy),
        "a group allow must still override the global block"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Deferred D3 follow-up: candidate order is structural, so a
/// `$dnsrewrite` can precede a block for the same CNAME target in one
/// snapshot. The block must still be detected independently of the
/// rewrite verdict.
#[tokio::test]
async fn test_cname_target_same_snapshot_rewrite_before_block_still_blocks() {
    use sito_upstream::{BootstrapResolver, UpstreamManager};

    let (mock_addr, _calls) = spawn_mock_upstream(None).await;
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = true;
    config.filtering.fail_closed = false;
    config.filtering.lists.clear();
    config.filtering.custom_rules = vec![
        "||blocked-target.example^$dnsrewrite=192.0.2.10".to_string(),
        "||blocked-target.example^".to_string(),
    ];
    config.upstream.servers = vec![mock_addr.to_string()];

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let (pipeline, temp_dir) = build_test_pipeline(config, upstream).await;

    let mut response = Message::new(43, MessageType::Response, OpCode::Query);
    response.queries.push(hickory_proto::op::Query::query(
        Name::from_str("alias.example.").unwrap(),
        RecordType::A,
    ));
    response.answers.push(Record::from_rdata(
        Name::from_str("alias.example.").unwrap(),
        300,
        RData::CNAME(CNAME(Name::from_str("blocked-target.example.").unwrap())),
    ));

    let snapshot = pipeline.runtime.snapshot();
    let mut client = ClientContext::new("127.0.0.1".parse().unwrap());
    let policy = snapshot
        .clients
        .resolve(&mut client, snapshot.clients.now());
    assert!(
        pipeline.cname_target_blocked(&response, RecordType::A, &client, &policy),
        "a rewrite that precedes a block must not hide the block"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Deferred D3 follow-up: the same-snapshot ordering problem applies to the
/// `$important` tier. An important rewrite before an important block must
/// not hide the block on the CNAME-target path.
#[tokio::test]
async fn test_cname_target_same_snapshot_important_rewrite_before_block_still_blocks() {
    use sito_upstream::{BootstrapResolver, UpstreamManager};

    let (mock_addr, _calls) = spawn_mock_upstream(None).await;
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = true;
    config.filtering.fail_closed = false;
    config.filtering.lists.clear();
    config.filtering.custom_rules = vec![
        "||blocked-target.example^$dnsrewrite=192.0.2.10,important".to_string(),
        "||blocked-target.example^$important".to_string(),
    ];
    config.upstream.servers = vec![mock_addr.to_string()];

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let (pipeline, temp_dir) = build_test_pipeline(config, upstream).await;

    let mut response = Message::new(44, MessageType::Response, OpCode::Query);
    response.queries.push(hickory_proto::op::Query::query(
        Name::from_str("alias.example.").unwrap(),
        RecordType::A,
    ));
    response.answers.push(Record::from_rdata(
        Name::from_str("alias.example.").unwrap(),
        300,
        RData::CNAME(CNAME(Name::from_str("blocked-target.example.").unwrap())),
    ));

    let snapshot = pipeline.runtime.snapshot();
    let mut client = ClientContext::new("127.0.0.1".parse().unwrap());
    let policy = snapshot
        .clients
        .resolve(&mut client, snapshot.clients.now());
    assert!(
        pipeline.cname_target_blocked(&response, RecordType::A, &client, &policy),
        "an important rewrite that precedes an important block must not hide the block"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A group custom rule must not mask a configured global list that failed
/// to load: a non-group client gets SERVFAIL (fail closed), not allow-all.
#[tokio::test]
async fn test_group_rule_does_not_mask_failed_global_source_end_to_end() {
    use sito_clients::{ClientEntryConfig, ClientGroupConfig, ClientsConfig};
    use sito_core::config::FilterListConfig;
    use sito_upstream::{BootstrapResolver, UpstreamManager};
    use std::collections::HashMap;

    let (mock_addr, calls) = spawn_mock_upstream(None).await;
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = true;
    config.filtering.fail_closed = true;
    config.filtering.custom_rules.clear();
    config.filtering.lists = vec![FilterListConfig {
        name: "dead".to_string(),
        url: "http://127.0.0.1:1/blocklist.txt".to_string(),
        enabled: true,
        refresh_hours: None,
    }];
    config.upstream.servers = vec![mock_addr.to_string()];

    let clients = ClientsConfig {
        entries: vec![ClientEntryConfig {
            name: "kid".to_string(),
            ids: vec!["127.0.0.1".to_string()],
            group: "kids".to_string(),
            ignore_query_log: false,
            ignore_stats: false,
            use_global_upstreams: true,
            upstreams: None,
            upstream_weights: Default::default(),
            trusted: false,
        }],
        groups: HashMap::from([(
            "kids".to_string(),
            ClientGroupConfig {
                custom_rules: vec!["||fortnite.example^".to_string()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let validator = sito_dnssec::DnssecValidator::from_config(&config.dns.dnssec);
    let (pipeline, temp_dir) =
        build_test_pipeline_with_clients(config, upstream, validator, clients).await;

    // 127.0.0.2 does not match the group entry.
    let response = pipeline
        .handle(
            rewrite_query("unrelated.example.", RecordType::A),
            ClientContext::new("127.0.0.2".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::ServFail,
        "a failed global source must fail closed even when a group rule exists"
    );
    assert!(
        response.answers.is_empty(),
        "fail-closed responses must not leak an unfiltered answer"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "fail-closed must stop before the upstream"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Builds a client entry with every unrelated field at its test default.
fn policy_entry(name: &str, ip: &str, group: &str) -> sito_clients::ClientEntryConfig {
    sito_clients::ClientEntryConfig {
        name: name.to_string(),
        ids: vec![ip.to_string()],
        group: group.to_string(),
        ignore_query_log: false,
        ignore_stats: false,
        use_global_upstreams: true,
        upstreams: None,
        upstream_weights: Default::default(),
        trusted: false,
    }
}

/// Builds a pipeline from global custom rules and a client registry, backed by
/// the counting mock upstream used by the precedence matrix tests.
async fn policy_pipeline(
    global_rules: &[&str],
    clients: sito_clients::ClientsConfig,
) -> (
    DnsPipeline,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::path::PathBuf,
) {
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = true;
    config.filtering.fail_closed = false;
    config.filtering.lists.clear();
    config.filtering.custom_rules = global_rules
        .iter()
        .map(|rule| (*rule).to_string())
        .collect();
    policy_pipeline_with_config(config, clients).await
}

async fn policy_pipeline_with_config(
    mut config: Config,
    clients: sito_clients::ClientsConfig,
) -> (
    DnsPipeline,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::path::PathBuf,
) {
    use sito_upstream::{BootstrapResolver, UpstreamManager};

    let (mock_addr, calls) = spawn_mock_upstream(None).await;
    config.upstream.servers = vec![mock_addr.to_string()];

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let validator = sito_dnssec::DnssecValidator::from_config(&config.dns.dnssec);
    let (pipeline, temp_dir) =
        build_test_pipeline_with_clients(config, upstream, validator, clients).await;
    (pipeline, calls, temp_dir)
}

/// A-record addresses in a response, in answer order.
fn policy_a_values(response: &Message) -> Vec<std::net::Ipv4Addr> {
    response
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect()
}

const MOCK_UPSTREAM_A: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 9);

/// P2-25: within the standard tier the rank is `Allow > Rewrite > Block` and
/// the per-group overlay wins ties. A group standard `$dnsrewrite` therefore
/// overrides a global standard block for group members only.
#[tokio::test]
async fn test_policy_group_rewrite_overrides_global_block_end_to_end() {
    use sito_clients::{ClientGroupConfig, ClientsConfig};
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    let clients = ClientsConfig {
        entries: vec![policy_entry("kid", "127.0.0.1", "kids")],
        groups: HashMap::from([(
            "kids".to_string(),
            ClientGroupConfig {
                custom_rules: vec!["||overlay.example^$dnsrewrite=192.0.2.10".to_string()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    let (pipeline, calls, temp_dir) = policy_pipeline(&["||overlay.example^"], clients).await;

    let group = pipeline
        .handle(
            rewrite_query("overlay.example.", RecordType::A),
            ClientContext::new("127.0.0.1".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(group.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        policy_a_values(&group),
        vec![std::net::Ipv4Addr::new(192, 0, 2, 10)],
        "a group standard rewrite must override the global standard block"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "a rewritten query must not reach upstream"
    );

    let default = pipeline
        .handle(
            rewrite_query("overlay.example.", RecordType::A),
            ClientContext::new("127.0.0.2".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        policy_a_values(&default),
        vec![std::net::Ipv4Addr::UNSPECIFIED],
        "a default client must still get the global standard block"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// `$important` outranks the whole standard tier, so a global important block
/// beats a group standard `$dnsrewrite` for every client.
#[tokio::test]
async fn test_policy_global_important_block_beats_group_rewrite_end_to_end() {
    use sito_clients::{ClientGroupConfig, ClientsConfig};
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    let clients = ClientsConfig {
        entries: vec![policy_entry("kid", "127.0.0.1", "kids")],
        groups: HashMap::from([(
            "kids".to_string(),
            ClientGroupConfig {
                custom_rules: vec!["||pinned.example^$dnsrewrite=192.0.2.10".to_string()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    let (pipeline, calls, temp_dir) =
        policy_pipeline(&["||pinned.example^$important"], clients.clone()).await;

    for ip in ["127.0.0.1", "127.0.0.2"] {
        let response = pipeline
            .handle(
                rewrite_query("pinned.example.", RecordType::A),
                ClientContext::new(ip.parse().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(
            policy_a_values(&response),
            vec![std::net::Ipv4Addr::UNSPECIFIED],
            "a global important block must beat a group standard rewrite for {ip}"
        );
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "an important block must stop before upstream"
    );

    // Positive control: without the important block, the same group rule
    // rewrites locally, so the block above is attributable to the tier, not a
    // broken rewrite.
    let (control, control_calls, control_temp_dir) = policy_pipeline(&[], clients).await;
    let rewritten = control
        .handle(
            rewrite_query("pinned.example.", RecordType::A),
            ClientContext::new("127.0.0.1".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        policy_a_values(&rewritten),
        vec![std::net::Ipv4Addr::new(192, 0, 2, 10)],
        "without the important block the group rewrite must apply"
    );
    assert_eq!(
        control_calls.load(Ordering::SeqCst),
        0,
        "the positive-control rewrite must not reach upstream"
    );

    let _ = tokio::fs::remove_dir_all(&control_temp_dir).await;
    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Within the important tier `Allow > Block` and the group overlay wins ties:
/// a group important exception clears a global important block for its members
/// while the default client stays blocked.
#[tokio::test]
async fn test_policy_group_important_allow_beats_global_important_block_end_to_end() {
    use sito_clients::{ClientGroupConfig, ClientsConfig};
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    let clients = ClientsConfig {
        entries: vec![policy_entry("kid", "127.0.0.1", "kids")],
        groups: HashMap::from([(
            "kids".to_string(),
            ClientGroupConfig {
                custom_rules: vec!["@@||allowance.example^$important".to_string()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    let (pipeline, calls, temp_dir) =
        policy_pipeline(&["||allowance.example^$important"], clients).await;

    let group = pipeline
        .handle(
            rewrite_query("allowance.example.", RecordType::A),
            ClientContext::new("127.0.0.1".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        policy_a_values(&group),
        vec![MOCK_UPSTREAM_A],
        "a group important allow must clear the global important block"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let default = pipeline
        .handle(
            rewrite_query("allowance.example.", RecordType::A),
            ClientContext::new("127.0.0.2".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        policy_a_values(&default),
        vec![std::net::Ipv4Addr::UNSPECIFIED],
        "the global important block must still apply to a default client"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A global important exception outranks a group important block: both the
/// group member and the default client resolve upstream.
#[tokio::test]
async fn test_policy_global_important_allow_beats_group_important_block_end_to_end() {
    use sito_clients::{ClientGroupConfig, ClientsConfig};
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    let clients = ClientsConfig {
        entries: vec![policy_entry("kid", "127.0.0.1", "kids")],
        groups: HashMap::from([(
            "kids".to_string(),
            ClientGroupConfig {
                custom_rules: vec!["||clearance.example^$important".to_string()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    let (pipeline, calls, temp_dir) =
        policy_pipeline(&["@@||clearance.example^$important"], clients.clone()).await;

    // Use distinct names so the second lookup cannot be served from the cache.
    for (ip, name) in [
        ("127.0.0.1", "clearance.example."),
        ("127.0.0.2", "sub.clearance.example."),
    ] {
        let response = pipeline
            .handle(
                rewrite_query(name, RecordType::A),
                ClientContext::new(ip.parse().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(
            policy_a_values(&response),
            vec![MOCK_UPSTREAM_A],
            "a global important allow must beat a group important block for {ip}"
        );
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "both clients must resolve upstream"
    );

    // Positive control: without the global important allow, the same group
    // important block does block its member, so the allow above is real.
    let (control, control_calls, control_temp_dir) = policy_pipeline(&[], clients).await;
    let blocked = control
        .handle(
            rewrite_query("clearance.example.", RecordType::A),
            ClientContext::new("127.0.0.1".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        policy_a_values(&blocked),
        vec![std::net::Ipv4Addr::UNSPECIFIED],
        "without the global important allow the group important block must apply"
    );
    assert_eq!(
        control_calls.load(Ordering::SeqCst),
        0,
        "the positive-control block must stop before upstream"
    );

    let _ = tokio::fs::remove_dir_all(&control_temp_dir).await;
    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// `$denyallow` on a global rule scopes the block: the owner is blocked and
/// the allow-listed subdomain passes to upstream.
#[tokio::test]
async fn test_policy_global_denyallow_scope_end_to_end() {
    use sito_clients::ClientsConfig;
    use std::sync::atomic::Ordering;

    let (pipeline, calls, temp_dir) = policy_pipeline(
        &["||denyallow.example^$denyallow=allowed.denyallow.example"],
        ClientsConfig::default(),
    )
    .await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let denied = pipeline
        .handle(
            rewrite_query("denyallow.example.", RecordType::A),
            client.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        policy_a_values(&denied),
        vec![std::net::Ipv4Addr::UNSPECIFIED],
        "the rule owner must be blocked"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let allowed = pipeline
        .handle(
            rewrite_query("allowed.denyallow.example.", RecordType::A),
            client,
        )
        .await
        .unwrap();
    assert_eq!(
        policy_a_values(&allowed),
        vec![MOCK_UPSTREAM_A],
        "a $denyallow-listed subdomain must pass to upstream"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// `$client=name` only matches a registry-authenticated identity: a raw DoH
/// path id carrying the same name must not satisfy the rule.
#[tokio::test]
async fn test_policy_client_scope_requires_authenticated_identity_end_to_end() {
    use sito_clients::ClientsConfig;
    use std::sync::atomic::Ordering;

    let clients = ClientsConfig {
        entries: vec![policy_entry("laptop", "127.0.0.1", "default")],
        ..Default::default()
    };
    let (pipeline, calls, temp_dir) =
        policy_pipeline(&["||scoped-client.example^$client=laptop"], clients).await;

    let authenticated = pipeline
        .handle(
            rewrite_query("scoped-client.example.", RecordType::A),
            ClientContext::new("127.0.0.1".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        policy_a_values(&authenticated),
        vec![std::net::Ipv4Addr::UNSPECIFIED],
        "a registry-authenticated name must satisfy $client"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let raw_id = pipeline
        .handle(
            rewrite_query("scoped-client.example.", RecordType::A),
            ClientContext::with_id("127.0.0.2".parse().unwrap(), "laptop"),
        )
        .await
        .unwrap();
    assert_eq!(
        policy_a_values(&raw_id),
        vec![MOCK_UPSTREAM_A],
        "a wire-claimed raw id must not satisfy $client"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

async fn build_test_pipeline(
    config: Config,
    upstream: std::sync::Arc<UpstreamManager>,
) -> (DnsPipeline, std::path::PathBuf) {
    let validator = sito_dnssec::DnssecValidator::from_config(&config.dns.dnssec);
    build_test_pipeline_with_validator(config, upstream, validator).await
}

/// Builds a pipeline with a caller-supplied DNSSEC validator (used by
/// tests that need a specific trust anchor).
async fn build_test_pipeline_with_validator(
    config: Config,
    upstream: std::sync::Arc<UpstreamManager>,
    dnssec: sito_dnssec::DnssecValidator,
) -> (DnsPipeline, std::path::PathBuf) {
    build_test_pipeline_with_clients(
        config,
        upstream,
        dnssec,
        sito_clients::ClientsConfig::default(),
    )
    .await
}

/// Builds a pipeline with an explicit client registry, compiling group
/// rule sets from it (used by the group-only end-to-end test).
async fn build_test_pipeline_with_clients(
    config: Config,
    upstream: std::sync::Arc<UpstreamManager>,
    dnssec: sito_dnssec::DnssecValidator,
    clients: sito_clients::ClientsConfig,
) -> (DnsPipeline, std::path::PathBuf) {
    use sito_rewrites::{RewriteTable, RewritesConfig};

    build_test_pipeline_with_rewrites(
        config,
        upstream,
        dnssec,
        clients,
        RewriteTable::new(RewritesConfig::default()),
    )
    .await
}

/// Builds a pipeline with explicit client and rewrite configuration.
async fn build_test_pipeline_with_rewrites(
    mut config: Config,
    upstream: std::sync::Arc<UpstreamManager>,
    dnssec: sito_dnssec::DnssecValidator,
    clients: sito_clients::ClientsConfig,
    rewrites: sito_rewrites::RewriteTable,
) -> (DnsPipeline, std::path::PathBuf) {
    use sito_clients::{ClientRegistry, ParentalRegistry, ServiceRegistry};
    use sito_filter::HostsFilterEngine;
    use std::sync::atomic::AtomicUsize;

    let temp_dir = std::env::temp_dir().join(format!(
        "sito-pipeline-audit6-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();
    config.server.data_dir = temp_dir.clone();
    config.dns.cache.enabled = true;

    let cache = std::sync::Arc::new(DnsCache::new(config.dns.cache.clone()));
    let group_rules = sito_runtime::group_rule_sets(&clients);
    let filter = std::sync::Arc::new(
        HostsFilterEngine::init_with_observer_and_group_sources(
            config.filtering.clone(),
            config.server.data_dir.clone(),
            None,
            group_rules.clone(),
        )
        .await,
    );
    filter.set_group_rules(group_rules);
    let pipeline = DnsPipeline::new(
        std::sync::Arc::new(ArcSwap::new(std::sync::Arc::new(config.clone()))),
        filter,
        cache,
        upstream,
        std::sync::Arc::new(dnssec),
        std::sync::Arc::new(ArcSwap::new(std::sync::Arc::new(ClientRegistry::new(
            clients,
        )))),
        std::sync::Arc::new(
            ParentalRegistry::try_bundled().expect("bundled parental lists must load"),
        ),
        std::sync::Arc::new(ServiceRegistry::try_bundled().expect("bundled services must load")),
        std::sync::Arc::new(ArcSwap::new(std::sync::Arc::new(rewrites))),
        std::sync::Arc::new(AtomicUsize::new(0)),
    );
    (pipeline, temp_dir)
}

/// Builds a pipeline backed by the default successful UDP mock upstream.
async fn test_pipeline(
    mut config: Config,
) -> (
    DnsPipeline,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::path::PathBuf,
) {
    use sito_upstream::{BootstrapResolver, UpstreamManager};

    let (mock_addr, calls) = spawn_mock_upstream(None).await;
    config.upstream.servers = vec![mock_addr.to_string()];
    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let (pipeline, temp_dir) = build_test_pipeline(config, upstream).await;
    (pipeline, calls, temp_dir)
}

/// Builds a pipeline backed by the default successful UDP mock upstream and a
/// caller-supplied local rewrite table.
async fn test_pipeline_with_rewrites(
    mut config: Config,
    rewrites: sito_rewrites::RewriteTable,
) -> (
    DnsPipeline,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::path::PathBuf,
) {
    use sito_upstream::{BootstrapResolver, UpstreamManager};

    let (mock_addr, calls) = spawn_mock_upstream(None).await;
    config.upstream.servers = vec![mock_addr.to_string()];
    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let validator = sito_dnssec::DnssecValidator::from_config(&config.dns.dnssec);
    let (pipeline, temp_dir) = build_test_pipeline_with_rewrites(
        config,
        upstream,
        validator,
        sito_clients::ClientsConfig::default(),
        rewrites,
    )
    .await;
    (pipeline, calls, temp_dir)
}

/// Builds a pipeline whose mock upstream fails while `fail` is true.
async fn test_pipeline_with_failure_toggle(
    mut config: Config,
    fail: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> (
    DnsPipeline,
    String,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::path::PathBuf,
) {
    use sito_upstream::{BootstrapResolver, UpstreamManager};

    let (mock_addr, calls) = spawn_mock_upstream(Some(std::sync::Arc::clone(&fail))).await;
    let server = mock_addr.to_string();
    config.upstream.servers = vec![server.clone()];
    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let (pipeline, temp_dir) = build_test_pipeline(config, upstream).await;
    (pipeline, server, calls, temp_dir)
}

/// Attaches metrics (and an in-memory query log writer) to a test pipeline.
async fn with_test_metrics(pipeline: DnsPipeline) -> (DnsPipeline, sito_stats::MetricsRegistry) {
    let stats_db = sito_stats::StatsDb::in_memory().await.unwrap();
    let writer = sito_stats::QueryLogWriter::spawn(stats_db, 100);
    let metrics = sito_stats::MetricsRegistry::new("test", "test");
    let pipeline = pipeline.with_stats(writer.sender(), metrics.clone());
    (pipeline, metrics)
}

/// Like [`with_test_metrics`], but also exposes the live query-log stream so
/// a test can prove a denied query creates no entry.
async fn with_test_metrics_and_log(
    pipeline: DnsPipeline,
) -> (
    DnsPipeline,
    sito_stats::MetricsRegistry,
    tokio::sync::broadcast::Receiver<sito_stats::QueryLogEntry>,
) {
    let stats_db = sito_stats::StatsDb::in_memory().await.unwrap();
    let writer = sito_stats::QueryLogWriter::spawn(stats_db, 100);
    let sender = writer.sender();
    let receiver = sender.subscribe();
    let metrics = sito_stats::MetricsRegistry::new("test", "test");
    let pipeline = pipeline.with_stats(sender, metrics.clone());
    (pipeline, metrics, receiver)
}

/// Reads the `sito_cache_size_bytes` gauge from the rendered exposition.
fn cache_size_gauge(metrics: &sito_stats::MetricsRegistry) -> i64 {
    metrics
        .render_prometheus()
        .lines()
        .find_map(|line| line.strip_prefix("sito_cache_size_bytes "))
        .expect("cache size gauge is rendered")
        .trim()
        .parse()
        .expect("cache size gauge is an integer")
}

/// D-12: a failing upstream is labelled by its configured name, lowers that
/// server's health gauge immediately, and recovers to 1 after a success.
/// No failure may ever be recorded under the legacy `upstream="all"` label.
#[tokio::test]
async fn test_pipeline_upstream_metrics_attribution_and_recovery() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;
    let fail = std::sync::Arc::new(AtomicBool::new(true));
    let (pipeline, server, calls, temp_dir) =
        test_pipeline_with_failure_toggle(config, std::sync::Arc::clone(&fail)).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("metrics-recovery.example.").unwrap();

    let resp = pipeline
        .handle(
            rewrite_query("metrics-recovery.example.", RecordType::A),
            client.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.metadata.response_code,
        ResponseCode::ServFail,
        "the failing upstream must surface SERVFAIL"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(&format!(
            "sito_upstream_errors_total{{upstream=\"{server}\",kind=\"bad_response\"}} 1"
        )),
        "error must be attributed to the configured server: {rendered}"
    );
    assert!(
        rendered.contains(&format!("sito_upstream_health{{upstream=\"{server}\"}} 0")),
        "a failed query must set that server's health gauge to 0: {rendered}"
    );
    assert!(
        !rendered.contains(r#"upstream="all""#),
        "the legacy aggregate label must never be emitted: {rendered}"
    );

    // Recover: the next successful query resets the same server's gauge.
    fail.store(false, Ordering::SeqCst);
    let resp = pipeline
        .handle(rewrite_query(&name.to_ascii(), RecordType::A), client)
        .await
        .unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(&format!("sito_upstream_health{{upstream=\"{server}\"}} 1")),
        "a success must recover the server's health gauge: {rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "sito_upstream_errors_total{{upstream=\"{server}\",kind=\"bad_response\"}} 1"
        )),
        "the error counter is monotonic and keeps the attributed label: {rendered}"
    );
    assert!(!rendered.contains(r#"upstream="all""#));
    assert!(!rendered.contains("unattributed"));

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// WP-2.7: the pipeline records one RTT and one error/health update per
/// candidate attempt, so a failed first candidate is visible even though the
/// second candidate resolves the query.
#[tokio::test]
async fn test_pipeline_records_per_attempt_upstream_metrics() {
    use sito_upstream::{BootstrapResolver, UpstreamManager};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;

    let (live_addr, _live_calls) = spawn_mock_upstream(None).await;
    // Bound but never read/answered: the first candidate times out.
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();
    config.upstream.servers = vec![blackhole_addr.to_string(), live_addr.to_string()];
    config.upstream.timeout_ms = 300;

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .expect("two IP-literal upstreams must build"),
    );
    let (pipeline, temp_dir) = build_test_pipeline(config, upstream).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let resp = pipeline
        .handle(rewrite_query("per-attempt.example.", RecordType::A), client)
        .await
        .unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);

    let failed = blackhole_addr.to_string();
    let winner = live_addr.to_string();
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(&format!(
            "sito_upstream_errors_total{{upstream=\"{failed}\",kind=\"timeout\"}} 1"
        )),
        "the failed attempt must be recorded with its own error kind: {rendered}"
    );
    assert!(
        rendered.contains(&format!("sito_upstream_health{{upstream=\"{failed}\"}} 0")),
        "the failed attempt must set its own health to 0: {rendered}"
    );
    assert!(
        rendered.contains(&format!("sito_upstream_health{{upstream=\"{winner}\"}} 1")),
        "the winning attempt must set its own health to 1: {rendered}"
    );
    for name in [&failed, &winner] {
        assert!(
            rendered.contains(&format!(
                "sito_upstream_rtt_seconds_count{{upstream=\"{name}\"}} 1"
            )),
            "each attempt must contribute its own RTT sample: {rendered}"
        );
        assert!(
            !rendered.contains(&format!(
                "sito_upstream_cancelled_total{{upstream=\"{name}\"}}"
            )),
            "a failover failure is not a cancellation: {rendered}"
        );
    }
    assert!(
        !rendered.contains(r#"upstream="all""#),
        "no aggregate/stale label may appear: {rendered}"
    );

    drop(blackhole);
    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// G2: a parallel loser cancelled by the winner increments only
/// `sito_upstream_cancelled_total`. It contributes no RTT sample, no error
/// series and no health update, because it never answered and never failed.
#[tokio::test]
async fn test_pipeline_records_cancelled_metric_without_health_or_rtt() {
    use sito_upstream::{BootstrapResolver, UpstreamManager};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;

    let (live_addr, _live_calls) = spawn_mock_upstream(None).await;
    // Bound but never read/answered: this candidate is still in flight when
    // the live candidate wins the race.
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();
    config.upstream.strategy = sito_core::config::UpstreamStrategy::Parallel;
    config.upstream.servers = vec![blackhole_addr.to_string(), live_addr.to_string()];
    config.upstream.timeout_ms = 500;

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .expect("two IP-literal upstreams must build"),
    );
    let (pipeline, temp_dir) = build_test_pipeline(config, upstream).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let resp = pipeline
        .handle(rewrite_query("cancelled.example.", RecordType::A), client)
        .await
        .unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::NoError);

    let loser = blackhole_addr.to_string();
    let winner = live_addr.to_string();
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(&format!(
            "sito_upstream_cancelled_total{{upstream=\"{loser}\"}} 1"
        )),
        "the cancelled loser must increment only the cancelled counter: {rendered}"
    );
    assert!(
        !rendered.contains(&format!(
            "sito_upstream_cancelled_total{{upstream=\"{winner}\"}}"
        )),
        "the winner was not cancelled: {rendered}"
    );
    assert!(
        !rendered.contains(&format!(
            "sito_upstream_rtt_seconds_count{{upstream=\"{loser}\"}}"
        )),
        "a cancelled attempt has no usable RTT sample: {rendered}"
    );
    assert!(
        !rendered.contains(&format!("sito_upstream_health{{upstream=\"{loser}\"}}")),
        "a cancelled attempt must not change health: {rendered}"
    );
    assert!(
        !rendered.contains(&format!("sito_upstream_errors_total{{upstream=\"{loser}\"")),
        "a cancellation is not an error: {rendered}"
    );
    assert!(
        rendered.contains(&format!(
            "sito_upstream_rtt_seconds_count{{upstream=\"{winner}\"}} 1"
        )),
        "the winner still reports its RTT sample: {rendered}"
    );
    assert!(
        rendered.contains(&format!("sito_upstream_health{{upstream=\"{winner}\"}} 1")),
        "the winner still reports healthy: {rendered}"
    );

    drop(blackhole);
    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// An upstream that never answers, used by the parallel-timeout pipeline test.
struct HangingUpstream;

#[async_trait::async_trait]
impl sito_upstream::Upstream for HangingUpstream {
    async fn resolve(&self, _msg: &Message) -> Result<Message, sito_core::error::UpstreamError> {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        Err(sito_core::error::UpstreamError::Timeout)
    }
}

/// G2: an overall parallel timeout reports every in-flight candidate as
/// cancelled and still records the final timeout error exactly once, under the
/// constant `unattributed` label, with no health or RTT series.
#[tokio::test]
async fn test_pipeline_parallel_timeout_counts_cancelled_and_final_timeout_once() {
    use sito_core::config::UpstreamStrategy;
    use sito_upstream::UpstreamManager;

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;

    let manager = UpstreamManager::with_upstreams(
        vec![
            ("hang-a".to_string(), std::sync::Arc::new(HangingUpstream)),
            ("hang-b".to_string(), std::sync::Arc::new(HangingUpstream)),
        ],
        UpstreamStrategy::Parallel,
        std::time::Duration::from_millis(60),
    );
    let (pipeline, temp_dir) = build_test_pipeline(config, std::sync::Arc::new(manager)).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let resp = pipeline
        .handle(rewrite_query("timeout.example.", RecordType::A), client)
        .await
        .unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);

    let rendered = metrics.render_prometheus();
    for name in ["hang-a", "hang-b"] {
        assert!(
            rendered.contains(&format!(
                "sito_upstream_cancelled_total{{upstream=\"{name}\"}} 1"
            )),
            "every timed-out candidate must be counted as cancelled: {rendered}"
        );
        assert!(
            !rendered.contains(&format!(
                "sito_upstream_rtt_seconds_count{{upstream=\"{name}\"}}"
            )),
            "a cancelled candidate has no RTT sample: {rendered}"
        );
        assert!(
            !rendered.contains(&format!("sito_upstream_health{{upstream=\"{name}\"}}")),
            "a cancelled candidate must not change health: {rendered}"
        );
        assert!(
            !rendered.contains(&format!("sito_upstream_errors_total{{upstream=\"{name}\"")),
            "a cancellation is not an error: {rendered}"
        );
    }
    let timeout_samples = |rendered: &str| -> Vec<u64> {
        rendered
            .lines()
            .filter_map(|line| {
                line.strip_prefix(
                    "sito_upstream_errors_total{upstream=\"unattributed\",kind=\"timeout\"} ",
                )
                .map(|value| value.parse().expect("counter value must be numeric"))
            })
            .collect()
    };
    assert_eq!(
        timeout_samples(&rendered),
        vec![1],
        "the overall timeout must be counted exactly once: {rendered}"
    );

    // Positive control: the assertion above reads the sample value, so a
    // second count must be observable as `2` instead of still matching a
    // prefix of the same single line.
    metrics.inc_upstream_errors("unattributed", "timeout");
    assert_eq!(
        timeout_samples(&metrics.render_prometheus()),
        vec![2],
        "the final-timeout assertion must detect a double count"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// G2: a fully failed parallel race is not a cancellation. Every candidate
/// fails on its own, so each attempt is an ordinary error and
/// `sito_upstream_cancelled_total` stays empty (default zero sample only).
#[tokio::test]
async fn test_pipeline_parallel_all_failures_are_errors_without_cancellation() {
    use sito_core::config::UpstreamStrategy;
    use sito_upstream::{BootstrapResolver, UpstreamManager};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;

    let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (first_addr, _first_calls) = spawn_mock_upstream(Some(std::sync::Arc::clone(&fail))).await;
    let (second_addr, _second_calls) =
        spawn_mock_upstream(Some(std::sync::Arc::clone(&fail))).await;
    config.upstream.strategy = UpstreamStrategy::Parallel;
    config.upstream.servers = vec![first_addr.to_string(), second_addr.to_string()];
    config.upstream.timeout_ms = 500;

    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .expect("two IP-literal upstreams must build"),
    );
    let (pipeline, temp_dir) = build_test_pipeline(config, upstream).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let resp = pipeline
        .handle(rewrite_query("all-fail.example.", RecordType::A), client)
        .await
        .unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);

    let rendered = metrics.render_prometheus();
    for addr in [first_addr, second_addr] {
        let name = addr.to_string();
        assert!(
            rendered.contains(&format!(
                "sito_upstream_errors_total{{upstream=\"{name}\",kind=\"bad_response\"}} 1"
            )),
            "each failed candidate must be an ordinary error: {rendered}"
        );
        assert!(
            rendered.contains(&format!("sito_upstream_health{{upstream=\"{name}\"}} 0")),
            "each failed candidate is unhealthy: {rendered}"
        );
    }
    let cancelled: Vec<&str> = rendered
        .lines()
        .filter(|line| line.starts_with("sito_upstream_cancelled_total{"))
        .collect();
    assert_eq!(
        cancelled,
        vec!["sito_upstream_cancelled_total{upstream=\"default\"} 0"],
        "a fully failed race must not report any cancellation: {rendered}"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// P2-57: every per-query metric family honours the client's `ignore_stats`
/// policy, not just the query counters. The test renders the exposition after
/// driving one ignored and one normal client through the same cache, upstream,
/// stale, anti-DoH and identification paths.
#[tokio::test]
async fn test_ignore_stats_gates_all_per_query_metric_families() {
    use sito_clients::{ClientEntryConfig, ClientsConfig};
    use sito_upstream::{BootstrapResolver, UpstreamManager};
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut config = Config::default();
    config.filtering.enabled = true;
    config.filtering.custom_rules = vec!["||never-match.invalid^".to_string()];
    config.filtering.anti_doh_bypass = "block_all".to_string();
    config.dns.dnssec.validate = false;
    config.dns.cache.enabled = true;
    config.dns.cache.min_ttl = 1;
    config.dns.cache.max_ttl = 1;
    config.dns.cache.negative_ttl_max = 1;
    config.dns.cache.serve_stale_hours = 1;
    config.upstream.timeout_ms = 300;

    let fail = std::sync::Arc::new(AtomicBool::new(false));
    let (mock_addr, _calls) = spawn_mock_upstream(Some(std::sync::Arc::clone(&fail))).await;
    let server = mock_addr.to_string();
    config.upstream.servers = vec![server.clone()];
    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );

    let clients = ClientsConfig {
        entries: vec![
            ClientEntryConfig {
                name: "ignored-client".to_string(),
                ids: vec!["10.0.0.1".to_string()],
                group: "default".to_string(),
                ignore_query_log: false,
                ignore_stats: true,
                use_global_upstreams: true,
                upstreams: None,
                upstream_weights: Default::default(),
                trusted: false,
            },
            ClientEntryConfig {
                name: "normal-client".to_string(),
                ids: vec!["10.0.0.2".to_string()],
                group: "default".to_string(),
                ignore_query_log: false,
                ignore_stats: false,
                use_global_upstreams: true,
                upstreams: None,
                upstream_weights: Default::default(),
                trusted: false,
            },
        ],
        ..Default::default()
    };
    let validator = DnssecValidator::from_config(&config.dns.dnssec);
    let (pipeline, temp_dir) =
        build_test_pipeline_with_clients(config, upstream, validator, clients).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let ignored = ClientContext::new("10.0.0.1".parse().unwrap());
    let normal = ClientContext::new("10.0.0.2".parse().unwrap());

    // Miss -> hit for the normal client; the ignored client's miss and
    // upstream success must not be counted.
    pipeline
        .handle(
            rewrite_query("ignored-ok.example.", RecordType::A),
            ignored.clone(),
        )
        .await
        .unwrap();
    pipeline
        .handle(
            rewrite_query("normal-ok.example.", RecordType::A),
            normal.clone(),
        )
        .await
        .unwrap();
    pipeline
        .handle(
            rewrite_query("normal-ok.example.", RecordType::A),
            normal.clone(),
        )
        .await
        .unwrap();

    // Failure attribution: only the normal client's failure is observable.
    fail.store(true, Ordering::SeqCst);
    let ignored_failure = pipeline
        .handle(
            rewrite_query("ignored-fail.example.", RecordType::A),
            ignored.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        ignored_failure.metadata.response_code,
        ResponseCode::ServFail
    );
    let normal_failure = pipeline
        .handle(
            rewrite_query("normal-fail.example.", RecordType::A),
            normal.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        normal_failure.metadata.response_code,
        ResponseCode::ServFail
    );

    // Seed one stale entry per client and leave the fresh window.
    for (id, name) in [
        (21u16, "ignored-stale.example."),
        (22, "normal-stale.example."),
    ] {
        let query = rewrite_query(name, RecordType::A);
        let mut cached = Message::response(id, OpCode::Query);
        cached.queries = query.queries.clone();
        cached.answers.push(Record::from_rdata(
            Name::from_str(name).unwrap(),
            1,
            RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, id as u8))),
        ));
        pipeline
            .cache
            .insert_with_status(&query, &cached, ValidationStatus::Unchecked)
            .await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    pipeline
        .handle(
            rewrite_query("ignored-stale.example.", RecordType::A),
            ignored.clone(),
        )
        .await
        .unwrap();
    let stale = pipeline
        .handle(
            rewrite_query("normal-stale.example.", RecordType::A),
            normal.clone(),
        )
        .await
        .unwrap();
    assert_eq!(stale.metadata.response_code, ResponseCode::NoError);

    // Anti-DoH bypass is blocked before the cache/upstream path for both
    // clients; only the normal client's counter may move.
    pipeline
        .handle(rewrite_query("dns.google.", RecordType::A), ignored)
        .await
        .unwrap();
    pipeline
        .handle(rewrite_query("dns.google.", RecordType::A), normal)
        .await
        .unwrap();

    let rendered = metrics.render_prometheus();
    let series = |needle: &str| -> u64 {
        rendered
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(' ')?;
                (name == needle).then(|| value.parse::<u64>().unwrap())
            })
            .unwrap_or_else(|| panic!("missing {needle} in:\n{rendered}"))
    };

    assert_eq!(
        metrics.get_queries_and_blocked().0,
        5,
        "only the normal client's five queries are counted: {rendered}"
    );
    assert_eq!(
        series(r#"sito_clients_identified_total{method="identified"}"#),
        5,
        "identification must be gated: {rendered}"
    );
    assert_eq!(
        series("sito_cache_misses_total"),
        3,
        "normal misses: success, failure and stale lookup: {rendered}"
    );
    assert_eq!(
        series("sito_cache_hits_total"),
        2,
        "the normal client's repeat and stale serve are the only cache hits: {rendered}"
    );
    assert_eq!(
        series("sito_cache_stale_served_total"),
        1,
        "the ignored client's stale serve must not be counted: {rendered}"
    );
    assert_eq!(
        series("sito_doh_bypass_blocked_total"),
        1,
        "the ignored client's anti-DoH block must not be counted: {rendered}"
    );
    assert_eq!(
        series(&format!(
            r#"sito_upstream_rtt_seconds_count{{upstream="{server}"}}"#
        )),
        3,
        "one RTT per normal success/failure/stale attempt: {rendered}"
    );
    assert_eq!(
        series(&format!(
            r#"sito_upstream_errors_total{{upstream="{server}",kind="bad_response"}}"#
        )),
        2,
        "the normal failure and stale lookup are the only attributed errors: {rendered}"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// D-12: failures that cannot be attributed to one configured server use
/// the constant `unattributed` label and must not write a health gauge.
#[tokio::test]
async fn test_pipeline_unattributed_upstream_label_is_constant() {
    use sito_core::config::UpstreamStrategy;
    use sito_upstream::UpstreamManager;

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;
    let upstream = std::sync::Arc::new(UpstreamManager::with_upstreams(
        Vec::new(),
        UpstreamStrategy::Failover,
        std::time::Duration::from_millis(500),
    ));
    let (pipeline, temp_dir) = build_test_pipeline(config, upstream).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    for id in 1..=2 {
        let name = format!("unattributed-{id}.example.");
        let resp = pipeline
            .handle(rewrite_query(&name, RecordType::A), client.clone())
            .await
            .unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);
    }

    let rendered = metrics.render_prometheus();
    assert!(
        rendered
            .contains(r#"sito_upstream_errors_total{upstream="unattributed",kind="all_down"} 2"#),
        "unattributable failures must use the constant `unattributed` label: {rendered}"
    );
    assert!(
        !rendered.contains(r#"sito_upstream_health{upstream="unattributed""#),
        "an unattributed failure must not write a health gauge: {rendered}"
    );
    assert!(!rendered.contains(r#"upstream="all""#));
    assert_eq!(
        rendered.matches(r#"upstream="unattributed""#).count(),
        1,
        "`unattributed` is one constant series, not a per-query label: {rendered}"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

fn do_query(id: u16, name: &Name) -> Message {
    let mut query = Message::new(id, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    query.set_edns(edns);
    query
}

#[tokio::test]
async fn test_opcode_notimp_and_edns_badvers() {
    let config = Config::default();
    let (pipeline, _calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("example.com.").unwrap();

    let mut notify = Message::new(1, MessageType::Query, OpCode::Notify);
    notify
        .queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));
    let resp = pipeline.handle(notify, client.clone()).await.unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::NotImp);
    assert_eq!(resp.metadata.op_code, OpCode::Notify);

    let mut update = Message::new(2, MessageType::Query, OpCode::Update);
    update
        .queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));
    let resp = pipeline.handle(update, client.clone()).await.unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::NotImp);

    let mut v1 = Message::new(3, MessageType::Query, OpCode::Query);
    v1.queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));
    let mut edns = Edns::new();
    edns.set_version(1);
    edns.set_dnssec_ok(true);
    v1.set_edns(edns);
    let resp = pipeline.handle(v1, client).await.unwrap();
    assert_eq!(resp.metadata.response_code, ResponseCode::BADVERS);
    let resp_edns = resp.edns.expect("BADVERS must carry an OPT record");
    assert_eq!(resp_edns.version(), 0);
    assert!(
        resp_edns.options().options.is_empty(),
        "BADVERS response must not echo EDNS options: {:?}",
        resp_edns.options().options
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_do_client_gets_insecure_cache_hit_with_ad_zero() {
    let mut config = Config::default();
    config.filtering.enabled = false;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("unsigned.example.").unwrap();
    let query = do_query(11, &name);

    let mut cached = Message::response(11, OpCode::Query);
    cached.queries = query.queries.clone();
    cached.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 11))),
    ));
    cached.metadata.authentic_data = false;
    pipeline
        .cache
        .insert_with_status(&query, &cached, ValidationStatus::Insecure)
        .await;

    let resp = pipeline.handle(query, client.clone()).await.unwrap();
    assert_eq!(resp.answers.len(), 1);
    assert!(
        !resp.metadata.authentic_data,
        "Insecure entries must serve AD=0"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a DO=1 client must hit the Insecure cache entry instead of re-querying"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_do_client_never_served_unchecked_cache_entry() {
    let mut config = Config::default();
    config.filtering.enabled = false;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("unchecked.example.").unwrap();
    let query = do_query(12, &name);

    let mut cached = Message::response(12, OpCode::Query);
    cached.queries = query.queries.clone();
    cached.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 12))),
    ));
    // Forged: an entry cached without validation must never be trusted.
    cached.metadata.authentic_data = true;
    pipeline
        .cache
        .insert_with_status(&query, &cached, ValidationStatus::Unchecked)
        .await;

    let resp = pipeline.handle(query, client.clone()).await.unwrap();
    assert!(
        calls.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "an Unchecked entry must not be served while validation is active"
    );
    assert!(
        !resp.metadata.authentic_data,
        "the upstream AD bit must be replaced by local validation"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A fresh `Indeterminate` entry is not an authenticated decision (in
/// log-only mode a Bogus result is recorded that way). While validation is
/// active it must force re-resolution instead of being served, so strict
/// mode can return SERVFAIL.
#[tokio::test]
async fn test_do_client_never_served_indeterminate_cache_entry() {
    let mut config = Config::default();
    config.filtering.enabled = false;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("indeterminate.example.").unwrap();
    let query = do_query(18, &name);

    let mut cached = Message::response(18, OpCode::Query);
    cached.queries = query.queries.clone();
    cached.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 18))),
    ));
    pipeline
        .cache
        .insert_with_status(&query, &cached, ValidationStatus::Indeterminate)
        .await;

    let resp = pipeline.handle(query, client).await.unwrap();
    assert!(
        calls.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "an Indeterminate entry must not be served while validation is active"
    );
    assert!(
        !resp.metadata.authentic_data,
        "an inconclusive entry must never assert AD"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// RFC 8767 stale answers are not revalidated. An entry cached without
/// local validation (`Unchecked`) must never be served to a client while
/// validation is active, even when the upstream is down.
#[tokio::test]
async fn test_stale_unchecked_entry_is_not_served_under_validation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.cache.serve_stale_hours = 1;
    config.dns.cache.min_ttl = 1;
    config.dns.cache.max_ttl = 1;
    config.dns.cache.negative_ttl_max = 1;
    let fail = std::sync::Arc::new(AtomicBool::new(true));
    let (pipeline, _server, calls, temp_dir) =
        test_pipeline_with_failure_toggle(config, fail).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("stale-unchecked.example.").unwrap();
    let query = do_query(15, &name);

    let mut cached = Message::response(15, OpCode::Query);
    cached.queries = query.queries.clone();
    cached.answers.push(Record::from_rdata(
        name.clone(),
        1,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 15))),
    ));
    pipeline
        .cache
        .insert_with_status(&query, &cached, ValidationStatus::Unchecked)
        .await;

    // Let the entry leave the fresh window so only the stale path can
    // answer it.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let resp = pipeline.handle(query, client).await.unwrap();
    assert_eq!(
        resp.metadata.response_code,
        ResponseCode::ServFail,
        "a stale Unchecked entry must not bypass active validation"
    );
    assert!(
        resp.answers.is_empty(),
        "the rejected stale answer must not leak records"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A stale `Indeterminate` entry is not an authenticated decision: it may
/// be an inconclusive answer (or, in log-only mode, a Bogus result cached
/// as Indeterminate). It must not be served to a validating client while
/// the upstream is down.
#[tokio::test]
async fn test_stale_indeterminate_entry_is_not_served_under_validation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.cache.serve_stale_hours = 1;
    config.dns.cache.min_ttl = 1;
    config.dns.cache.max_ttl = 1;
    config.dns.cache.negative_ttl_max = 1;
    let fail = std::sync::Arc::new(AtomicBool::new(true));
    let (pipeline, _server, calls, temp_dir) =
        test_pipeline_with_failure_toggle(config, fail).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("stale-indeterminate.example.").unwrap();
    let query = do_query(16, &name);

    let mut cached = Message::response(16, OpCode::Query);
    cached.queries = query.queries.clone();
    cached.answers.push(Record::from_rdata(
        name.clone(),
        1,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 16))),
    ));
    pipeline
        .cache
        .insert_with_status(&query, &cached, ValidationStatus::Indeterminate)
        .await;

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let resp = pipeline.handle(query, client).await.unwrap();
    assert_eq!(
        resp.metadata.response_code,
        ResponseCode::ServFail,
        "a stale Indeterminate entry must not be served to a validating client"
    );
    assert!(
        resp.answers.is_empty(),
        "the rejected stale answer must not leak records"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Builds a pipeline whose mock upstream answers every query with a signed A
/// RRset whose signature inception is beyond the accepted clock skew, so
/// validation reaches a deterministic `Bogus` decision without a key fetch.
///
/// Returns the pipeline, the upstream call counter, the temp dir, and the
/// qname that the mock answers.
async fn test_pipeline_with_bogus_signed_upstream(
    mut config: Config,
    mode: DnssecMode,
    clients: sito_clients::ClientsConfig,
) -> (
    DnsPipeline,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::path::PathBuf,
    Name,
) {
    use hickory_proto::dnssec::TrustAnchors;
    use hickory_proto::dnssec::rdata::{DNSSECRData, RRSIG};
    use hickory_proto::rr::{DNSClass, LowerName, RecordData, RecordSet};
    use sito_proto::rdata::SOA;
    use sito_upstream::{BootstrapResolver, UpstreamManager};
    use std::sync::atomic::AtomicUsize;

    let (origin, dnskey, signer) = sito_dnssec::test_util::create_test_signer("bogus.example.");
    let qname = Name::from_str("bogus.example.").unwrap();
    let answer = Record::from_rdata(
        qname.clone(),
        300,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 200))),
    );
    let mut set = RecordSet::new(qname.clone(), RecordType::A, 300);
    set.insert(answer.clone(), 0);
    // Signature window starts after `now + MAX_CLOCK_SKEW`: the validator
    // fails closed as Bogus without needing DNSKEY/DS fetches.
    let inception = time::OffsetDateTime::now_utc() + time::Duration::seconds(400);
    let rrsig =
        RRSIG::from_rrset(&set, DNSClass::IN, inception, &signer).expect("sign future-dated rrset");
    let signature = Record::from_rdata(qname.clone(), 300, rrsig.into_rdata());
    let mut template = Message::new(0, MessageType::Response, OpCode::Query);
    template.metadata.response_code = ResponseCode::NoError;
    template.answers = vec![answer, signature];
    // A negative-style SOA in the authority section makes the "a Bogus
    // SERVFAIL must not carry authority data" assertions non-vacuous: the
    // fail-closed writer has to clear it.
    template.authorities.push(Record::from_rdata(
        origin.clone(),
        300,
        RData::SOA(SOA::new(
            origin.clone(),
            origin.clone(),
            1,
            7200,
            3600,
            1_209_600,
            3600,
        )),
    ));
    template.additionals.push(Record::from_rdata(
        origin.clone(),
        300,
        RData::DNSSEC(DNSSECRData::DNSKEY(dnskey.clone())),
    ));

    let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_socket.local_addr().unwrap();
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let call_counter = std::sync::Arc::clone(&calls);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
            if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                call_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut resp = template.clone();
                resp.metadata.id = query.metadata.id;
                resp.queries = query.queries.clone();
                if let Ok(encoded) = sito_proto::encode_message(&resp) {
                    let _ = mock_socket.send_to(&encoded, src).await;
                }
            }
        }
    });

    config.filtering.enabled = false;
    config.dns.dnssec.mode = match mode {
        DnssecMode::Validate => "validate",
        DnssecMode::LogOnly => "log_only",
        DnssecMode::Disabled => "disabled",
    }
    .to_string();
    config.dns.dnssec.validate = true;
    config.upstream.servers = vec![mock_addr.to_string()];
    let bootstrap = BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );
    let mut anchors = TrustAnchors::empty();
    anchors.insert_with_name(dnskey.public_key(), LowerName::from(&origin));
    let validator = DnssecValidator::new(mode, Vec::new()).with_trust_anchors(anchors);
    let (pipeline, temp_dir) =
        build_test_pipeline_with_clients(config, upstream, validator, clients).await;
    (pipeline, calls, temp_dir, qname)
}

/// P2-57: the per-upstream `sito_dnssec_bogus_total` series honours
/// `ignore_stats`. The validator's cumulative outcome counters are node-wide
/// and intentionally still include both validations.
#[tokio::test]
async fn test_ignore_stats_gates_dnssec_bogus_per_upstream() {
    use sito_clients::{ClientEntryConfig, ClientsConfig};

    let clients = ClientsConfig {
        entries: vec![
            ClientEntryConfig {
                name: "ignored-client".to_string(),
                ids: vec!["10.0.0.1".to_string()],
                group: "default".to_string(),
                ignore_query_log: false,
                ignore_stats: true,
                use_global_upstreams: true,
                upstreams: None,
                upstream_weights: Default::default(),
                trusted: false,
            },
            ClientEntryConfig {
                name: "normal-client".to_string(),
                ids: vec!["10.0.0.2".to_string()],
                group: "default".to_string(),
                ignore_query_log: false,
                ignore_stats: false,
                use_global_upstreams: true,
                upstreams: None,
                upstream_weights: Default::default(),
                trusted: false,
            },
        ],
        ..Default::default()
    };
    let (pipeline, _calls, temp_dir, qname) =
        test_pipeline_with_bogus_signed_upstream(Config::default(), DnssecMode::LogOnly, clients)
            .await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let ignored = ClientContext::new("10.0.0.1".parse().unwrap());
    let normal = ClientContext::new("10.0.0.2".parse().unwrap());

    // LogOnly keeps the answer and caches it as Indeterminate, which is not
    // servable to a validating query; both clients reach the validator.
    let query = do_query(31, &qname);
    let ignored_resp = pipeline.handle(query.clone(), ignored).await.unwrap();
    assert_eq!(ignored_resp.metadata.response_code, ResponseCode::NoError);
    let normal_resp = pipeline.handle(query, normal).await.unwrap();
    assert_eq!(normal_resp.metadata.response_code, ResponseCode::NoError);

    let rendered = metrics.render_prometheus();
    let bogus_series: Vec<&str> = rendered
        .lines()
        .filter(|line| line.starts_with("sito_dnssec_bogus_total{"))
        .collect();
    assert_eq!(
        bogus_series.len(),
        1,
        "only the normal client may create a per-upstream bogus series: {rendered}"
    );
    assert!(
        bogus_series[0].ends_with(" 1"),
        "the normal client's bogus answer must be counted once: {}",
        bogus_series[0]
    );
    assert!(
        rendered.contains(r#"sito_dnssec_validations_total{result="bogus"} 2"#),
        "the node-wide validator counters are shared state: {rendered}"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A strict-mode Bogus result is a fail-closed SERVFAIL. It is cached as
/// `ValidationStatus::Bogus` for a short window, and a repeated query within
/// that window is answered from the cache without another upstream call.
#[tokio::test]
async fn test_strict_bogus_servfail_is_cached_and_served_without_upstream() {
    use std::sync::atomic::Ordering;

    let (pipeline, calls, temp_dir, qname) = test_pipeline_with_bogus_signed_upstream(
        Config::default(),
        DnssecMode::Validate,
        sito_clients::ClientsConfig::default(),
    )
    .await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let first_query = do_query(20, &qname);
    let first = pipeline
        .handle(first_query.clone(), client.clone())
        .await
        .unwrap();
    assert_eq!(first.metadata.response_code, ResponseCode::ServFail);
    assert!(
        first.answers.is_empty(),
        "a Bogus answer must never be served as data"
    );
    assert!(
        first.authorities.is_empty(),
        "a Bogus SERVFAIL must not carry authority data"
    );
    assert!(
        first.additionals.is_empty(),
        "a Bogus SERVFAIL must not carry additional data"
    );
    assert!(
        !first.metadata.authentic_data,
        "a Bogus SERVFAIL must never assert AD"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let (cached, status) = pipeline
        .cache
        .get_for_query_with_status(&first_query)
        .await
        .expect("a strict Bogus SERVFAIL must be cached");
    assert_eq!(status, ValidationStatus::Bogus);
    assert_eq!(cached.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(cached.answers.len(), 0);
    assert!(
        cached.authorities.is_empty(),
        "the cached Bogus entry must not carry authority data"
    );
    assert!(
        cached.additionals.is_empty(),
        "the cached Bogus entry must not carry additional data"
    );
    assert!(
        !cached.metadata.authentic_data,
        "the cached Bogus entry must never assert AD"
    );

    let second = pipeline.handle(do_query(21, &qname), client).await.unwrap();
    assert_eq!(second.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(second.answers.len(), 0);
    assert!(
        second.authorities.is_empty(),
        "a replayed Bogus SERVFAIL must not carry authority data"
    );
    assert!(
        second.additionals.is_empty(),
        "a replayed Bogus SERVFAIL must not carry additional data"
    );
    assert!(
        !second.metadata.authentic_data,
        "a served Bogus SERVFAIL must never assert AD"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the second identical query must be served from the cached Bogus SERVFAIL"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A background prefetch that receives a strict-mode Bogus result must cache
/// the same fail-closed SERVFAIL the foreground path stores. Routing it
/// through the normal insert would be rejected (SERVFAIL is not RFC 2308
/// cacheable), leaving the now-invalid answer servable until it expires.
#[tokio::test]
async fn test_prefetch_strict_bogus_is_cached_as_fail_closed_servfail() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.dns.cache.prefetch = true;
    // A 10 s lifespan makes `should_prefetch` true on the second hit
    // (`remaining <= 10`) while the seeded entry stays fresh long enough for
    // the background refresh to replace it.
    config.dns.cache.min_ttl = 10;
    config.dns.cache.max_ttl = 10;
    let (pipeline, calls, temp_dir, qname) = test_pipeline_with_bogus_signed_upstream(
        config,
        DnssecMode::Validate,
        sito_clients::ClientsConfig::default(),
    )
    .await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    // Seed a servable, near-expiry entry so cache hits trigger the background
    // refresh instead of a foreground upstream resolution.
    let seed_query = do_query(30, &qname);
    let mut seed = Message::response(30, OpCode::Query);
    seed.queries = seed_query.queries.clone();
    seed.answers.push(Record::from_rdata(
        qname.clone(),
        10,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 30))),
    ));
    pipeline
        .cache
        .insert_with_status(&seed_query, &seed, ValidationStatus::Insecure)
        .await;

    // Two cache hits raise the hit counter to the prefetch threshold; the
    // second hit spawns the background refresh through the mock upstream.
    for id in 30..=31 {
        let resp = pipeline
            .handle(do_query(id, &qname), client.clone())
            .await
            .unwrap();
        assert_eq!(
            resp.metadata.response_code,
            ResponseCode::NoError,
            "the foreground keeps serving the seeded entry"
        );
    }

    let mut attempts = 0usize;
    let (cached, status) = loop {
        if let Some((message, status)) = pipeline.cache.get_for_query_with_status(&seed_query).await
            && status == ValidationStatus::Bogus
        {
            break (message, status);
        }
        attempts += 1;
        assert!(
            attempts < 250,
            "the background prefetch never cached a Bogus SERVFAIL (upstream calls: {})",
            calls.load(Ordering::SeqCst)
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };

    assert_eq!(status, ValidationStatus::Bogus);
    assert_eq!(cached.metadata.response_code, ResponseCode::ServFail);
    assert!(
        cached.answers.is_empty(),
        "a prefetched Bogus entry must not carry answer data"
    );
    assert!(
        cached.authorities.is_empty(),
        "a prefetched Bogus entry must not carry authority data"
    );
    assert!(
        cached.additionals.is_empty(),
        "a prefetched Bogus entry must not carry additional data"
    );
    assert!(
        !cached.metadata.authentic_data,
        "a prefetched Bogus entry must never assert AD"
    );
    assert!(
        ede_option_present(&cached),
        "the cached Bogus SERVFAIL must preserve the validator's EDE diagnostic"
    );
    assert_eq!(
        pipeline
            .cache
            .cached_entry_lifespan_secs_for_test(&seed_query)
            .await,
        Some(sito_cache::DNSSEC_BOGUS_CACHE_TTL),
        "the cached Bogus entry must use the 5 s DNSSEC failure window"
    );
    assert!(
        calls.load(Ordering::SeqCst) >= 1,
        "the prefetch must have re-queried the upstream"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A log-only Bogus refresh must not write a `Bogus` entry: it keeps the
/// answer and goes through the normal insert as unservable `Indeterminate`.
#[tokio::test]
async fn test_prefetch_log_only_bogus_is_cached_as_indeterminate() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.dns.cache.prefetch = true;
    config.dns.cache.min_ttl = 10;
    config.dns.cache.max_ttl = 10;
    let (pipeline, calls, temp_dir, qname) = test_pipeline_with_bogus_signed_upstream(
        config,
        DnssecMode::LogOnly,
        sito_clients::ClientsConfig::default(),
    )
    .await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let seed_query = do_query(40, &qname);
    let mut seed = Message::response(40, OpCode::Query);
    seed.queries = seed_query.queries.clone();
    seed.answers.push(Record::from_rdata(
        qname.clone(),
        10,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 40))),
    ));
    pipeline
        .cache
        .insert_with_status(&seed_query, &seed, ValidationStatus::Insecure)
        .await;

    // Two cache hits cross the prefetch threshold and trigger the background
    // refresh through the mock upstream.
    for id in 40..=41 {
        let resp = pipeline
            .handle(do_query(id, &qname), client.clone())
            .await
            .unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    }

    let mut attempts = 0usize;
    let (cached, status) = loop {
        if let Some((message, status)) = pipeline.cache.get_for_query_with_status(&seed_query).await
            && status == ValidationStatus::Indeterminate
        {
            break (message, status);
        }
        attempts += 1;
        assert!(
            attempts < 250,
            "the background prefetch never cached the log-only Bogus answer \
             (upstream calls: {})",
            calls.load(Ordering::SeqCst)
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };

    assert_eq!(status, ValidationStatus::Indeterminate);
    assert_ne!(
        status,
        ValidationStatus::Bogus,
        "a log-only Bogus refresh must never be cached as a fail-closed Bogus entry"
    );
    assert_eq!(cached.metadata.response_code, ResponseCode::NoError);
    assert!(
        !cached.answers.is_empty(),
        "log-only keeps the answer in the prefetched entry"
    );
    assert!(!cached.metadata.authentic_data);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// In log-only mode a Bogus result keeps the answer as an unservable
/// `Indeterminate` entry: it may be cached, but a validating client forces a
/// re-resolution instead of receiving the unvalidated data.
#[tokio::test]
async fn test_log_only_bogus_is_cached_as_indeterminate_and_not_served() {
    use std::sync::atomic::Ordering;

    let (pipeline, calls, temp_dir, qname) = test_pipeline_with_bogus_signed_upstream(
        Config::default(),
        DnssecMode::LogOnly,
        sito_clients::ClientsConfig::default(),
    )
    .await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let first_query = do_query(22, &qname);
    let first = pipeline
        .handle(first_query.clone(), client.clone())
        .await
        .unwrap();
    assert_eq!(first.metadata.response_code, ResponseCode::NoError);
    assert!(!first.answers.is_empty(), "log-only keeps the answer");
    assert!(!first.metadata.authentic_data);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let (_, status) = pipeline
        .cache
        .get_for_query_with_status(&first_query)
        .await
        .expect("the log-only answer must still be cached");
    assert_eq!(status, ValidationStatus::Indeterminate);

    let second = pipeline.handle(do_query(23, &qname), client).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(
        !second.metadata.authentic_data,
        "log-only data must never assert AD"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[test]
fn test_cache_servability_distinguishes_bogus_from_indeterminate() {
    assert!(
        cache_entry_servable(ValidationStatus::Bogus, true),
        "a cached Bogus SERVFAIL is fail-closed and servable"
    );
    assert!(!cache_entry_servable(ValidationStatus::Indeterminate, true));
    assert!(!stale_cache_entry_servable(ValidationStatus::Bogus, true));
    assert!(!stale_cache_entry_servable(
        ValidationStatus::Indeterminate,
        true
    ));
    assert!(stale_cache_entry_servable(ValidationStatus::Secure, true));
    assert!(stale_cache_entry_servable(ValidationStatus::Insecure, true));
}

/// Sentinel EDE text attached to a cached Bogus entry in the stale-path test.
const STALE_BOGUS_SENTINEL: &str = "stale-bogus-sentinel";

/// Whether a response carries any RFC 8914 Extended DNS Error option.
fn ede_option_present(response: &Message) -> bool {
    response.edns.as_ref().is_some_and(|edns| {
        edns.options()
            .options
            .iter()
            .any(|(code, _)| u16::from(*code) == 15)
    })
}

/// Whether a response carries an RFC 8914 EDE option whose payload contains
/// `needle` (the two-byte info-code prefix is included in the payload).
fn ede_contains_text(response: &Message, needle: &str) -> bool {
    response.edns.as_ref().is_some_and(|edns| {
        edns.options().options.iter().any(|(code, option)| {
            u16::from(*code) == 15
                && matches!(
                    option,
                    EdnsOption::Unknown(_, data)
                        if data
                            .windows(needle.len())
                            .any(|window| window == needle.as_bytes())
                )
        })
    })
}

/// A stale `Bogus` entry is a fail-closed SERVFAIL, not reusable data. Even
/// when the upstream is down, a validating client must get a freshly
/// synthesized SERVFAIL rather than a stale cached validation failure.
///
/// The cached failure carries a sentinel EDE text. The stale cache lookup can
/// still see it (proving the entry is present and stale), but the pipeline's
/// answer must not contain that sentinel, which distinguishes a freshly
/// synthesized SERVFAIL from a replay of the cached entry.
#[tokio::test]
async fn test_stale_bogus_entry_is_not_served_under_validation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.cache.serve_stale_hours = 1;
    config.dns.cache.min_ttl = 1;
    config.dns.cache.max_ttl = 1;
    config.dns.cache.negative_ttl_max = 1;
    let fail = std::sync::Arc::new(AtomicBool::new(true));
    let (pipeline, _server, calls, temp_dir) =
        test_pipeline_with_failure_toggle(config, fail).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("stale-bogus.example.").unwrap();
    let query = do_query(19, &name);

    let mut servfail = Message::response(19, OpCode::Query);
    servfail.queries = query.queries.clone();
    servfail.metadata.response_code = ResponseCode::ServFail;
    sito_dnssec::apply_ede(
        &mut servfail,
        sito_dnssec::EDE_DNSSEC_BOGUS,
        STALE_BOGUS_SENTINEL,
    );
    assert!(
        pipeline
            .cache
            .insert_validation_failure_at_epochs(
                &query,
                &servfail,
                ValidationStatus::Bogus,
                pipeline.cache.policy_epoch(),
                pipeline.cache.filter_epoch(),
                1,
            )
            .await
    );

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    // The entry is still visible to the raw stale lookup, including the
    // sentinel, so the pipeline must reject it explicitly.
    let (stale, stale_status) = pipeline
        .cache
        .get_stale_for_query_with_status(&query)
        .await
        .expect("the stale Bogus entry must still be present for this test");
    assert_eq!(stale_status, ValidationStatus::Bogus);
    assert!(
        ede_contains_text(&stale, STALE_BOGUS_SENTINEL),
        "the stale lookup must expose the cached sentinel EDE"
    );
    assert!(
        !stale_cache_entry_servable(ValidationStatus::Bogus, true),
        "a stale Bogus entry must never be servable under validation"
    );

    let resp = pipeline.handle(query, client).await.unwrap();
    assert_eq!(
        resp.metadata.response_code,
        ResponseCode::ServFail,
        "a stale Bogus entry must not be served to a validating client"
    );
    assert!(
        resp.answers.is_empty(),
        "the rejected stale failure must not leak records"
    );
    assert!(
        !ede_contains_text(&resp, STALE_BOGUS_SENTINEL),
        "the response must be a freshly synthesized SERVFAIL, not the cached stale entry"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// Stale `Insecure` data is an authenticated unsigned decision and remains
/// RFC 8767-servable, with AD cleared.
#[tokio::test]
async fn test_stale_insecure_entry_is_served_with_ad_zero() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.cache.serve_stale_hours = 1;
    config.dns.cache.min_ttl = 1;
    config.dns.cache.max_ttl = 1;
    config.dns.cache.negative_ttl_max = 1;
    let fail = std::sync::Arc::new(AtomicBool::new(true));
    let (pipeline, _server, calls, temp_dir) =
        test_pipeline_with_failure_toggle(config, fail).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("stale-insecure.example.").unwrap();
    let query = do_query(17, &name);

    let mut cached = Message::response(17, OpCode::Query);
    cached.queries = query.queries.clone();
    cached.answers.push(Record::from_rdata(
        name.clone(),
        1,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 17))),
    ));
    pipeline
        .cache
        .insert_with_status(&query, &cached, ValidationStatus::Insecure)
        .await;

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let resp = pipeline.handle(query, client).await.unwrap();
    assert_eq!(
        resp.metadata.response_code,
        ResponseCode::NoError,
        "a stale Insecure entry remains servable as unauthenticated data"
    );
    assert_eq!(resp.answers.len(), 1);
    assert!(
        !resp.metadata.authentic_data,
        "a stale entry must never be served as authenticated"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A validated Secure NXDOMAIN/NODATA must be cached for DO=0 clients too.
///
/// The pipeline strips NSEC/NSEC3/RRSIG before inserting a DO=0 response.
/// The denial-proof TTL cap must therefore already be applied to the SOA
/// (in `apply_authenticated_ttls`); deriving the cap only from the cached
/// (stripped) records produced a zero lifespan and sent every repeated
/// negative query upstream.
#[tokio::test]
async fn test_do0_secure_negative_answer_is_cached() {
    use hickory_proto::dnssec::TrustAnchors;
    use hickory_proto::dnssec::rdata::{DNSSECRData, NSEC};
    use hickory_proto::rr::{LowerName, RecordSet};
    use sito_dnssec::DnssecMode;
    use sito_proto::rdata::SOA;

    let (origin, dnskey, signer) = sito_dnssec::test_util::create_test_signer("signed.example.");
    let qname = Name::from_str("empty.signed.example.").unwrap();
    let next = Name::from_str("zzz.signed.example.").unwrap();

    // Signed SOA (long-lived) plus a signed NSEC NODATA proof (10 s).
    let soa = Record::from_rdata(
        origin.clone(),
        3600,
        RData::SOA(SOA::new(
            Name::from_str("ns1.signed.example.").unwrap(),
            Name::from_str("hostmaster.signed.example.").unwrap(),
            1,
            7200,
            3600,
            1_209_600,
            3600,
        )),
    );
    let mut soa_set = RecordSet::new(origin.clone(), RecordType::SOA, 3600);
    soa_set.insert(soa.clone(), 0);
    let mut soa_sig = sito_dnssec::test_util::sign_test_rrset(&soa_set, &signer);
    soa_sig.ttl = 3600;

    let nsec = NSEC::new(next, [RecordType::SOA, RecordType::NSEC, RecordType::RRSIG]);
    let nsec_record = Record::from_rdata(qname.clone(), 10, RData::DNSSEC(DNSSECRData::NSEC(nsec)));
    let mut nsec_set = RecordSet::new(qname.clone(), RecordType::NSEC, 10);
    nsec_set.insert(nsec_record.clone(), 0);
    let mut nsec_sig = sito_dnssec::test_util::sign_test_rrset(&nsec_set, &signer);
    nsec_sig.ttl = 10;

    let mut template = Message::new(0, MessageType::Response, OpCode::Query);
    template.metadata.response_code = ResponseCode::NoError;
    template.authorities = vec![soa, soa_sig, nsec_record, nsec_sig];
    template.additionals.push(Record::from_rdata(
        origin.clone(),
        3600,
        RData::DNSSEC(DNSSECRData::DNSKEY(dnskey.clone())),
    ));

    let mock_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_socket.local_addr().unwrap();
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_task = std::sync::Arc::clone(&calls);
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, src)) = mock_socket.recv_from(&mut buf).await {
            if let Ok(query) = sito_proto::decode_message(&buf[..len]) {
                calls_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut resp = template.clone();
                resp.metadata.id = query.metadata.id;
                resp.queries = query.queries.clone();
                if let Ok(encoded) = sito_proto::encode_message(&resp) {
                    let _ = mock_socket.send_to(&encoded, src).await;
                }
            }
        }
    });

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.upstream.servers = vec![mock_addr.to_string()];
    config.dns.cache.serve_stale_hours = 0;
    let bootstrap =
        sito_upstream::BootstrapResolver::new(vec![], std::time::Duration::from_millis(500));
    let upstream = std::sync::Arc::new(
        sito_upstream::UpstreamManager::from_config(&config.upstream, &bootstrap)
            .await
            .unwrap(),
    );

    let mut anchors = TrustAnchors::empty();
    anchors.insert_with_name(dnskey.public_key(), LowerName::from(&origin));
    let validator =
        DnssecValidator::new(DnssecMode::Validate, Vec::new()).with_trust_anchors(anchors);
    let (pipeline, temp_dir) =
        build_test_pipeline_with_validator(config, upstream, validator).await;

    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let make_query = |id: u16| {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.queries.push(hickory_proto::op::Query::query(
            qname.clone(),
            RecordType::A,
        ));
        // No DO bit: a plain client.
        query
    };

    let first = pipeline
        .handle(make_query(1), client.clone())
        .await
        .unwrap();
    assert_eq!(first.metadata.response_code, ResponseCode::NoError);
    assert!(first.answers.is_empty(), "expected a NODATA answer");
    assert!(
        !first.metadata.authentic_data,
        "DO=0 responses never carry AD"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "first query must reach the upstream"
    );
    let soa_ttl = first
        .authorities
        .iter()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("negative answer carries an SOA")
        .ttl;
    assert!(
        soa_ttl <= 10,
        "the validator must cap the SOA TTL by the denial proof before the DO=0 strip (got {soa_ttl})"
    );

    let (_, status) = pipeline
        .cache
        .get_for_query_with_status(&make_query(2))
        .await
        .expect("the Secure negative answer must have a non-zero cache lifespan");
    assert_eq!(
        status,
        ValidationStatus::Secure,
        "the denial proof must validate before being cached for DO=0"
    );

    let second = pipeline.handle(make_query(3), client).await.unwrap();
    assert_eq!(second.metadata.response_code, ResponseCode::NoError);
    assert_eq!(second.answers.len(), 0);
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a repeated DO=0 Secure negative must be served from the fresh cache"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_do0_response_is_stripped_and_cache_key_stays_do0() {
    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.mode = "disabled".to_string();
    config.dns.dnssec.validate = false;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("rrsig.example.").unwrap();

    // Mock upstream signature record appended by injecting it into the
    // cached response is not possible here; instead assert the DO=0 key is
    // separate from the DO=1 key by observing a second upstream call.
    let mut plain = Message::new(13, MessageType::Query, OpCode::Query);
    plain
        .queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));
    let resp = pipeline
        .handle(plain.clone(), client.clone())
        .await
        .unwrap();
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(!resp.metadata.authentic_data);

    // Same question with DO=1 must not reuse the DO=0 entry.
    let mut do_query = plain.clone();
    do_query.metadata.id = 14;
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    do_query.set_edns(edns);
    let _ = pipeline.handle(do_query, client).await.unwrap();
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "DO=1 responses must be cached separately from DO=0 entries"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[tokio::test]
async fn test_prefetch_clears_ad_when_no_validation_ran() {
    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.mode = "disabled".to_string();
    config.dns.dnssec.validate = false;
    config.dns.cache.prefetch = true;
    config.dns.cache.min_ttl = 5;
    config.dns.cache.max_ttl = 10;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("prefetch-ad.example.").unwrap();

    for id in 1..=3 {
        let resp = pipeline
            .handle(do_query(id, &name), client.clone())
            .await
            .unwrap();
        assert!(
            !resp.metadata.authentic_data,
            "primary path never asserts AD without local validation"
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        calls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "prefetch is expected to have re-queried the upstream"
    );

    // Inspect the entry itself: the prefetch writer must clear AD, not
    // merely rely on the read path to mask it.
    let (cached, _) = pipeline
        .cache
        .get_for_query_with_status(&do_query(4, &name))
        .await
        .expect("prefetched entry present");
    assert!(
        !cached.metadata.authentic_data,
        "a prefetched entry must have AD cleared when no local validation ran"
    );

    let resp = pipeline.handle(do_query(4, &name), client).await.unwrap();
    assert!(!resp.metadata.authentic_data);

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A background prefetch bypasses the foreground `shape_and_insert` stage, so
/// it must republish `sito_cache_size_bytes` after replacing the entry.
#[tokio::test]
async fn test_prefetch_updates_cache_size_gauge() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.mode = "disabled".to_string();
    config.dns.dnssec.validate = false;
    config.dns.cache.prefetch = true;
    config.dns.cache.min_ttl = 10;
    config.dns.cache.max_ttl = 10;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("prefetch-gauge.example.").unwrap();

    let seed_query = do_query(30, &name);
    let mut seed = Message::response(30, OpCode::Query);
    seed.queries = seed_query.queries.clone();
    seed.answers.push(Record::from_rdata(
        name.clone(),
        10,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 30))),
    ));
    pipeline
        .cache
        .insert_with_status(&seed_query, &seed, ValidationStatus::Insecure)
        .await;
    // Moka settles weight accounting asynchronously, so seed a deliberately
    // wrong gauge. The assertion is that the prefetch republishes whatever
    // `weighted_size()` reports, not a particular byte count.
    metrics.set_cache_size_bytes(123_456_789);
    let sentinel = cache_size_gauge(&metrics);

    for id in 30..=31 {
        let resp = pipeline
            .handle(do_query(id, &name), client.clone())
            .await
            .unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
    }

    let mut updated = false;
    for _ in 0..250 {
        let expected = i64::try_from(pipeline.cache.weighted_size()).unwrap_or(i64::MAX);
        if cache_size_gauge(&metrics) == expected && calls.load(Ordering::SeqCst) >= 1 {
            updated = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        updated,
        "the prefetch must republish the cache footprint: gauge={} sentinel={} cache={} calls={}",
        cache_size_gauge(&metrics),
        sentinel,
        pipeline.cache.weighted_size(),
        calls.load(Ordering::SeqCst)
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A prefetch that fails upstream leaves the cache unchanged, so its footprint
/// gauge must stay as-is rather than being republished from a stale read. The
/// background task returns before any insert; the foreground keeps serving the
/// seeded entry.
#[tokio::test]
async fn test_prefetch_error_leaves_cache_size_gauge_truthful() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.mode = "disabled".to_string();
    config.dns.dnssec.validate = false;
    config.dns.cache.prefetch = true;
    config.dns.cache.min_ttl = 10;
    config.dns.cache.max_ttl = 10;
    let fail = std::sync::Arc::new(AtomicBool::new(false));
    let (pipeline, _server, calls, temp_dir) =
        test_pipeline_with_failure_toggle(config, std::sync::Arc::clone(&fail)).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("prefetch-gauge-error.example.").unwrap();

    let marker = std::net::Ipv4Addr::new(203, 0, 113, 31);
    let seed_query = do_query(30, &name);
    let mut seed = Message::response(30, OpCode::Query);
    seed.queries = seed_query.queries.clone();
    seed.answers
        .push(Record::from_rdata(name.clone(), 10, RData::A(A(marker))));
    pipeline
        .cache
        .insert_with_status(&seed_query, &seed, ValidationStatus::Unchecked)
        .await;
    // Model a stale foreground gauge. The background resolve fails before any
    // insert, so the cache is unchanged and the gauge must stay as-is.
    metrics.set_cache_size_bytes(123_456_789);
    fail.store(true, Ordering::SeqCst);
    for id in 30..=31 {
        let resp = pipeline
            .handle(do_query(id, &name), client.clone())
            .await
            .unwrap();
        assert_eq!(
            resp.answers[0].data,
            RData::A(A(marker)),
            "the foreground keeps serving the seeded answer"
        );
    }

    let mut upstream_called = false;
    for _ in 0..250 {
        if calls.load(Ordering::SeqCst) >= 1 {
            upstream_called = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // Give the background task time to finish its rejected insert/update.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        upstream_called,
        "the prefetch must have queried the upstream"
    );

    assert_eq!(
        cache_size_gauge(&metrics),
        123_456_789,
        "an upstream error leaves the cache unchanged, so the existing gauge needs no update"
    );
    let (cached, _) = pipeline
        .cache
        .get_for_query_with_status(&seed_query)
        .await
        .expect("the seeded entry must survive a failed refresh");
    assert_eq!(cached.answers[0].data, RData::A(A(marker)));

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A prefetch triggered by a CD=1 hit must refresh the CD=1 key that triggered
/// it. Clearing CD for the upstream/validation request is intentional, but the
/// insert must not land under the CD=0 key, which the triggering client can
/// never read.
#[tokio::test]
async fn test_prefetch_refreshes_triggering_cd1_key_without_cross_key_insert() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.mode = "disabled".to_string();
    config.dns.dnssec.validate = false;
    config.dns.cache.prefetch = true;
    config.dns.cache.min_ttl = 10;
    config.dns.cache.max_ttl = 10;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("prefetch-cd1.example.").unwrap();

    let mut cd_query = do_query(30, &name);
    cd_query.metadata.checking_disabled = true;
    let plain_query = do_query(31, &name);

    // Seed the CD=1 key with data that differs from the mock upstream, so a
    // refresh is observable rather than just "an entry still exists".
    let marker = std::net::Ipv4Addr::new(203, 0, 113, 99);
    let mut seeded = Message::response(30, OpCode::Query);
    seeded.queries = cd_query.queries.clone();
    seeded
        .answers
        .push(Record::from_rdata(name.clone(), 10, RData::A(A(marker))));
    pipeline
        .cache
        .insert_with_status(&cd_query, &seeded, ValidationStatus::Unchecked)
        .await;
    assert!(
        pipeline.cache.get_for_query(&plain_query).await.is_none(),
        "the CD=0 key starts empty"
    );

    for id in 31..=32 {
        let mut query = do_query(id, &name);
        query.metadata.checking_disabled = true;
        let resp = pipeline.handle(query, client.clone()).await.unwrap();
        assert_eq!(resp.answers[0].data, RData::A(A(marker)));
    }
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(
        calls.load(Ordering::SeqCst) >= 1,
        "the prefetch must have re-queried the upstream"
    );

    let (refreshed, _) = pipeline
        .cache
        .get_for_query_with_status(&cd_query)
        .await
        .expect("the triggering CD=1 entry must still be present");
    assert_eq!(
        refreshed.answers[0].data,
        RData::A(A(MOCK_UPSTREAM_A)),
        "the prefetch must replace the triggering CD=1 entry"
    );
    assert!(
        pipeline.cache.get_for_query(&plain_query).await.is_none(),
        "a CD=1-triggered prefetch must not populate the CD=0 key"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[test]
fn test_strip_dnssec_records_for_do0_clients() {
    use hickory_proto::rr::rdata::NULL;
    use sito_proto::rdata::opt::EdnsCode;

    let name = Name::from_str("dnssec.example.").unwrap();
    let mut response = Message::new(21, MessageType::Response, OpCode::Query);
    response
        .queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 21))),
    ));
    for record_type in [
        RecordType::RRSIG,
        RecordType::NSEC,
        RecordType::NSEC3,
        RecordType::DNSKEY,
    ] {
        response.answers.push(Record::from_rdata(
            name.clone(),
            300,
            RData::Unknown {
                code: record_type,
                rdata: NULL::default(),
            },
        ));
    }
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(u16::from(EdnsCode::DAU), vec![]));
    response.set_edns(edns);

    sito_proto::strip_dnssec_records(&mut response);
    assert_eq!(
        response.answers.len(),
        1,
        "only the A record may remain after DO=0 shaping"
    );
    assert_eq!(response.answers[0].record_type(), RecordType::A);
    assert!(
        response
            .edns
            .as_ref()
            .is_some_and(|e| e.option(EdnsCode::DAU).is_none()),
        "DO-dependent EDNS options must be stripped"
    );
}

#[test]
fn test_response_shaping_strips_upstream_edns_and_opt_for_non_edns_clients() {
    use hickory_proto::rr::rdata::NULL;

    let name = Name::from_str("shape.example.").unwrap();
    let mut query = Message::new(1, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));

    let mut response = Message::response(1, OpCode::Query);
    response.queries = query.queries.clone();
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 50))),
    ));
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::Unknown {
            code: RecordType::RRSIG,
            rdata: NULL::default(),
        },
    ));
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4])); // COOKIE
    edns.options_mut()
        .insert(EdnsOption::Unknown(3, vec![b'x'])); // NSID
    edns.options_mut()
        .insert(EdnsOption::Unknown(12, vec![0; 8])); // padding
    response.set_edns(edns);

    // A non-EDNS client must never receive an OPT record or DNSSEC data.
    ResponseShaper::shape(&mut response, &query, DnssecMode::Validate);
    assert!(
        response.edns.is_none(),
        "a non-EDNS client must not receive an OPT record"
    );
    assert_eq!(response.answers.len(), 1, "RRSIG must be stripped");

    // An EDNS client gets a fresh OPT with only the DO echo; upstream
    // COOKIE/NSID/padding options are never replayed.
    let mut edns_query = query.clone();
    edns_query.set_edns(Edns::new());
    let mut response = Message::response(1, OpCode::Query);
    response.queries = query.queries.clone();
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4]));
    edns.options_mut()
        .insert(EdnsOption::Unknown(3, vec![b'x']));
    edns.options_mut()
        .insert(EdnsOption::Unknown(12, vec![0; 8]));
    response.set_edns(edns);

    ResponseShaper::shape(&mut response, &edns_query, DnssecMode::Validate);
    let shaped = response.edns.expect("EDNS clients keep an OPT record");
    assert!(
        shaped.options().options.is_empty(),
        "upstream-only EDNS options must be stripped: {:?}",
        shaped.options().options
    );
    assert!(!shaped.flags().dnssec_ok, "DO must echo the client's bit");
}

#[test]
fn test_response_shaping_copies_question_flags_and_do() {
    use hickory_proto::rr::rdata::NULL;

    let stored_name = Name::from_str("mixed.example.").unwrap();
    let current_name = Name::from_str("MiXeD.ExAmPle.").unwrap();

    let mut query = Message::new(22, MessageType::Query, OpCode::Query);
    query.queries.push(hickory_proto::op::Query::query(
        current_name.clone(),
        RecordType::A,
    ));
    query.metadata.recursion_desired = true;
    query.metadata.checking_disabled = true;
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    query.set_edns(edns);

    let mut response = Message::response(99, OpCode::Notify);
    response.queries.push(hickory_proto::op::Query::query(
        stored_name.clone(),
        RecordType::A,
    ));
    response.metadata.authoritative = true;
    response.metadata.recursion_desired = false;
    response.metadata.checking_disabled = false;
    response.answers.push(Record::from_rdata(
        current_name.clone(),
        300,
        RData::Unknown {
            code: RecordType::RRSIG,
            rdata: NULL::default(),
        },
    ));

    ResponseShaper::shape(&mut response, &query, DnssecMode::Validate);
    assert_eq!(
        response.metadata.id, 22,
        "the response ID must come from the current query"
    );
    assert_eq!(
        response.metadata.op_code,
        OpCode::Query,
        "the response opcode must come from the current query"
    );
    assert!(
        !response.metadata.authoritative,
        "the recursive resolver must never set AA on a shaped response"
    );
    assert!(response.metadata.recursion_desired);
    assert!(response.metadata.checking_disabled);
    assert_eq!(response.queries.len(), 1);
    assert_eq!(
        response.queries[0].name().to_string(),
        current_name.to_string(),
        "the current client question must be echoed, not the stored one"
    );
    assert!(
        response.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
        "the DO bit must echo the current client's request"
    );
    assert_eq!(
        response.answers.len(),
        1,
        "a DO=1 client keeps DNSSEC records"
    );
}

/// P2-84: a cache hit must copy the current question and RD bit, and
/// must not replay the stored entry's ID/RD/CD/AA envelope or its upstream
/// EDNS options to a client that sent OPT.
#[tokio::test]
async fn test_cache_hit_copies_current_question_and_flags() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;
    let edns_udp_size = config.dns.edns_udp_size;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let stored_name = mixed_name("cache-shape.example.");
    let mut stored_query = Message::new(1, MessageType::Query, OpCode::Query);
    stored_query.queries.push(hickory_proto::op::Query::query(
        stored_name.clone(),
        RecordType::A,
    ));
    stored_query.metadata.checking_disabled = true;
    stored_query.set_edns(Edns::new());

    let mut cached = Message::response(1, OpCode::Query);
    cached.queries = stored_query.queries.clone();
    cached.metadata.authoritative = true;
    cached.metadata.recursion_desired = false;
    cached.metadata.authentic_data = true;
    cached.answers.push(Record::from_rdata(
        stored_name.clone(),
        300,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 84))),
    ));
    let mut stored_edns = Edns::new();
    stored_edns
        .options_mut()
        .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4]));
    cached.set_edns(stored_edns);
    pipeline
        .cache
        .insert_with_status(&stored_query, &cached, ValidationStatus::Insecure)
        .await;

    let current_name = mixed_name("CaChE-ShApE.ExAmPlE.");
    let mut current_query = Message::new(2, MessageType::Query, OpCode::Query);
    current_query.queries.push(hickory_proto::op::Query::query(
        current_name.clone(),
        RecordType::A,
    ));
    current_query.metadata.recursion_desired = true;
    // CD is part of the cache key; keep it identical so this is a hit.
    current_query.metadata.checking_disabled = true;
    current_query.set_edns(Edns::new());

    let resp = pipeline
        .handle(current_query, client)
        .await
        .expect("cache hit response");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "this test must exercise the cache path, not upstream"
    );

    assert_eq!(
        resp.metadata.id, 2,
        "the response ID must come from the current query, not the cache entry"
    );
    assert_eq!(resp.metadata.op_code, OpCode::Query);
    assert!(
        !resp.metadata.authoritative,
        "a cache hit must not replay the stored AA bit"
    );
    assert!(
        resp.metadata.recursion_desired,
        "RD must come from the query"
    );
    assert!(
        !resp.metadata.authentic_data,
        "an Insecure cache entry must not keep the stored AD bit"
    );
    assert!(
        resp.metadata.checking_disabled,
        "CD must come from the query"
    );
    let edns = resp
        .edns
        .expect("a cache hit for an EDNS client must include OPT");
    assert_eq!(
        edns.max_payload(),
        edns_udp_size,
        "the resolver advertises its configured payload size"
    );
    assert!(
        edns.options().options.is_empty(),
        "the stored upstream COOKIE must not be replayed: {:?}",
        edns.options().options
    );
    assert_eq!(
        resp.queries[0].name().to_ascii(),
        "CaChE-ShApE.ExAmPlE.",
        "a cache hit must echo the current question, not the stored one"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// P1-13/P2-84: an upstream answer must not replay upstream ID/AA/AD or
/// upstream EDNS options. The shared shaper is the last stage on this path.
#[tokio::test]
async fn test_upstream_response_is_shaped_for_client() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;
    let edns_udp_size = config.dns.edns_udp_size;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let mut query = Message::new(88, MessageType::Query, OpCode::Query);
    query.queries.push(hickory_proto::op::Query::query(
        mixed_name("UpStReAm.Example."),
        RecordType::A,
    ));
    query.metadata.recursion_desired = true;
    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    query.set_edns(edns);

    let resp = pipeline
        .handle(query, client)
        .await
        .expect("upstream answer");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    assert_eq!(resp.metadata.id, 88);
    assert_eq!(
        resp.queries[0].name().to_ascii(),
        "UpStReAm.Example.",
        "the upstream response must echo the client question"
    );
    assert!(resp.metadata.recursion_desired);
    assert!(!resp.metadata.authoritative);
    assert!(
        !resp.metadata.authentic_data,
        "the mock upstream forges AD; validation-disabled mode must clear it"
    );
    let edns = resp.edns.expect("EDNS client keeps OPT");
    assert_eq!(edns.max_payload(), edns_udp_size);
    assert!(
        edns.options().options.is_empty(),
        "upstream-only options must be stripped: {:?}",
        edns.options().options
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// P2-84: the stale (RFC 8767) fallback is another response source; it must
/// use the same shaper and never replay the stored question/ID/RD or OPT.
#[tokio::test]
async fn test_stale_response_is_shaped_for_client() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.cache.serve_stale_hours = 1;
    config.dns.cache.min_ttl = 1;
    config.dns.cache.max_ttl = 1;
    config.dns.cache.negative_ttl_max = 1;
    let edns_udp_size = config.dns.edns_udp_size;
    let fail = std::sync::Arc::new(AtomicBool::new(true));
    let (pipeline, _server, calls, temp_dir) =
        test_pipeline_with_failure_toggle(config, fail).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let stored_name = mixed_name("stale-shape.example.");
    let mut stored_query = Message::new(5, MessageType::Query, OpCode::Query);
    stored_query.queries.push(hickory_proto::op::Query::query(
        stored_name.clone(),
        RecordType::A,
    ));
    stored_query.set_edns(Edns::new());
    let mut cached = Message::response(5, OpCode::Query);
    cached.queries = stored_query.queries.clone();
    cached.metadata.authoritative = true;
    cached.metadata.recursion_desired = false;
    cached.metadata.authentic_data = true;
    cached.answers.push(Record::from_rdata(
        stored_name,
        1,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 85))),
    ));
    let mut stored_edns = Edns::new();
    stored_edns
        .options_mut()
        .insert(EdnsOption::Unknown(10, vec![5, 6, 7, 8]));
    cached.set_edns(stored_edns);
    pipeline
        .cache
        .insert_with_status(&stored_query, &cached, ValidationStatus::Insecure)
        .await;

    // Leave the fresh window so only the stale path can answer.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    let mut query = Message::new(6, MessageType::Query, OpCode::Query);
    query.queries.push(hickory_proto::op::Query::query(
        mixed_name("StAlE-ShApE.Example."),
        RecordType::A,
    ));
    query.metadata.recursion_desired = true;
    query.set_edns(Edns::new());

    let resp = pipeline.handle(query, client).await.expect("stale answer");
    assert!(
        calls.load(Ordering::SeqCst) >= 1,
        "upstream must have failed"
    );
    assert_eq!(resp.metadata.id, 6);
    assert_eq!(
        resp.queries[0].name().to_ascii(),
        "StAlE-ShApE.Example.",
        "the stale path must echo the current question"
    );
    assert!(resp.metadata.recursion_desired);
    assert!(!resp.metadata.authoritative);
    assert!(
        !resp.metadata.authentic_data,
        "stale data must never be served as authenticated"
    );
    let edns = resp.edns.expect("EDNS client keeps OPT");
    assert_eq!(edns.max_payload(), edns_udp_size);
    assert!(
        edns.options().options.is_empty(),
        "the stored upstream COOKIE must not be replayed: {:?}",
        edns.options().options
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A local `$dnsrewrite` answer is synthesized before the final shaping
/// point; its envelope must still describe the client query.
#[tokio::test]
async fn test_rewrite_response_is_shaped_for_client() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.custom_rules = vec!["||shape-rewrite.example^$dnsrewrite=1.2.3.4".to_string()];
    let edns_udp_size = config.dns.edns_udp_size;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());

    let mut query = Message::new(44, MessageType::Query, OpCode::Query);
    query.queries.push(hickory_proto::op::Query::query(
        mixed_name("ShApE-ReWrItE.Example."),
        RecordType::A,
    ));
    query.metadata.recursion_desired = true;
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4]));
    query.set_edns(edns);

    let resp = pipeline
        .handle(query, client)
        .await
        .expect("rewrite response");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "a rewrite must not query upstream"
    );
    assert_eq!(resp.metadata.id, 44);
    assert_eq!(resp.queries[0].name().to_ascii(), "ShApE-ReWrItE.Example.");
    assert!(resp.metadata.recursion_desired);
    assert!(!resp.metadata.authoritative);
    assert!(!resp.metadata.authentic_data);
    let edns = resp.edns.expect("EDNS client keeps OPT");
    assert_eq!(edns.max_payload(), edns_udp_size);
    assert!(
        edns.options().options.is_empty(),
        "the client COOKIE must not be echoed by a local rewrite"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// A cache-enabled query whose pipeline context lost its prepared cache state
/// (the test hook clears it after `prepare_filtering`) must fail closed with
/// SERVFAIL instead of panicking in the shaping/cache stages.
#[tokio::test]
async fn test_pipeline_missing_cache_preparation_is_servfail() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;
    config.dns.cache.enabled = true;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    pipeline
        .force_missing_cache_preparation
        .store(true, Ordering::Relaxed);

    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let mut query = Message::new(77, MessageType::Query, OpCode::Query);
    query.queries.push(hickory_proto::op::Query::query(
        Name::from_str("missing-prep.example.").unwrap(),
        RecordType::A,
    ));

    let response = pipeline
        .handle(query, client)
        .await
        .expect("a missing cache preparation must still produce a response");
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the invariant must fail before any upstream work"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

/// P2-18: QR=1 messages are dropped and multi-question messages are
/// rejected with FORMERR before policy/cache/upstream work starts.
#[tokio::test]
async fn test_pipeline_rejects_qr1_and_multi_question_queries() {
    use std::sync::atomic::Ordering;

    let mut config = Config::default();
    config.filtering.enabled = false;
    config.dns.dnssec.validate = false;
    let edns_udp_size = config.dns.edns_udp_size;
    let (pipeline, calls, temp_dir) = test_pipeline(config).await;
    let client = ClientContext::new("127.0.0.1".parse().unwrap());
    let name = Name::from_str("reject.example.").unwrap();

    let mut response_message = Message::new(9, MessageType::Response, OpCode::Query);
    response_message
        .queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));
    assert!(
        pipeline
            .handle(response_message, client.clone())
            .await
            .is_none(),
        "a QR=1 message must be dropped"
    );

    let mut multi = Message::new(10, MessageType::Query, OpCode::Query);
    multi
        .queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));
    multi.queries.push(hickory_proto::op::Query::query(
        Name::from_str("second.example.").unwrap(),
        RecordType::AAAA,
    ));
    // A client OPT with a different payload and a COOKIE option must not be
    // echoed by the FORMERR path.
    let mut client_edns = Edns::new();
    client_edns.set_max_payload(4096);
    client_edns.set_dnssec_ok(true);
    client_edns
        .options_mut()
        .insert(EdnsOption::Unknown(10, vec![1, 2, 3, 4]));
    multi.set_edns(client_edns);
    let resp = pipeline
        .handle(multi, client.clone())
        .await
        .expect("multi-question queries get a FORMERR response");
    assert_eq!(resp.metadata.response_code, ResponseCode::FormErr);
    assert!(
        resp.metadata.recursion_available,
        "FORMERR must consistently advertise recursion availability"
    );
    assert!(
        resp.queries.is_empty(),
        "a multi-question FORMERR must not echo questions"
    );
    let edns = resp.edns.expect("EDNS client gets an OPT record");
    assert_eq!(
        edns.max_payload(),
        edns_udp_size,
        "FORMERR must advertise the configured UDP payload, not the client's"
    );
    assert!(
        edns.options().options.is_empty(),
        "FORMERR must not echo client EDNS options"
    );
    assert!(
        edns.flags().dnssec_ok,
        "the DO bit is client-signalled and may be reflected"
    );

    let zero = Message::new(11, MessageType::Query, OpCode::Query);
    let resp = pipeline
        .handle(zero, client)
        .await
        .expect("zero-question queries get a FORMERR response");
    assert_eq!(resp.metadata.response_code, ResponseCode::FormErr);
    assert!(
        resp.metadata.recursion_available,
        "zero-question FORMERR must set RA like the multi-question path"
    );

    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "rejected queries must not reach upstream"
    );

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}

#[test]
fn test_ecs_policy_off_strips_and_forward_clamps() {
    use hickory_proto::rr::rdata::opt::ClientSubnet;
    use sito_cache::CacheKey;

    let name = Name::from_str("ecs.example.").unwrap();
    let mut query = Message::new(1, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(hickory_proto::op::Query::query(name, RecordType::A));
    let mut edns = Edns::new();
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "192.0.2.55".parse().unwrap(),
            32,
            0,
        )));
    query.set_edns(edns);

    let mut off_config = Config::default();
    off_config.upstream.ecs = UpstreamEcs::Off;
    let off = build_cache_query(&query, &off_config);
    assert!(
        off.edns
            .as_ref()
            .is_some_and(|e| e.option(EdnsCode::Subnet).is_none()),
        "ECS off must strip the client option"
    );

    let mut forward_config = Config::default();
    forward_config.upstream.ecs = UpstreamEcs::Forward;
    let forwarded = build_cache_query(&query, &forward_config);
    let subnet = match forwarded
        .edns
        .as_ref()
        .and_then(|e| e.option(EdnsCode::Subnet))
    {
        Some(EdnsOption::Subnet(subnet)) => *subnet,
        other => panic!("expected ECS option, got {other:?}"),
    };
    assert_eq!(subnet.source_prefix(), 24, "IPv4 ECS must clamp to /24");
    assert_eq!(subnet.scope_prefix(), 0);
    assert_eq!(subnet.addr().to_string(), "192.0.2.0");

    // Two clients in the same /24 share one cache key.
    let mut sibling = query.clone();
    if let Some(edns) = sibling.edns.as_mut() {
        edns.options_mut().remove(EdnsCode::Subnet);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                "192.0.2.200".parse().unwrap(),
                24,
                0,
            )));
    }
    let sibling_forwarded = build_cache_query(&sibling, &forward_config);
    assert_eq!(
        CacheKey::from_query(&forwarded),
        CacheKey::from_query(&sibling_forwarded),
        "clamped ECS must deduplicate cache keys"
    );
}

/// Builds a client query carrying every EDNS option that must never be
/// forwarded upstream, plus ECS (policy-controlled) and an unknown option
/// (which may be upstream-relevant and must survive).
fn query_with_client_edns_options() -> Message {
    let name = Name::from_str("edns-privacy.example.").unwrap();
    let mut query = Message::new(29, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(hickory_proto::op::Query::query(name, RecordType::A));
    let mut edns = Edns::new();
    edns.set_max_payload(1400);
    edns.set_dnssec_ok(true);
    for (code, data) in [
        (EdnsCode::Cookie, vec![1, 2, 3, 4, 5, 6, 7, 8]),
        (EdnsCode::NSID, vec![b'n', b's']),
        (EdnsCode::Padding, vec![0; 16]),
        (EdnsCode::DAU, vec![8, 13]),
        (EdnsCode::DHU, vec![2, 4]),
        (EdnsCode::N3U, vec![1]),
    ] {
        edns.options_mut()
            .insert(EdnsOption::Unknown(u16::from(code), data));
    }
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "192.0.2.55".parse().unwrap(),
            32,
            0,
        )));
    edns.options_mut()
        .insert(EdnsOption::Unknown(65_001, vec![9]));
    query.set_edns(edns);
    query
}

/// D9: no client-supplied COOKIE/NSID/Padding/DAU/DHU/N3U may reach an
/// upstream, in either ECS policy. ECS follows policy and DO is preserved.
#[test]
fn test_upstream_query_strips_client_only_edns_options_ecs_off() {
    let query = query_with_client_edns_options();
    let mut config = Config::default();
    config.upstream.ecs = UpstreamEcs::Off;

    let upstream = build_upstream_query(&query, &config, false);
    let edns = upstream.edns.as_ref().expect("client EDNS must be kept");
    for code in [
        EdnsCode::Cookie,
        EdnsCode::NSID,
        EdnsCode::Padding,
        EdnsCode::DAU,
        EdnsCode::DHU,
        EdnsCode::N3U,
    ] {
        assert!(
            edns.option(code).is_none(),
            "client-only option {code:?} must not be forwarded upstream"
        );
    }
    assert!(
        edns.option(EdnsCode::Subnet).is_none(),
        "ECS off must not forward a subnet"
    );
    assert!(
        edns.option(EdnsCode::Unknown(65_001)).is_some(),
        "unknown options are not client-only and must be preserved"
    );
    assert!(
        edns.flags().dnssec_ok,
        "the client DO bit must be preserved"
    );
    assert_eq!(edns.max_payload(), 1400, "client payload must be preserved");
}

/// D9: `forward` keeps ECS (clamped/zeroed) while still stripping every
/// client-only option and preserving DO.
#[test]
fn test_upstream_query_strips_client_only_edns_options_ecs_forward() {
    let query = query_with_client_edns_options();
    let mut config = Config::default();
    config.upstream.ecs = UpstreamEcs::Forward;

    let upstream = build_upstream_query(&query, &config, false);
    let edns = upstream.edns.as_ref().expect("client EDNS must be kept");
    for code in [
        EdnsCode::Cookie,
        EdnsCode::NSID,
        EdnsCode::Padding,
        EdnsCode::DAU,
        EdnsCode::DHU,
        EdnsCode::N3U,
    ] {
        assert!(
            edns.option(code).is_none(),
            "client-only option {code:?} must not be forwarded upstream"
        );
    }
    let subnet = match edns.option(EdnsCode::Subnet) {
        Some(EdnsOption::Subnet(subnet)) => *subnet,
        other => panic!("expected a forwarded ECS option, got {other:?}"),
    };
    assert_eq!(subnet.source_prefix(), 24, "IPv4 ECS must clamp to /24");
    assert_eq!(subnet.scope_prefix(), 0);
    assert_eq!(subnet.addr().to_string(), "192.0.2.0");
    assert!(
        edns.flags().dnssec_ok,
        "the client DO bit must be preserved"
    );
}

/// D9: a query that arrived without EDNS must not gain an OPT record just
/// because options were stripped.
#[test]
fn test_upstream_query_without_edns_stays_without_edns() {
    let name = Name::from_str("no-edns.example.").unwrap();
    let mut query = Message::new(30, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(hickory_proto::op::Query::query(name, RecordType::A));
    let mut config = Config::default();
    config.upstream.ecs = UpstreamEcs::Forward;

    let upstream = build_upstream_query(&query, &config, false);
    assert!(
        upstream.edns.is_none(),
        "a non-EDNS client query must stay non-EDNS upstream"
    );
}

/// D9: `force_dnssec` still synthesizes a minimal OPT record with DO and the
/// configured payload floor, but never client-only options.
#[test]
fn test_upstream_query_force_dnssec_adds_edns_without_client_options() {
    let name = Name::from_str("forced.example.").unwrap();
    let mut query = Message::new(31, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(hickory_proto::op::Query::query(name, RecordType::A));
    let mut config = Config::default();
    config.upstream.ecs = UpstreamEcs::Off;
    config.dns.edns_udp_size = 1232;

    let upstream = build_upstream_query(&query, &config, true);
    let edns = upstream
        .edns
        .as_ref()
        .expect("force_dnssec must add an OPT record");
    assert!(edns.flags().dnssec_ok, "force_dnssec must set DO");
    assert_eq!(edns.max_payload(), 1232);
    assert!(
        edns.options().options.is_empty(),
        "a forced OPT record must carry no client options"
    );
}

/// D9: the configured payload minimum survives stripping, both when the
/// client already negotiated EDNS and when DO is forced onto it.
#[test]
fn test_upstream_query_force_dnssec_preserves_configured_payload() {
    let query = query_with_client_edns_options();
    let mut config = Config::default();
    config.upstream.ecs = UpstreamEcs::Off;
    config.dns.edns_udp_size = 4096;

    let upstream = build_upstream_query(&query, &config, true);
    let edns = upstream.edns.as_ref().expect("EDNS must be present");
    assert_eq!(
        edns.max_payload(),
        4096,
        "the configured payload minimum must be preserved after stripping"
    );
    for code in [
        EdnsCode::Cookie,
        EdnsCode::NSID,
        EdnsCode::Padding,
        EdnsCode::DAU,
        EdnsCode::DHU,
        EdnsCode::N3U,
    ] {
        assert!(edns.option(code).is_none());
    }
}

/// D9 evidence: client-only EDNS options never reached the cache key, so the
/// cache query keeps them (see `sito_cache::CacheKey::for_query`) and stripping
/// them outbound does not need a cache-side change.
#[test]
fn test_cache_key_ignores_client_only_edns_options() {
    use sito_cache::CacheKey;

    let optioned = query_with_client_edns_options();
    let mut plain = optioned.clone();
    if let Some(edns) = plain.edns.as_mut() {
        for code in [
            EdnsCode::Cookie,
            EdnsCode::NSID,
            EdnsCode::Padding,
            EdnsCode::DAU,
            EdnsCode::DHU,
            EdnsCode::N3U,
        ] {
            edns.options_mut().remove(code);
        }
    }

    assert_eq!(
        CacheKey::for_query(&optioned),
        CacheKey::for_query(&plain),
        "client-only EDNS options must not split or leak cache entries"
    );
}

/// P2-25: the global/group precedence table is consistent across tiers:
/// within a tier `Allow > Rewrite > Block`, the group overlay wins ties,
/// and `$important` always outranks standard rules.
#[test]
fn test_group_global_precedence_table() {
    use sito_core::verdict::{BlockReason, RewriteAction, RuleRef};

    let block = || {
        Verdict::Block(BlockReason::Rule(RuleRef::new(
            "||blocked.example^".to_string(),
        )))
    };
    let group_block = || {
        Verdict::Block(BlockReason::Rule(RuleRef::new(
            "||group-blocked.example^".to_string(),
        )))
    };
    let allow = || Verdict::Allow(Some(RuleRef::new("@@||allowed.example^".to_string())));
    let no_match = || Verdict::Allow(None);
    let rewrite = || {
        Verdict::Rewrite(RewriteAction::DnsRewrite {
            rcode: "NOERROR".to_string(),
            rtype: Some("A".to_string()),
            value: Some("192.0.2.10".to_string()),
        })
    };

    // Standard tier: a group rewrite overrides a global standard block.
    assert!(matches!(
        combine_standard_verdicts(block(), Some(rewrite())),
        Verdict::Rewrite(_)
    ));
    // A group result with no matching rule must not erase a global block.
    assert!(matches!(
        combine_standard_verdicts(block(), Some(no_match())),
        Verdict::Block(_)
    ));
    // Standard allow outranks a group rewrite.
    assert!(matches!(
        combine_standard_verdicts(allow(), Some(rewrite())),
        Verdict::Allow(_)
    ));
    // Ties go to the group overlay, so the combined verdict carries the
    // group rule text (not just "some block").
    match combine_standard_verdicts(block(), Some(group_block())) {
        Verdict::Block(BlockReason::Rule(rule)) => assert_eq!(
            rule.rule_text, "||group-blocked.example^",
            "an equally ranked tie must keep the group overlay's rule"
        ),
        other => panic!("expected the group block to win the tie, got {other:?}"),
    }

    // Important tier: a group `@@...$important` overrides a global
    // `$important` block (the old code returned the global block first).
    assert!(matches!(
        combine_tier_verdicts(Some(block()), Some(allow())),
        Some(Verdict::Allow(_))
    ));
    // A global important allow still beats a group important block.
    assert!(matches!(
        combine_tier_verdicts(Some(allow()), Some(block())),
        Some(Verdict::Allow(_))
    ));
    // Important outranks standard because callers evaluate it first; the
    // helper itself only compares within a tier.
    assert!(combine_tier_verdicts(None, None).is_none());
}

/// Deferred D3 follow-up: on the CNAME-target path a `$dnsrewrite` is not
/// actionable. In the `$important` tier it must be dropped (not converted
/// to `Allow(None)`) so it cannot skip later parental/service/standard
/// checks, and it must not hide an important block.
#[test]
fn test_cname_target_important_rewrite_is_dropped() {
    use sito_core::verdict::{BlockReason, RewriteAction, RuleRef};

    let block = || {
        Verdict::Block(BlockReason::Rule(RuleRef::new(
            "||blocked-target.example^".to_string(),
        )))
    };
    let allow = || {
        Verdict::Allow(Some(RuleRef::new(
            "@@||blocked-target.example^".to_string(),
        )))
    };
    let rewrite = || {
        Verdict::Rewrite(RewriteAction::DnsRewrite {
            rcode: "NOERROR".to_string(),
            rtype: Some("A".to_string()),
            value: Some("192.0.2.10".to_string()),
        })
    };

    // Critical regression: a lone important rewrite is no verdict at all,
    // so the caller falls through to parental/service/standard checks.
    assert!(
        combine_cname_target_tier_verdicts(Some(rewrite()), None).is_none(),
        "an important CNAME rewrite must not become a real allow"
    );
    // A rewrite cannot hide an important block in either position.
    assert!(matches!(
        combine_cname_target_tier_verdicts(Some(block()), Some(rewrite())),
        Some(Verdict::Block(_))
    ));
    assert!(matches!(
        combine_cname_target_tier_verdicts(Some(rewrite()), Some(block())),
        Some(Verdict::Block(_))
    ));
    // A real allow still wins.
    assert!(matches!(
        combine_cname_target_tier_verdicts(Some(allow()), Some(rewrite())),
        Some(Verdict::Allow(Some(_)))
    ));
    assert!(matches!(
        combine_cname_target_tier_verdicts(Some(block()), Some(allow())),
        Some(Verdict::Allow(Some(_)))
    ));
    // Two rewrites are also dropped.
    assert!(combine_cname_target_tier_verdicts(Some(rewrite()), Some(rewrite())).is_none());
}
/// P1-27 regression: the DNSSEC insert epoch must come from the same
/// runtime snapshot as the validator. A query that loaded the old snapshot
/// cannot insert under the new epoch after an apply.
#[tokio::test]
async fn test_pipeline_uses_snapshot_generation_for_dnssec_cache_insert() {
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    let (pipeline, _calls, temp_dir) = test_pipeline(config.clone()).await;

    let old_snapshot = pipeline.runtime().snapshot();
    let old_generation = old_snapshot.generation;

    let mut next = config.clone();
    next.dns.dnssec.mode = "log_only".to_string();
    let plan = sito_runtime::ApplyPlan {
        config: next.clone(),
        clients: Default::default(),
        rewrites: Default::default(),
        filter: old_snapshot.filter.clone(),
        group_filters: old_snapshot.group_filters.clone(),
        dnssec_policy: sito_runtime::DnssecPolicy::from_config(&next.dns.dnssec),
        cache_policy: next.dns.cache.clone(),
        transport_policy: sito_runtime::TransportPolicy::from(&next),
    };
    pipeline
        .runtime()
        .apply(plan)
        .await
        .expect("policy change apply");
    assert!(pipeline.runtime().generation() > old_generation);

    // The epoch used for an insert must be the snapshot's generation, not
    // a fresh live read that a concurrent apply already advanced.
    assert_eq!(DnsPipeline::cache_epoch_for(&old_snapshot), old_generation);
    assert_ne!(
        DnsPipeline::cache_epoch_for(&old_snapshot),
        pipeline.cache.policy_epoch()
    );

    let name = Name::from_str("generation.example.").unwrap();
    let mut query = Message::new(9, MessageType::Query, OpCode::Query);
    query
        .queries
        .push(hickory_proto::op::Query::query(name.clone(), RecordType::A));
    let mut response = Message::response(9, OpCode::Query);
    response.queries = query.queries.clone();
    response.answers.push(Record::from_rdata(
        name.clone(),
        300,
        RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 9))),
    ));

    // The in-flight query used the old snapshot's validator and captured
    // its generation; the insert must be rejected.
    assert!(
        !pipeline
            .cache
            .insert_with_status_at_epoch(
                &query,
                &response,
                ValidationStatus::Insecure,
                old_generation,
            )
            .await,
        "an insert tagged with the old snapshot generation must be rejected"
    );
    assert!(
        pipeline
            .cache
            .get(&name, RecordType::A, sito_proto::DNSClass::IN)
            .await
            .is_none()
    );

    // The current generation is accepted.
    let current = pipeline.runtime().generation();
    assert!(
        pipeline
            .cache
            .insert_with_status_at_epoch(&query, &response, ValidationStatus::Insecure, current,)
            .await
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

// ---------------------------------------------------------------------------
// ADR-0011 DNS client ACL enforcement (D7b1 tests B/C/D).
// ---------------------------------------------------------------------------

fn acl_clients(
    default_policy: sito_clients::AclDefaultPolicy,
    allow: &[&str],
    deny: &[&str],
) -> sito_clients::ClientsConfig {
    sito_clients::ClientsConfig {
        default_policy,
        acl: sito_clients::ClientAclConfig {
            allow: allow.iter().map(|value| (*value).to_string()).collect(),
            deny: deny.iter().map(|value| (*value).to_string()).collect(),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[tokio::test]
#[allow(clippy::assert_is_empty)]
async fn test_acl_refused_udp_has_no_pipeline_side_effects() {
    use sito_clients::AclDefaultPolicy;

    let clients = acl_clients(AclDefaultPolicy::Allow, &[], &["203.0.113.0/24"]);
    let (pipeline, calls, temp_dir) = policy_pipeline(&[], clients).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;

    let mut query = rewrite_query("refused.example.", RecordType::A);
    query.metadata.recursion_desired = true;
    let mut edns = Edns::new();
    edns.set_max_payload(4096);
    query.set_edns(edns);
    let question = query.queries[0].clone();

    let response = pipeline
        .handle(query, ClientContext::new("203.0.113.5".parse().unwrap()))
        .await
        .expect("refused mode returns a response");

    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    assert_eq!(response.metadata.id, 42);
    assert_eq!(response.metadata.op_code, OpCode::Query);
    assert!(response.metadata.recursion_available);
    assert!(response.metadata.recursion_desired);
    assert_eq!(response.queries, vec![question]);
    assert!(response.answers.is_empty());
    assert!(response.authorities.is_empty());
    assert!(response.additionals.is_empty());
    let response_edns = response.edns.as_ref().expect("EDNS query gets an OPT");
    assert_eq!(response_edns.version(), 0);
    assert_eq!(
        response_edns.max_payload(),
        pipeline.runtime().snapshot().config.dns.edns_udp_size
    );

    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "denied queries must not reach upstream"
    );
    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(
            r#"sito_dns_acl_decisions_total{action="deny",reason="explicit_deny",family="ipv4"} 1"#
        ),
        "{rendered}"
    );
    assert!(
        rendered.contains(
            r#"sito_dns_acl_matched_prefix_total{action="deny",prefix="203.0.113.0/24",family="ipv4"} 1"#
        ),
        "{rendered}"
    );
    assert!(
        rendered.contains(r#"sito_queries_total{proto="udp",qtype="1",verdict="refused"} 1"#),
        "{rendered}"
    );
    // The exposition emits a zero default series, so assert the counter never
    // advanced: identity resolution did not run for the denied query.
    assert!(
        rendered.contains(r#"sito_clients_identified_total{method="ip"} 0"#),
        "identity must not be resolved for denied traffic: {rendered}"
    );

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_allow_keeps_existing_behavior() {
    use sito_clients::AclDefaultPolicy;

    let (pipeline, calls, temp_dir) =
        policy_pipeline(&[], acl_clients(AclDefaultPolicy::Allow, &[], &[])).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;

    let response = pipeline
        .handle(
            rewrite_query("allowed.example.", RecordType::A),
            ClientContext::new("127.0.0.1".parse().unwrap()),
        )
        .await
        .expect("default allow returns the upstream answer");
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(
            r#"sito_dns_acl_decisions_total{action="allow",reason="default_policy",family="ipv4"} 1"#
        ),
        "{rendered}"
    );

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_entry_ids_opt_in_admits_end_to_end() {
    use sito_clients::AclDefaultPolicy;

    let mut clients = acl_clients(AclDefaultPolicy::Deny, &[], &[]);
    clients.acl.allow_entry_ids = true;
    clients.entries = vec![policy_entry("laptop", "127.0.0.1", "default")];
    let (pipeline, calls, temp_dir) = policy_pipeline(&[], clients).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;

    let response = pipeline
        .handle(
            rewrite_query("entry.example.", RecordType::A),
            ClientContext::new("127.0.0.1".parse().unwrap()),
        )
        .await
        .expect("opted-in entry admits");
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(metrics.render_prometheus().contains(
        r#"sito_dns_acl_decisions_total{action="allow",reason="client_entry",family="ipv4"} 1"#
    ));

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_denied_query_writes_no_query_log_or_discovery() {
    use sito_clients::AclDefaultPolicy;

    let (pipeline, calls, temp_dir) =
        policy_pipeline(&[], acl_clients(AclDefaultPolicy::Deny, &[], &[])).await;
    let (pipeline, _metrics, mut log_rx) = with_test_metrics_and_log(pipeline).await;

    let response = pipeline
        .handle(
            rewrite_query("denied.example.", RecordType::A),
            ClientContext::new("198.51.100.9".parse().unwrap()),
        )
        .await
        .expect("refused mode still answers");
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(
        pipeline
            .runtime()
            .snapshot()
            .clients
            .unidentified_clients()
            .is_empty(),
        "a denied client must not enter discovery"
    );
    let received = tokio::time::timeout(std::time::Duration::from_millis(100), log_rx.recv()).await;
    assert!(
        received.is_err(),
        "a denied query must not create a query-log entry: {received:?}"
    );

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_drop_suppresses_response_and_counts_drop() {
    use sito_clients::AclDefaultPolicy;

    let mut clients = acl_clients(AclDefaultPolicy::Deny, &[], &[]);
    clients.acl.deny_response = sito_clients::AclDenyResponse::Drop;
    let (pipeline, calls, temp_dir) = policy_pipeline(&[], clients).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;

    let response = pipeline
        .handle(
            rewrite_query("drop.example.", RecordType::A),
            ClientContext::new("203.0.113.9".parse().unwrap()),
        )
        .await;
    assert!(response.is_none(), "drop sends no DNS frame/datagram");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let rendered = metrics.render_prometheus();
    assert!(rendered.contains(r#"sito_dns_acl_dropped_total{family="ipv4"} 1"#));
    assert!(
        !rendered.contains(r#"sito_queries_total{proto="udp",qtype="1",verdict="refused"}"#),
        "drop mode does not emit a refused query series: {rendered}"
    );

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_precedes_wire_error_paths() {
    use hickory_proto::op::Query;
    use sito_clients::AclDefaultPolicy;

    let (pipeline, calls, temp_dir) =
        policy_pipeline(&[], acl_clients(AclDefaultPolicy::Deny, &[], &[])).await;
    let client = ClientContext::new("198.51.100.10".parse().unwrap());

    let mut multi = rewrite_query("multi.example.", RecordType::A);
    multi.queries.push(Query::query(
        Name::from_str("second.example.").unwrap(),
        RecordType::AAAA,
    ));
    let response = pipeline.handle(multi, client.clone()).await.unwrap();
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::Refused,
        "a denied multi-question probe is REFUSED, not FORMERR"
    );

    let mut badvers = rewrite_query("badvers.example.", RecordType::A);
    let mut edns = Edns::new();
    edns.set_version(1);
    badvers.set_edns(edns);
    let response = pipeline.handle(badvers, client).await.unwrap();
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::Refused,
        "a denied BADVERS-shaped probe is REFUSED, not BADVERS"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_doh_path_sni_and_secret_are_not_credentials() {
    use sito_clients::AclDefaultPolicy;
    use std::collections::HashMap;

    let mut clients = acl_clients(AclDefaultPolicy::Deny, &[], &[]);
    clients.acl.allow_entry_ids = true;
    clients.entries = vec![policy_entry("tablet", "aa:bb:cc:dd:ee:ff", "default")];
    clients.client_id_secrets = HashMap::from([("tablet".to_string(), "s3cret-label".to_string())]);
    let (pipeline, calls, temp_dir) = policy_pipeline(&[], clients).await;

    let mut client = ClientContext::with_id("198.51.100.11".parse().unwrap(), "s3cret-label");
    client.sni = Some("s3cret-label.dns.example".to_string());
    client.id_authenticated = true;
    client.proto = "doh".to_string();
    let response = pipeline
        .handle(rewrite_query("doh.example.", RecordType::A), client)
        .await
        .unwrap();
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::Refused,
        "a secret/path/SNI label must not bypass the source ACL"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_mapped_ipv6_uses_ipv4_rules_end_to_end() {
    use sito_clients::AclDefaultPolicy;

    let (pipeline, calls, temp_dir) = policy_pipeline(
        &[],
        acl_clients(AclDefaultPolicy::Deny, &["127.0.0.0/8"], &[]),
    )
    .await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;

    let response = pipeline
        .handle(
            rewrite_query("mapped.example.", RecordType::A),
            ClientContext::new("::ffff:127.0.0.1".parse().unwrap()),
        )
        .await
        .expect("mapped IPv4 matches the IPv4 allow rule");
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let rendered = metrics.render_prometheus();
    assert!(rendered.contains(
        r#"sito_dns_acl_decisions_total{action="allow",reason="explicit_allow",family="ipv4"} 1"#
    ));
    assert!(
        rendered.contains(
            r#"sito_dns_acl_matched_prefix_total{action="allow",prefix="127.0.0.0/8",family="ipv4"} 1"#
        ),
        "the allow matched-prefix series must be emitted: {rendered}"
    );

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_denied_traffic_ignores_ignore_stats() {
    use sito_clients::AclDefaultPolicy;

    let mut clients = acl_clients(AclDefaultPolicy::Deny, &[], &[]);
    let mut entry = policy_entry("ignored", "198.51.100.12", "default");
    entry.ignore_stats = true;
    entry.ignore_query_log = true;
    clients.entries = vec![entry];
    let (pipeline, calls, temp_dir) = policy_pipeline(&[], clients).await;
    let (pipeline, metrics) = with_test_metrics(pipeline).await;

    let response = pipeline
        .handle(
            rewrite_query("ignore-stats.example.", RecordType::A),
            ClientContext::new("198.51.100.12".parse().unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(
            r#"sito_dns_acl_decisions_total{action="deny",reason="default_policy",family="ipv4"} 1"#
        ),
        "ACL telemetry is not suppressible by identity flags: {rendered}"
    );
    assert!(
        rendered.contains(r#"sito_queries_total{proto="udp",qtype="1",verdict="refused"} 1"#),
        "the refused query series is emitted before identity is known: {rendered}"
    );

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

/// Runs one real DoH request through `DnsPipeline` with the given ACL and
/// `web.trusted_proxies`, returning the DNS rcode and upstream call count.
async fn acl_doh_request(
    clients: sito_clients::ClientsConfig,
    trusted_proxies: Vec<std::net::IpAddr>,
    x_forwarded_for: &str,
    qname: &str,
) -> (ResponseCode, usize, std::path::PathBuf) {
    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = true;
    config.filtering.fail_closed = false;
    config.filtering.lists.clear();
    let mut web = config.get_web_config();
    web.trusted_proxies = trusted_proxies;
    config.set_web_config(web);

    let (pipeline, calls, temp_dir) = policy_pipeline_with_config(config, clients).await;
    let pipeline = std::sync::Arc::new(pipeline);
    let handler = {
        let pipeline = std::sync::Arc::clone(&pipeline);
        move |query: Message, client: ClientContext| {
            let pipeline = std::sync::Arc::clone(&pipeline);
            async move { pipeline.handle(query, client).await }
        }
    };
    let port = sito_test_support::reserve_port_number().unwrap();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = sito_transport::start_doh_listener(
        sito_transport::DohConfig::new(addr, None),
        std::sync::Arc::new(handler),
        shutdown_rx,
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut query = rewrite_query(qname, RecordType::A);
    query.metadata.id = 9100;
    let wire = sito_proto::encode_message(&query).unwrap();
    let response = reqwest::Client::new()
        .post(format!("http://{addr}/dns-query"))
        .header("Content-Type", "application/dns-message")
        .header("X-Forwarded-For", x_forwarded_for)
        .body(wire)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.bytes().await.unwrap();
    let dns_response = sito_proto::decode_message(&body).unwrap();

    let _ = shutdown_tx.send(true);
    let _ = handle.await;
    (
        dns_response.metadata.response_code,
        calls.load(std::sync::atomic::Ordering::SeqCst),
        temp_dir,
    )
}

#[tokio::test]
async fn test_acl_doh_trusted_proxy_xff_cannot_override_raw_peer() {
    use sito_clients::AclDefaultPolicy;

    // Denied raw peer (127.0.0.1), trusted as a proxy, sends an XFF address
    // that the ACL would allow. The raw peer must still be denied.
    let denied_clients = acl_clients(AclDefaultPolicy::Deny, &["192.0.2.0/24"], &[]);
    let (code, calls, temp_dir) = acl_doh_request(
        denied_clients,
        vec!["127.0.0.1".parse().unwrap(), "192.0.2.10".parse().unwrap()],
        "192.0.2.10",
        "xff-denied-peer.example.",
    )
    .await;
    assert_eq!(
        code,
        ResponseCode::Refused,
        "X-Forwarded-For must not admit a denied raw DoH peer"
    );
    assert_eq!(calls, 0);
    let _ = tokio::fs::remove_dir_all(temp_dir).await;

    // Allowed raw peer (127.0.0.1), trusted as a proxy, sends XFF with a denied
    // address. The raw peer must remain admitted.
    let allowed_clients = acl_clients(AclDefaultPolicy::Deny, &["127.0.0.1/32"], &[]);
    let (code, calls, temp_dir) = acl_doh_request(
        allowed_clients,
        vec!["127.0.0.1".parse().unwrap(), "203.0.113.9".parse().unwrap()],
        "203.0.113.9",
        "xff-allowed-peer.example.",
    )
    .await;
    assert_eq!(
        code,
        ResponseCode::NoError,
        "a denied X-Forwarded-For value must not revoke an allowed raw peer"
    );
    assert_eq!(calls, 1);
    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_identity_hints_never_admit() {
    use sito_clients::AclDefaultPolicy;

    let mut clients = acl_clients(AclDefaultPolicy::Deny, &[], &[]);
    clients.trust_arp = true;
    clients.trust_routeros_lease_names = true;
    clients.acl.allow_entry_ids = true;
    clients.entries = vec![
        policy_entry("mac-only", "aa:bb:cc:dd:ee:ff", "default"),
        policy_entry("name-only", "tablet-hostname", "default"),
    ];
    let (pipeline, calls, temp_dir) = policy_pipeline(&[], clients).await;
    let source: std::net::IpAddr = "198.51.100.20".parse().unwrap();
    pipeline
        .runtime()
        .snapshot()
        .clients
        .update_routeros_leases(vec![sito_clients::RouterOsLease {
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            ip: Some(source),
            hostname: Some("tablet-hostname".to_string()),
            comment: Some("tablet-hostname".to_string()),
            verified: true,
        }]);

    let mut client = ClientContext::new(source);
    client.mac = Some("aa:bb:cc:dd:ee:ff".to_string());
    let response = pipeline
        .handle(rewrite_query("identity.example.", RecordType::A), client)
        .await
        .unwrap();
    assert_eq!(
        response.metadata.response_code,
        ResponseCode::Refused,
        "trust_arp/MAC/RouterOS identity must never admit a source"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_trusted_proxy_config_is_not_a_dns_input() {
    use sito_clients::AclDefaultPolicy;

    let mut config = Config::default();
    config.dns.dnssec.validate = false;
    config.filtering.enabled = true;
    config.filtering.fail_closed = false;
    config.filtering.lists.clear();
    let mut web = config.get_web_config();
    // Both the allowed and denied peers are configured trusted proxies; that
    // admin-listener setting still must not change DNS admission.
    web.trusted_proxies = vec!["127.0.0.1".parse().unwrap(), "203.0.113.9".parse().unwrap()];
    config.set_web_config(web);

    let clients = acl_clients(AclDefaultPolicy::Deny, &["127.0.0.1/32"], &[]);
    let (pipeline, calls, temp_dir) = policy_pipeline_with_config(config, clients).await;

    let allowed = pipeline
        .handle(
            rewrite_query("allowed-peer.example.", RecordType::A),
            ClientContext::new("127.0.0.1".parse().unwrap()),
        )
        .await
        .expect("allowed peer is admitted");
    assert_eq!(allowed.metadata.response_code, ResponseCode::NoError);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let mut denied_client =
        ClientContext::with_id("203.0.113.9".parse().unwrap(), "spoofed-forwarded-identity");
    denied_client.sni = Some("spoofed.dns.example".to_string());
    denied_client.proto = "doh".to_string();
    let denied = pipeline
        .handle(
            rewrite_query("denied-peer.example.", RecordType::A),
            denied_client,
        )
        .await
        .unwrap();
    assert_eq!(
        denied.metadata.response_code,
        ResponseCode::Refused,
        "a configured web.trusted_proxies address is still an ordinary DNS peer"
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the denied peer must not reach upstream"
    );

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test]
async fn test_acl_hot_reload_swaps_policy_atomically() {
    use sito_clients::AclDefaultPolicy;

    let allow_clients = acl_clients(AclDefaultPolicy::Allow, &[], &[]);
    let deny_clients = acl_clients(AclDefaultPolicy::Deny, &[], &[]);
    let (pipeline, _calls, temp_dir) = policy_pipeline(&[], allow_clients.clone()).await;

    let source: std::net::IpAddr = "203.0.113.30".parse().unwrap();
    let allowed = pipeline
        .handle(
            rewrite_query("reload.example.", RecordType::A),
            ClientContext::new(source),
        )
        .await
        .expect("allow snapshot answers");
    assert_eq!(allowed.metadata.response_code, ResponseCode::NoError);

    pipeline
        .runtime()
        .set_clients(sito_clients::ClientRegistry::new(deny_clients));
    let denied = pipeline
        .handle(
            rewrite_query("reload.example.", RecordType::A),
            ClientContext::new(source),
        )
        .await
        .expect("deny snapshot answers with REFUSED");
    assert_eq!(denied.metadata.response_code, ResponseCode::Refused);

    pipeline
        .runtime()
        .set_clients(sito_clients::ClientRegistry::new(allow_clients));
    let allowed_again = pipeline
        .handle(
            rewrite_query("reload.example.", RecordType::A),
            ClientContext::new(source),
        )
        .await
        .expect("restored allow snapshot answers");
    assert_eq!(allowed_again.metadata.response_code, ResponseCode::NoError);

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_acl_logs_contain_only_network_metadata() {
    use sito_clients::AclDefaultPolicy;
    use std::fmt::Write as _;
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

    struct CaptureLayer {
        events: Arc<Mutex<Vec<String>>>,
    }

    struct FieldCapture(String);
    impl Visit for FieldCapture {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }

    impl<S: tracing::Subscriber> Layer<S> for CaptureLayer {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            let mut visitor = FieldCapture(String::new());
            event.record(&mut visitor);
            self.events.lock().expect("capture lock").push(visitor.0);
        }
    }

    let buffer = Arc::new(Mutex::new(Vec::new()));
    let capture = CaptureLayer {
        events: Arc::clone(&buffer),
    };
    let subscriber = tracing_subscriber::registry().with(capture);

    let clients = acl_clients(AclDefaultPolicy::Deny, &[], &[]);
    let (pipeline, _calls, temp_dir) = policy_pipeline(&[], clients).await;
    let mut client =
        ClientContext::with_id("198.51.100.31".parse().unwrap(), "s3cret-client-label");
    client.sni = Some("s3cret-client-label.dns.example".to_string());
    client.id_authenticated = true;
    client.proto = "doh".to_string();
    let query = rewrite_query("pii-secret-name.example.", RecordType::A);

    // Scoped dispatch: `with_default` is thread-local, and `block_in_place`
    // keeps the query on this thread for the whole await. No process-global
    // subscriber is installed.
    let response = tracing::subscriber::with_default(subscriber, || {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(pipeline.handle(query, client))
        })
    })
    .unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::Refused);

    let logs = buffer.lock().unwrap().join("\n");
    assert!(logs.contains("DNS client ACL denied"), "{logs}");
    assert!(logs.contains("198.51.100.31"), "{logs}");
    assert!(logs.contains("doh"), "{logs}");
    assert!(logs.contains("action=\"deny\""), "{logs}");
    for forbidden in [
        "pii-secret-name.example",
        "s3cret-client-label",
        "s3cret-client-label.dns.example",
        "dns-query",
        "X-Forwarded-For",
    ] {
        assert!(
            !logs.contains(forbidden),
            "ACL logs must not contain {forbidden}: {logs}"
        );
    }

    let _ = tokio::fs::remove_dir_all(temp_dir).await;
}
