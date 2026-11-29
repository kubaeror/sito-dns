//! Prometheus text exposition rendering.

#[allow(clippy::wildcard_imports)]
use super::*;

use std::fmt::Write;

use super::labels::escape_label_value;

impl MetricsRegistry {
    /// Generates the Prometheus text exposition representation conforming to Table 14.2.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        self.render_query_family(&mut out);
        self.render_acl_family(&mut out);
        self.render_upstream_family(&mut out);
        self.render_cache_family(&mut out);
        self.render_filter_family(&mut out);
        self.render_dnssec_client_family(&mut out);
        self.render_ha_retention_family(&mut out);
        self.render_ha_promotion_family(&mut out);
        self.render_ha_state_distribution_family(&mut out);
        self.render_build_info(&mut out);
        out
    }

    /// Query counters and latency histogram.
    fn render_query_family(&self, out: &mut String) {
        // 1. sito_queries_total
        out.push_str("# HELP sito_queries_total Total DNS queries processed\n");
        out.push_str("# TYPE sito_queries_total counter\n");
        {
            let map = sito_core::sync::read_or_recover(&self.queries_total);
            if map.is_empty() {
                out.push_str(
                    "sito_queries_total{proto=\"udp\",qtype=\"1\",verdict=\"allowed\"} 0\n",
                );
            } else {
                let mut entries: Vec<(Arc<str>, u16, Arc<str>, u64)> = map
                    .iter()
                    .map(|(&(proto, qtype, verdict), count)| {
                        (
                            self.labels.label(proto),
                            qtype,
                            self.labels.label(verdict),
                            count.load(Ordering::Relaxed),
                        )
                    })
                    .collect();
                // BTreeMap ordering: proto, qtype rendered as string, verdict.
                entries.sort_by(|a, b| {
                    a.0.as_ref()
                        .cmp(b.0.as_ref())
                        .then_with(|| a.1.to_string().cmp(&b.1.to_string()))
                        .then_with(|| a.2.as_ref().cmp(b.2.as_ref()))
                });
                for (proto, qtype, verdict, count) in entries {
                    let qtype_label = if qtype == QTYPE_OTHER {
                        QTYPE_OTHER_LABEL.to_string()
                    } else {
                        qtype.to_string()
                    };
                    let _ = writeln!(
                        out,
                        "sito_queries_total{{proto=\"{}\",qtype=\"{}\",verdict=\"{}\"}} {count}",
                        escape_label_value(&proto),
                        qtype_label,
                        escape_label_value(&verdict)
                    );
                }
            }
        }

        // 1b. sito_transport_queries_total
        out.push_str("# HELP sito_transport_queries_total Total DNS queries by transport\n");
        out.push_str("# TYPE sito_transport_queries_total counter\n");
        {
            let map = sito_core::sync::read_or_recover(&self.transport_queries_total);
            if map.is_empty() {
                out.push_str("sito_transport_queries_total{proto=\"udp\"} 0\n");
            } else {
                let mut entries: Vec<(Arc<str>, u64)> = map
                    .iter()
                    .map(|(&proto, count)| {
                        (self.labels.label(proto), count.load(Ordering::Relaxed))
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
                for (proto, count) in entries {
                    let _ = writeln!(
                        out,
                        "sito_transport_queries_total{{proto=\"{}\"}} {count}",
                        escape_label_value(&proto)
                    );
                }
            }
        }

        // 2. sito_query_duration_seconds
        out.push_str("# HELP sito_query_duration_seconds Histogram of query duration in seconds\n");
        out.push_str("# TYPE sito_query_duration_seconds histogram\n");
        {
            let map = sito_core::sync::read_or_recover(&self.query_duration);
            if map.is_empty() {
                for &b in LATENCY_BUCKETS {
                    let _ = writeln!(
                        out,
                        "sito_query_duration_seconds_bucket{{verdict=\"allowed\",le=\"{b}\"}} 0"
                    );
                }
                out.push_str(
                    "sito_query_duration_seconds_bucket{verdict=\"allowed\",le=\"+Inf\"} 0\n",
                );
                out.push_str("sito_query_duration_seconds_sum{verdict=\"allowed\"} 0\n");
                out.push_str("sito_query_duration_seconds_count{verdict=\"allowed\"} 0\n");
            } else {
                let mut entries: Vec<(Arc<str>, Arc<Mutex<HistogramState>>)> = map
                    .iter()
                    .map(|(&verdict, hist)| (self.labels.label(verdict), Arc::clone(hist)))
                    .collect();
                entries.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
                for (verdict, hist) in entries {
                    let hist = sito_core::sync::lock_or_recover(&hist);
                    for (i, &b) in LATENCY_BUCKETS.iter().enumerate() {
                        let c = hist.counts[i];
                        let _ = writeln!(
                            out,
                            "sito_query_duration_seconds_bucket{{verdict=\"{}\",le=\"{b}\"}} {c}",
                            escape_label_value(&verdict)
                        );
                    }
                    let _ = writeln!(
                        out,
                        "sito_query_duration_seconds_bucket{{verdict=\"{}\",le=\"+Inf\"}} {}",
                        escape_label_value(&verdict),
                        hist.count
                    );
                    let _ = writeln!(
                        out,
                        "sito_query_duration_seconds_sum{{verdict=\"{}\"}} {}",
                        escape_label_value(&verdict),
                        hist.sum
                    );
                    let _ = writeln!(
                        out,
                        "sito_query_duration_seconds_count{{verdict=\"{}\"}} {}",
                        escape_label_value(&verdict),
                        hist.count
                    );
                }
            }
        }
    }

    /// DNS client ACL counters (ADR-0011).
    fn render_acl_family(&self, out: &mut String) {
        // 1c. sito_dns_acl_decisions_total
        out.push_str("# HELP sito_dns_acl_decisions_total DNS client ACL admission decisions\n");
        out.push_str("# TYPE sito_dns_acl_decisions_total counter\n");
        {
            let map = sito_core::sync::read_or_recover(&self.acl_decisions);
            if map.is_empty() {
                out.push_str(
                    "sito_dns_acl_decisions_total{action=\"allow\",reason=\"default_policy\",family=\"ipv4\"} 0\n",
                );
            } else {
                let mut entries: Vec<ThreeLabelCount> = map
                    .iter()
                    .map(|(&(action, reason, family), count)| {
                        (
                            self.labels.label(action),
                            self.labels.label(reason),
                            self.labels.label(family),
                            count.load(Ordering::Relaxed),
                        )
                    })
                    .collect();
                entries.sort_by(|a, b| {
                    a.0.as_ref()
                        .cmp(b.0.as_ref())
                        .then_with(|| a.1.as_ref().cmp(b.1.as_ref()))
                        .then_with(|| a.2.as_ref().cmp(b.2.as_ref()))
                });
                for (action, reason, family, count) in entries {
                    let _ = writeln!(
                        out,
                        "sito_dns_acl_decisions_total{{action=\"{}\",reason=\"{}\",family=\"{}\"}} {count}",
                        escape_label_value(&action),
                        escape_label_value(&reason),
                        escape_label_value(&family)
                    );
                }
            }
        }

        // 1d. sito_dns_acl_matched_prefix_total
        out.push_str(
            "# HELP sito_dns_acl_matched_prefix_total DNS client ACL decisions by canonical matched prefix\n",
        );
        out.push_str("# TYPE sito_dns_acl_matched_prefix_total counter\n");
        {
            let map = sito_core::sync::read_or_recover(&self.acl_matched_prefix);
            if map.is_empty() {
                // Neutral placeholder: never synthesize a real configured
                // prefix (0.0.0.0/0) into an empty series.
                out.push_str(
                    "sito_dns_acl_matched_prefix_total{action=\"allow\",prefix=\"__none__\",family=\"ipv4\"} 0\n",
                );
            } else {
                let mut entries: Vec<ThreeLabelCount> = map
                    .iter()
                    .map(|(&(action, prefix, family), count)| {
                        (
                            self.labels.label(action),
                            self.acl_prefix_labels.label(prefix),
                            self.labels.label(family),
                            count.load(Ordering::Relaxed),
                        )
                    })
                    .collect();
                entries.sort_by(|a, b| {
                    a.0.as_ref()
                        .cmp(b.0.as_ref())
                        .then_with(|| a.1.as_ref().cmp(b.1.as_ref()))
                        .then_with(|| a.2.as_ref().cmp(b.2.as_ref()))
                });
                for (action, prefix, family, count) in entries {
                    let _ = writeln!(
                        out,
                        "sito_dns_acl_matched_prefix_total{{action=\"{}\",prefix=\"{}\",family=\"{}\"}} {count}",
                        escape_label_value(&action),
                        escape_label_value(&prefix),
                        escape_label_value(&family)
                    );
                }
            }
        }

        // 1e. sito_dns_acl_dropped_total
        out.push_str(
            "# HELP sito_dns_acl_dropped_total DNS queries denied and silently dropped by the client ACL\n",
        );
        out.push_str("# TYPE sito_dns_acl_dropped_total counter\n");
        let _ = writeln!(
            out,
            "sito_dns_acl_dropped_total{{family=\"ipv4\"}} {}",
            self.acl_dropped_ipv4.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "sito_dns_acl_dropped_total{{family=\"ipv6\"}} {}",
            self.acl_dropped_ipv6.load(Ordering::Relaxed)
        );
    }

    /// Upstream latency, error, and health families.
    fn render_upstream_family(&self, out: &mut String) {
        // 3. sito_upstream_rtt_seconds
        out.push_str("# HELP sito_upstream_rtt_seconds Upstream round-trip time in seconds\n");
        out.push_str("# TYPE sito_upstream_rtt_seconds histogram\n");
        {
            let map = sito_core::sync::read_or_recover(&self.upstream_rtt);
            if map.is_empty() {
                for &b in LATENCY_BUCKETS {
                    let _ = writeln!(
                        out,
                        "sito_upstream_rtt_seconds_bucket{{upstream=\"default\",le=\"{b}\"}} 0"
                    );
                }
                out.push_str(
                    "sito_upstream_rtt_seconds_bucket{upstream=\"default\",le=\"+Inf\"} 0\n",
                );
                out.push_str("sito_upstream_rtt_seconds_sum{upstream=\"default\"} 0\n");
                out.push_str("sito_upstream_rtt_seconds_count{upstream=\"default\"} 0\n");
            } else {
                let mut entries: Vec<(Arc<str>, Arc<Mutex<HistogramState>>)> = map
                    .iter()
                    .map(|(&upstream, hist)| (self.labels.label(upstream), Arc::clone(hist)))
                    .collect();
                entries.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
                for (upstream, hist) in entries {
                    let hist = sito_core::sync::lock_or_recover(&hist);
                    for (i, &b) in LATENCY_BUCKETS.iter().enumerate() {
                        let c = hist.counts[i];
                        let _ = writeln!(
                            out,
                            "sito_upstream_rtt_seconds_bucket{{upstream=\"{}\",le=\"{b}\"}} {c}",
                            escape_label_value(&upstream)
                        );
                    }
                    let _ = writeln!(
                        out,
                        "sito_upstream_rtt_seconds_bucket{{upstream=\"{}\",le=\"+Inf\"}} {}",
                        escape_label_value(&upstream),
                        hist.count
                    );
                    let _ = writeln!(
                        out,
                        "sito_upstream_rtt_seconds_sum{{upstream=\"{}\"}} {}",
                        escape_label_value(&upstream),
                        hist.sum
                    );
                    let _ = writeln!(
                        out,
                        "sito_upstream_rtt_seconds_count{{upstream=\"{}\"}} {}",
                        escape_label_value(&upstream),
                        hist.count
                    );
                }
            }
        }

        // 4. sito_upstream_errors_total
        out.push_str("# HELP sito_upstream_errors_total Total errors encountered per upstream\n");
        out.push_str("# TYPE sito_upstream_errors_total counter\n");
        {
            let map = sito_core::sync::read_or_recover(&self.upstream_errors);
            if map.is_empty() {
                out.push_str(
                    "sito_upstream_errors_total{upstream=\"default\",kind=\"timeout\"} 0\n",
                );
            } else {
                let mut entries: Vec<(Arc<str>, Arc<str>, u64)> = map
                    .iter()
                    .map(|(&(upstream, kind), count)| {
                        (
                            self.labels.label(upstream),
                            self.labels.label(kind),
                            count.load(Ordering::Relaxed),
                        )
                    })
                    .collect();
                entries.sort_by(|a, b| {
                    a.0.as_ref()
                        .cmp(b.0.as_ref())
                        .then_with(|| a.1.as_ref().cmp(b.1.as_ref()))
                });
                for (upstream, kind, count) in entries {
                    let _ = writeln!(
                        out,
                        "sito_upstream_errors_total{{upstream=\"{}\",kind=\"{}\"}} {count}",
                        escape_label_value(&upstream),
                        escape_label_value(&kind)
                    );
                }
            }
        }

        // 5. sito_upstream_cancelled_total
        out.push_str(
            "# HELP sito_upstream_cancelled_total Upstream parallel attempts cancelled before answering\n",
        );
        out.push_str("# TYPE sito_upstream_cancelled_total counter\n");
        {
            let map = sito_core::sync::read_or_recover(&self.upstream_cancelled);
            if map.is_empty() {
                out.push_str("sito_upstream_cancelled_total{upstream=\"default\"} 0\n");
            } else {
                let mut entries: Vec<(Arc<str>, u64)> = map
                    .iter()
                    .map(|(&upstream, count)| {
                        (self.labels.label(upstream), count.load(Ordering::Relaxed))
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
                for (upstream, count) in entries {
                    let _ = writeln!(
                        out,
                        "sito_upstream_cancelled_total{{upstream=\"{}\"}} {count}",
                        escape_label_value(&upstream)
                    );
                }
            }
        }

        // 6. sito_upstream_health
        out.push_str("# HELP sito_upstream_health Upstream resolver health status (1 = healthy, 0 = degraded/down)\n");
        out.push_str("# TYPE sito_upstream_health gauge\n");
        {
            let map = sito_core::sync::read_or_recover(&self.upstream_health);
            if map.is_empty() {
                out.push_str("sito_upstream_health{upstream=\"default\"} 1\n");
            } else {
                let mut entries: Vec<(Arc<str>, f64)> = map
                    .iter()
                    .map(|(&upstream, health)| {
                        (
                            self.labels.label(upstream),
                            f64::from_bits(health.load(Ordering::Relaxed)),
                        )
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
                for (upstream, health) in entries {
                    let _ = writeln!(
                        out,
                        "sito_upstream_health{{upstream=\"{}\"}} {health}",
                        escape_label_value(&upstream)
                    );
                }
            }
        }
    }

    /// Cache hit/miss, DNSSEC key-cache, and stale-serve families.
    fn render_cache_family(&self, out: &mut String) {
        // 7. sito_cache_hits_total & misses
        out.push_str("# HELP sito_cache_hits_total Total DNS cache hits\n");
        out.push_str("# TYPE sito_cache_hits_total counter\n");
        let _ = writeln!(
            out,
            "sito_cache_hits_total {}",
            self.cache_hits.load(Ordering::Relaxed)
        );

        out.push_str("# HELP sito_cache_misses_total Total DNS cache misses\n");
        out.push_str("# TYPE sito_cache_misses_total counter\n");
        let _ = writeln!(
            out,
            "sito_cache_misses_total {}",
            self.cache_misses.load(Ordering::Relaxed)
        );

        // 8. sito_dnssec_key_cache_* and sito_cache_size_bytes
        out.push_str("# HELP sito_dnssec_key_cache_hits_total DNSSEC validated-key cache hits\n");
        out.push_str("# TYPE sito_dnssec_key_cache_hits_total counter\n");
        let _ = writeln!(
            out,
            "sito_dnssec_key_cache_hits_total {}",
            self.dnssec_key_cache_hits.load(Ordering::Relaxed)
        );
        out.push_str(
            "# HELP sito_dnssec_key_cache_misses_total DNSSEC validated-key cache misses\n",
        );
        out.push_str("# TYPE sito_dnssec_key_cache_misses_total counter\n");
        let _ = writeln!(
            out,
            "sito_dnssec_key_cache_misses_total {}",
            self.dnssec_key_cache_misses.load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_cache_size_bytes Current memory size of cache in bytes\n");
        out.push_str("# TYPE sito_cache_size_bytes gauge\n");
        let _ = writeln!(
            out,
            "sito_cache_size_bytes {}",
            self.cache_size_bytes.load(Ordering::Relaxed)
        );
        out.push_str(
            "# HELP sito_cache_ttl_reclamps_total Entries re-clamped by a TTL-only cache apply\n",
        );
        out.push_str("# TYPE sito_cache_ttl_reclamps_total counter\n");
        let _ = writeln!(
            out,
            "sito_cache_ttl_reclamps_total {}",
            self.cache_ttl_reclamps.load(Ordering::Relaxed)
        );

        // 9. sito_cache_stale_served_total
        out.push_str("# HELP sito_cache_stale_served_total Total stale cache answers served\n");
        out.push_str("# TYPE sito_cache_stale_served_total counter\n");
        let _ = writeln!(
            out,
            "sito_cache_stale_served_total {}",
            self.cache_stale_served.load(Ordering::Relaxed)
        );
    }

    /// Filter rule and compile-duration families.
    fn render_filter_family(&self, out: &mut String) {
        // 10. sito_filter_rules
        out.push_str("# HELP sito_filter_rules Number of active filter rules per list\n");
        out.push_str("# TYPE sito_filter_rules gauge\n");
        let _ = writeln!(
            out,
            "sito_filter_rules{{list=\"total\"}} {}",
            self.filter_rules.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP sito_filter_state Filter engine lifecycle (0 disabled, 1 loading, 2 ready, 3 failed)\n",
        );
        out.push_str("# TYPE sito_filter_state gauge\n");
        let _ = writeln!(
            out,
            "sito_filter_state {}",
            self.filter_state.load(Ordering::Relaxed)
        );
        out.push_str(
            "# HELP sito_filter_lists_loaded Configured filter lists loaded in the last reload\n",
        );
        out.push_str("# TYPE sito_filter_lists_loaded gauge\n");
        let _ = writeln!(
            out,
            "sito_filter_lists_loaded {}",
            self.filter_lists_loaded.load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_filter_lists_failed Configured filter lists that failed in the last reload\n");
        out.push_str("# TYPE sito_filter_lists_failed gauge\n");
        let _ = writeln!(
            out,
            "sito_filter_lists_failed {}",
            self.filter_lists_failed.load(Ordering::Relaxed)
        );
        out.push_str(
            "# HELP sito_filter_degraded_groups Groups with degraded or unpublishable rules (budget/limit, missing list, invalid-only)\n",
        );
        out.push_str("# TYPE sito_filter_degraded_groups gauge\n");
        let _ = writeln!(
            out,
            "sito_filter_degraded_groups {}",
            self.filter_degraded_groups.load(Ordering::Relaxed)
        );
        out.push_str(
            "# HELP sito_filter_dropped_regex_patterns Regex/wildcard patterns dropped from the active snapshot\n",
        );
        out.push_str("# TYPE sito_filter_dropped_regex_patterns gauge\n");
        let _ = writeln!(
            out,
            "sito_filter_dropped_regex_patterns {}",
            self.filter_dropped_regex.load(Ordering::Relaxed)
        );
        out.push_str(
            "# HELP sito_filter_unavailable No usable filter snapshot is active (1 = unavailable; fail_closed answers SERVFAIL)\n",
        );
        out.push_str("# TYPE sito_filter_unavailable gauge\n");
        let _ = writeln!(
            out,
            "sito_filter_unavailable {}",
            self.filter_unavailable.load(Ordering::Relaxed)
        );

        // 11. sito_filter_compile_seconds
        out.push_str(
            "# HELP sito_filter_compile_seconds Compilation duration for filter rule trie\n",
        );
        out.push_str("# TYPE sito_filter_compile_seconds histogram\n");
        {
            let hist = sito_core::sync::lock_or_recover(&self.filter_compile_seconds);
            for (i, &b) in LATENCY_BUCKETS.iter().enumerate() {
                let c = hist.counts[i];
                let _ = writeln!(out, "sito_filter_compile_seconds_bucket{{le=\"{b}\"}} {c}");
            }
            let _ = writeln!(
                out,
                "sito_filter_compile_seconds_bucket{{le=\"+Inf\"}} {}",
                hist.count
            );
            let _ = writeln!(out, "sito_filter_compile_seconds_sum {}", hist.sum);
            let _ = writeln!(out, "sito_filter_compile_seconds_count {}", hist.count);
        }
    }

    /// DNSSEC, client, and DoH bypass families.
    fn render_dnssec_client_family(&self, out: &mut String) {
        // 11a. sito_dnssec_validations_total
        out.push_str(
            "# HELP sito_dnssec_validations_total Total DNSSEC validation outcomes (NTA bypasses excluded)\n",
        );
        out.push_str("# TYPE sito_dnssec_validations_total counter\n");
        for (result, value) in [
            ("secure", &self.dnssec_validations_secure),
            ("insecure", &self.dnssec_validations_insecure),
            ("bogus", &self.dnssec_validations_bogus),
            ("indeterminate", &self.dnssec_validations_indeterminate),
        ] {
            let _ = writeln!(
                out,
                "sito_dnssec_validations_total{{result=\"{result}\"}} {}",
                value.load(Ordering::Relaxed)
            );
        }

        // 12. sito_dnssec_bogus_total
        out.push_str("# HELP sito_dnssec_bogus_total Total DNSSEC bogus responses detected\n");
        out.push_str("# TYPE sito_dnssec_bogus_total counter\n");
        {
            let map = sito_core::sync::lock_or_recover(&self.dnssec_bogus);
            if map.is_empty() {
                out.push_str("sito_dnssec_bogus_total{upstream=\"default\"} 0\n");
            } else {
                for (upstream, count) in map.iter() {
                    let _ = writeln!(
                        out,
                        "sito_dnssec_bogus_total{{upstream=\"{}\"}} {count}",
                        escape_label_value(upstream)
                    );
                }
            }
        }

        // 11b. sito_dnssec_fetch_failures_total
        out.push_str(
            "# HELP sito_dnssec_fetch_failures_total Total DNSSEC key fetches refused by budget or deadline\n",
        );
        out.push_str("# TYPE sito_dnssec_fetch_failures_total counter\n");
        let _ = writeln!(
            out,
            "sito_dnssec_fetch_failures_total{{kind=\"budget\"}} {}",
            self.dnssec_fetch_budget_failures.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "sito_dnssec_fetch_failures_total{{kind=\"deadline\"}} {}",
            self.dnssec_fetch_deadline_failures.load(Ordering::Relaxed)
        );

        // 13. sito_clients_identified_total
        out.push_str("# HELP sito_clients_identified_total Total clients successfully identified by method\n");
        out.push_str("# TYPE sito_clients_identified_total counter\n");
        {
            let map = sito_core::sync::read_or_recover(&self.clients_identified);
            if map.is_empty() {
                out.push_str("sito_clients_identified_total{method=\"ip\"} 0\n");
            } else {
                let mut entries: Vec<(Arc<str>, u64)> = map
                    .iter()
                    .map(|(&method, count)| {
                        (self.labels.label(method), count.load(Ordering::Relaxed))
                    })
                    .collect();
                entries.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
                for (method, count) in entries {
                    let _ = writeln!(
                        out,
                        "sito_clients_identified_total{{method=\"{}\"}} {count}",
                        escape_label_value(&method)
                    );
                }
            }
        }

        // 14. sito_doh_bypass_blocked_total
        out.push_str(
            "# HELP sito_doh_bypass_blocked_total Total encrypted DNS bypass attempts blocked\n",
        );
        out.push_str("# TYPE sito_doh_bypass_blocked_total counter\n");
        let _ = writeln!(
            out,
            "sito_doh_bypass_blocked_total {}",
            self.doh_bypass_blocked.load(Ordering::Relaxed)
        );
    }

    /// HA replication and promotion families.
    fn render_ha_family(&self, out: &mut String) {
        // 15. sito_ha_slaves_connected
        out.push_str(
            "# HELP sito_ha_slaves_connected Number of HA replica slaves currently connected\n",
        );
        out.push_str("# TYPE sito_ha_slaves_connected gauge\n");
        let _ = writeln!(
            out,
            "sito_ha_slaves_connected {}",
            self.ha_slaves_connected.load(Ordering::Relaxed)
        );

        // 16. sito_ha_config_version
        out.push_str("# HELP sito_ha_config_version Configuration version of HA node instances\n");
        out.push_str("# TYPE sito_ha_config_version gauge\n");
        {
            let map = sito_core::sync::lock_or_recover(&self.ha_config_version);
            if map.is_empty() {
                out.push_str("sito_ha_config_version{instance=\"local\"} 1\n");
            } else {
                for (instance, version) in map.iter() {
                    let _ = writeln!(
                        out,
                        "sito_ha_config_version{{instance=\"{}\"}} {version}",
                        escape_label_value(instance)
                    );
                }
            }
        }

        // 17. sito_ha_diverged
        out.push_str(
            "# HELP sito_ha_diverged Whether the master observed a version-continuity divergence with a slave (1 = diverged)\n",
        );
        out.push_str("# TYPE sito_ha_diverged gauge\n");
        {
            let map = sito_core::sync::lock_or_recover(&self.ha_diverged);
            for (instance, diverged) in map.iter() {
                let _ = writeln!(
                    out,
                    "sito_ha_diverged{{instance=\"{}\"}} {}",
                    escape_label_value(instance),
                    u8::from(*diverged)
                );
            }
        }

        // 18. sito_ha_startup_noop_total
        out.push_str(
            "# HELP sito_ha_startup_noop_total HA startup paths that left replication inactive\n",
        );
        out.push_str("# TYPE sito_ha_startup_noop_total counter\n");
        {
            let map = sito_core::sync::lock_or_recover(&self.ha_startup_noop);
            for ((role, reason), count) in map.iter() {
                let _ = writeln!(
                    out,
                    "sito_ha_startup_noop_total{{role=\"{}\",reason=\"{}\"}} {count}",
                    escape_label_value(role),
                    escape_label_value(reason)
                );
            }
        }

        // 17b. sito_ha_protocol_rejections_total
        {
            let map = sito_core::sync::lock_or_recover(&self.ha_protocol_rejections);
            if !map.is_empty() {
                out.push_str(
                    "# HELP sito_ha_protocol_rejections_total HA peers rejected for an incompatible protocol version\n",
                );
                out.push_str("# TYPE sito_ha_protocol_rejections_total counter\n");
                for ((role, reason), count) in map.iter() {
                    let _ = writeln!(
                        out,
                        "sito_ha_protocol_rejections_total{{role=\"{}\",reason=\"{}\"}} {count}",
                        escape_label_value(role),
                        escape_label_value(reason)
                    );
                }
            }
        }
    }

    /// Query log and stats-retention families.
    fn render_retention_family(&self, out: &mut String) {
        // 19. sito_querylog_dropped_total
        out.push_str("# HELP sito_querylog_dropped_total Total query log entries dropped due to buffer overflow\n");
        out.push_str("# TYPE sito_querylog_dropped_total counter\n");
        let _ = writeln!(
            out,
            "sito_querylog_dropped_total {}",
            self.querylog_dropped.load(Ordering::Relaxed)
        );

        // 20. Stats retention / rollup cleanup
        out.push_str("# HELP sito_stats_retention_last_success_seconds Unix timestamp of the last successful stats retention sweep\n");
        out.push_str("# TYPE sito_stats_retention_last_success_seconds gauge\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_last_success_seconds {}",
            self.stats_retention_last_success_seconds
                .load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_last_failure_seconds Unix timestamp of the last failed stats retention sweep\n");
        out.push_str("# TYPE sito_stats_retention_last_failure_seconds gauge\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_last_failure_seconds {}",
            self.stats_retention_last_failure_seconds
                .load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_last_duration_millis Duration of the last stats retention sweep\n");
        out.push_str("# TYPE sito_stats_retention_last_duration_millis gauge\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_last_duration_millis {}",
            self.stats_retention_last_duration_millis
                .load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_deleted_rows_total Detailed query-log rows deleted by retention\n");
        out.push_str("# TYPE sito_stats_retention_deleted_rows_total counter\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_deleted_rows_total {}",
            self.stats_retention_deleted_rows_total
                .load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_rollup_deleted_rows_total Expired hourly rollup rows deleted by retention\n");
        out.push_str("# TYPE sito_stats_retention_rollup_deleted_rows_total counter\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_rollup_deleted_rows_total {}",
            self.stats_retention_rollup_deleted_rows_total
                .load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_failures_total Failed stats retention sweeps\n");
        out.push_str("# TYPE sito_stats_retention_failures_total counter\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_failures_total {}",
            self.stats_retention_failures_total.load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_skipped_hours_total Closed row-free hours skipped by the conservative guard (not a performance signal)\n");
        out.push_str("# TYPE sito_stats_retention_skipped_hours_total counter\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_skipped_hours_total{{reason=\"row_free\"}} {}",
            self.stats_retention_skipped_hours_total
                .load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_reopened_hours_total Hours processed while a late-row dirty marker was present\n");
        out.push_str("# TYPE sito_stats_retention_reopened_hours_total counter\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_reopened_hours_total {}",
            self.stats_retention_reopened_hours_total
                .load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_markers_cleaned_total Stale no-row dirty markers removed by the explicit bounded cleanup\n");
        out.push_str("# TYPE sito_stats_retention_markers_cleaned_total counter\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_markers_cleaned_total {}",
            self.stats_retention_markers_cleaned_total
                .load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_dirty_hours Remaining stats_dirty_hours markers after the latest sweep\n");
        out.push_str("# TYPE sito_stats_retention_dirty_hours gauge\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_dirty_hours {}",
            self.stats_retention_dirty_hours.load(Ordering::Relaxed)
        );
        out.push_str("# HELP sito_stats_retention_watermark_lag_seconds now minus stats_watermark.last_ts (diagnostic only)\n");
        out.push_str("# TYPE sito_stats_retention_watermark_lag_seconds gauge\n");
        let _ = writeln!(
            out,
            "sito_stats_retention_watermark_lag_seconds {}",
            self.stats_retention_watermark_lag_seconds
                .load(Ordering::Relaxed)
        );
        {
            let errors = sito_core::sync::lock_or_recover(&self.stats_retention_skip_errors);
            if !errors.is_empty() {
                out.push_str("# HELP sito_stats_retention_skip_errors_total Sweeps where the dirty-hour guard was disabled, by bounded reason\n");
                out.push_str("# TYPE sito_stats_retention_skip_errors_total counter\n");
                for (reason, count) in errors.iter() {
                    let _ = writeln!(
                        out,
                        "sito_stats_retention_skip_errors_total{{reason=\"{}\"}} {count}",
                        escape_label_value(reason)
                    );
                }
            }
        }
        out.push_str(
            "# HELP sito_stats_rollup_retention_days Configured hourly rollup retention in days\n",
        );
        out.push_str("# TYPE sito_stats_rollup_retention_days gauge\n");
        let _ = writeln!(
            out,
            "sito_stats_rollup_retention_days {}",
            self.stats_rollup_retention_days.load(Ordering::Relaxed)
        );
    }

    /// HA, querylog, and stats-retention families.
    fn render_ha_retention_family(&self, out: &mut String) {
        self.render_ha_family(out);
        self.render_retention_family(out);
    }

    /// ADR-0010 promotion families.
    ///
    /// Nothing is emitted unless HA startup marked promotion as configured. A
    /// configured-but-disabled cluster emits only the truthful `enabled 0`
    /// gauge; lease/term/counter series would otherwise suggest an engine is
    /// running. Every label value is normalized to a bounded set.
    fn render_ha_promotion_family(&self, out: &mut String) {
        if !self.ha_promotion_configured.load(Ordering::Relaxed) {
            return;
        }
        out.push_str("# HELP sito_ha_promotion_enabled Whether automatic promotion is enabled on this node\n");
        out.push_str("# TYPE sito_ha_promotion_enabled gauge\n");
        let _ = writeln!(
            out,
            "sito_ha_promotion_enabled {}",
            u8::from(self.ha_promotion_enabled.load(Ordering::Relaxed))
        );
        if !self.ha_promotion_enabled.load(Ordering::Relaxed) {
            return;
        }

        out.push_str(
            "# HELP sito_ha_promotion_lease_held Whether this node currently holds a live lease\n",
        );
        out.push_str("# TYPE sito_ha_promotion_lease_held gauge\n");
        let _ = writeln!(
            out,
            "sito_ha_promotion_lease_held {}",
            u8::from(self.ha_promotion_lease_held.load(Ordering::Relaxed))
        );

        out.push_str("# HELP sito_ha_promotion_term Cluster term held or attempted by the promotion engine\n");
        out.push_str("# TYPE sito_ha_promotion_term gauge\n");
        let _ = writeln!(
            out,
            "sito_ha_promotion_term {}",
            self.ha_promotion_term.load(Ordering::Relaxed)
        );

        {
            let map = sito_core::sync::lock_or_recover(&self.ha_promotion_attempts);
            if !map.is_empty() {
                out.push_str("# HELP sito_ha_promotion_attempts_total Promotion acquisition attempts by bounded result\n");
                out.push_str("# TYPE sito_ha_promotion_attempts_total counter\n");
                for (result, count) in map.iter() {
                    let _ = writeln!(
                        out,
                        "sito_ha_promotion_attempts_total{{result=\"{}\"}} {count}",
                        escape_label_value(result)
                    );
                }
            }
        }

        {
            let map = sito_core::sync::lock_or_recover(&self.ha_promotion_witness_requests);
            if !map.is_empty() {
                out.push_str("# HELP sito_ha_promotion_witness_requests_total Witness lease requests by bounded operation and result\n");
                out.push_str("# TYPE sito_ha_promotion_witness_requests_total counter\n");
                for ((op, result), count) in map.iter() {
                    let _ = writeln!(
                        out,
                        "sito_ha_promotion_witness_requests_total{{op=\"{}\",result=\"{}\"}} {count}",
                        escape_label_value(op),
                        escape_label_value(result)
                    );
                }
            }
        }

        out.push_str("# HELP sito_ha_promotion_lease_renew_failures_total Lease renewals that failed and needed conflict/timeout handling\n");
        out.push_str("# TYPE sito_ha_promotion_lease_renew_failures_total counter\n");
        let _ = writeln!(
            out,
            "sito_ha_promotion_lease_renew_failures_total {}",
            self.ha_promotion_lease_renew_failures
                .load(Ordering::Relaxed)
        );

        for (metric, help, map) in [
            (
                "sito_ha_promotion_fenced_total",
                "Durable promotion fences by bounded reason",
                &self.ha_promotion_fenced,
            ),
            (
                "sito_ha_promotion_refusals_total",
                "Promotion refusals by bounded reason",
                &self.ha_promotion_refusals,
            ),
            (
                "sito_ha_promotion_publish_aborts_total",
                "First-publish aborts by bounded reason",
                &self.ha_promotion_publish_aborts,
            ),
        ] {
            let entries = sito_core::sync::lock_or_recover(map);
            if entries.is_empty() {
                continue;
            }
            let _ = writeln!(out, "# HELP {metric} {help}");
            let _ = writeln!(out, "# TYPE {metric} counter");
            for (reason, count) in entries.iter() {
                let _ = writeln!(
                    out,
                    "{metric}{{reason=\"{}\"}} {count}",
                    escape_label_value(reason)
                );
            }
        }

        out.push_str("# HELP sito_ha_promotion_quiesce_remaining_seconds Remaining pre-publish quiesce window\n");
        out.push_str("# TYPE sito_ha_promotion_quiesce_remaining_seconds gauge\n");
        let _ = writeln!(
            out,
            "sito_ha_promotion_quiesce_remaining_seconds {}",
            self.ha_promotion_quiesce_remaining_seconds
                .load(Ordering::Relaxed)
        );

        out.push_str("# HELP sito_ha_promotion_reconcile_remaining_seconds Remaining hello-only reconciliation window\n");
        out.push_str("# TYPE sito_ha_promotion_reconcile_remaining_seconds gauge\n");
        let _ = writeln!(
            out,
            "sito_ha_promotion_reconcile_remaining_seconds {}",
            self.ha_promotion_reconcile_remaining_seconds
                .load(Ordering::Relaxed)
        );

        out.push_str("# HELP sito_ha_promotion_last_success_timestamp_seconds Unix timestamp of the last successful lease operation\n");
        out.push_str("# TYPE sito_ha_promotion_last_success_timestamp_seconds gauge\n");
        let _ = writeln!(
            out,
            "sito_ha_promotion_last_success_timestamp_seconds {}",
            self.ha_promotion_last_success_seconds
                .load(Ordering::Relaxed)
        );
    }

    /// Phase-1 public state/certificate distribution metrics.
    fn render_ha_state_distribution_family(&self, out: &mut String) {
        if !self
            .ha_state_distribution_configured
            .load(Ordering::Relaxed)
        {
            return;
        }
        out.push_str("# HELP sito_ha_state_distribution_enabled Whether automatic public state/certificate distribution is enabled on this node\n");
        out.push_str("# TYPE sito_ha_state_distribution_enabled gauge\n");
        let _ = writeln!(
            out,
            "sito_ha_state_distribution_enabled {}",
            u8::from(self.ha_state_distribution_enabled.load(Ordering::Relaxed))
        );

        {
            let map = sito_core::sync::lock_or_recover(&self.ha_state_distribution_requests);
            if !map.is_empty() {
                out.push_str("# HELP sito_ha_state_distribution_requests_total Distribution events by bounded result\n");
                out.push_str("# TYPE sito_ha_state_distribution_requests_total counter\n");
                for (result, count) in map.iter() {
                    let _ = writeln!(
                        out,
                        "sito_ha_state_distribution_requests_total{{result=\"{}\"}} {count}",
                        escape_label_value(result)
                    );
                }
            }
        }

        out.push_str("# HELP sito_ha_state_distribution_bytes_total Distributed payload bytes by direction\n");
        out.push_str("# TYPE sito_ha_state_distribution_bytes_total counter\n");
        let _ = writeln!(
            out,
            "sito_ha_state_distribution_bytes_total{{direction=\"sent\"}} {}",
            self.ha_state_distribution_bytes_sent
                .load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "sito_ha_state_distribution_bytes_total{{direction=\"received\"}} {}",
            self.ha_state_distribution_bytes_received
                .load(Ordering::Relaxed)
        );

        out.push_str("# HELP sito_ha_state_distribution_last_success_timestamp_seconds Unix timestamp of the last successful distribution event\n");
        out.push_str("# TYPE sito_ha_state_distribution_last_success_timestamp_seconds gauge\n");
        let _ = writeln!(
            out,
            "sito_ha_state_distribution_last_success_timestamp_seconds {}",
            self.ha_state_distribution_last_success_seconds
                .load(Ordering::Relaxed)
        );

        {
            let map = sito_core::sync::lock_or_recover(&self.ha_state_distribution_rejections);
            if !map.is_empty() {
                out.push_str("# HELP sito_ha_state_distribution_rejections_total Rejected distributions by bounded reason\n");
                out.push_str("# TYPE sito_ha_state_distribution_rejections_total counter\n");
                for (reason, count) in map.iter() {
                    let _ = writeln!(
                        out,
                        "sito_ha_state_distribution_rejections_total{{reason=\"{}\"}} {count}",
                        escape_label_value(reason)
                    );
                }
            }
        }

        out.push_str("# HELP sito_ha_state_distribution_key_unwrap_failures_total Phase-2 signing-key unwrap failures (missing, wrong, revoked or tampered recipient key)\n");
        out.push_str("# TYPE sito_ha_state_distribution_key_unwrap_failures_total counter\n");
        let _ = writeln!(
            out,
            "sito_ha_state_distribution_key_unwrap_failures_total {}",
            self.ha_state_distribution_key_unwrap_failures
                .load(Ordering::Relaxed)
        );

        out.push_str("# HELP sito_ha_state_distribution_capability_missing_total Peers that did not advertise ha_state_distribution_v1\n");
        out.push_str("# TYPE sito_ha_state_distribution_capability_missing_total counter\n");
        let _ = writeln!(
            out,
            "sito_ha_state_distribution_capability_missing_total {}",
            self.ha_state_distribution_capability_missing
                .load(Ordering::Relaxed)
        );
    }

    /// Build metadata.
    fn render_build_info(&self, out: &mut String) {
        // 21. sito_build_info
        out.push_str("# HELP sito_build_info Build and version metadata\n");
        out.push_str("# TYPE sito_build_info gauge\n");
        let _ = writeln!(
            out,
            "sito_build_info{{version=\"{}\",commit=\"{}\"}} 1",
            escape_label_value(&self.build_version),
            escape_label_value(&self.build_commit)
        );
    }
}
