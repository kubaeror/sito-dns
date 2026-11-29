//! Prometheus label escaping and bounded label sets.

/// Escapes a Prometheus label value per the exposition format spec.
pub(super) fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Bounded promotion attempt/witness result labels.
pub(super) fn bounded_promotion_result(value: &str) -> &'static str {
    match value {
        "success" => "success",
        "refused" => "refused",
        "conflict" => "conflict",
        "witness_error" => "witness_error",
        "fenced" => "fenced",
        _ => "other",
    }
}

/// Bounded witness operation labels.
pub(super) fn bounded_promotion_op(value: &str) -> &'static str {
    match value {
        "info" => "info",
        "lease" => "lease",
        "acquire" => "acquire",
        "renew" => "renew",
        _ => "other",
    }
}

/// Bounded distribution result labels.
pub(super) fn bounded_distribution_result(value: &str) -> &'static str {
    match value {
        "sent" => "sent",
        "installed" => "installed",
        "rejected" => "rejected",
        "fallback_manual" => "fallback_manual",
        _ => "other",
    }
}

/// Bounded distribution rejection reasons (ADR-0010 update).
pub(super) fn bounded_distribution_reason(value: &str) -> &'static str {
    const REASONS: &[&str] = &[
        "state_distribution_binding_mismatch",
        "state_distribution_signature_invalid",
        "state_distribution_expired",
        "state_distribution_stale",
        "state_distribution_forked",
        "state_distribution_identity_mismatch",
        "state_distribution_secret_present",
        "state_distribution_cert_mismatch",
        "state_distribution_invalid_payload",
        "state_distribution_invalid_baseline",
        "state_distribution_no_active_bundle",
        "state_distribution_no_baseline",
        "state_distribution_pending_baseline",
        "state_distribution_install_failed",
        "state_distribution_unsupported_mode",
        "state_distribution_unauthorized",
        "state_distribution_too_large",
        "state_distribution_pending_staged",
    ];
    REASONS
        .iter()
        .find(|reason| **reason == value)
        .copied()
        .unwrap_or("other")
}

/// Bounded promotion/fence reason labels from ADR-0010.
pub(super) fn bounded_promotion_reason(value: &str) -> &'static str {
    const REASONS: &[&str] = &[
        "promotion_disabled",
        "not_candidate",
        "master_alive",
        "lease_held_by_other",
        "witness_unavailable",
        "witness_auth_failed",
        "witness_tls_failed",
        "witness_cluster_mismatch",
        "witness_protocol_mismatch",
        "lease_record_missing",
        "candidate_behind",
        "candidate_forked",
        "candidate_hash_unknown",
        "cluster_forked",
        "candidate_diverged",
        "candidate_term_ahead",
        "candidate_identity_mismatch",
        "master_state_behind",
        "master_state_forked",
        "master_term_ahead",
        "manual_confirmation_required",
        "lease_lost",
        "lease_version_regression",
        "fenced",
        "fenced_until_reconciled",
        "v1_state",
        "promotion_interrupted",
        "endpoint_is_ip_literal",
        "clock_step",
        "state_write_failed",
        "role_switch_failed",
    ];
    REASONS
        .iter()
        .find(|reason| **reason == value)
        .copied()
        .unwrap_or("other")
}
