//! Compatibility re-export of the portable HA wire protocol types.

pub use sito_ha_types::protocol::{
    AckConflict, HaMessage, PROTOCOL_VERSION, StateDistributionManifest, StateDistributionPayload,
    UpstreamReport,
};

/// Capability advertised by a build that can exchange automatic public
/// state/certificate distributions (ADR-0010 update 2026-11-28).
///
/// There is no `PROTOCOL_VERSION` bump: a peer that does not advertise this
/// capability simply receives/sends no distribution frame and falls back to the
/// manual provisioning procedure.
pub const CAPABILITY_STATE_DISTRIBUTION: &str =
    sito_ha_types::distribution::CAPABILITY_STATE_DISTRIBUTION;

/// Capability advertised by a slave that enforces the ADR-0011 DNS client ACL.
///
/// A master with `clients.default_policy = "deny"` reports
/// `acl_capability_missing` readiness while a connected slave does not
/// advertise this capability; the mixed-version cluster must stay on allow
/// until every DNS-serving node is upgraded.
pub const CAPABILITY_CLIENT_ACL: &str = "client_acl";
