//! Phase-1 distribution tests: manifest bounds, install, identity and master
//! exchange.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use chrono::Utc;
use sito_ha_types::bundle::ConfigBundle;
use sito_ha_types::config::HaConfig;
use sito_ha_types::distribution::{
    DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS, DISTRIBUTION_SCHEMA, StateDistributionManifest,
    StateDistributionPayload,
};
use sito_ha_types::status::PublicationState;
use tokio::sync::mpsc;

use crate::bundle::{build_and_sign_push, push_payload_hash, seal_bundle_identity};
use crate::crypto::{Ed25519SigningKey, generate_ha_certs};
use crate::distribution::manifest::{build_payload, sign_manifest};
use crate::distribution::{
    DistributionError, DistributionMode, InstallOutcome, MasterDistribution, SlaveDistribution,
    SlaveDistributionConfig,
};
use crate::master::{ActiveSlave, MasterCoordinator};
use crate::promotion::state::{PersistedMasterState, PromotionBookkeeping, PublicationBaseline};
use crate::promotion::{HaStateStore, LoadedState};

fn bind_candidate_fingerprint(
    coordinator: &MasterCoordinator,
    instance: &str,
    connection_id: u64,
    fingerprint: &str,
) {
    coordinator
        .peer_certificate_fingerprints
        .lock()
        .unwrap()
        .insert(
            (instance.to_string(), connection_id),
            fingerprint.to_string(),
        );
}

struct Fixture {
    dir: std::path::PathBuf,
    key: Arc<Ed25519SigningKey>,
    master: MasterDistribution,
    slave: SlaveDistribution,
    cert_fingerprint: String,
    master_cert: std::path::PathBuf,
    ca_cert: std::path::PathBuf,
    candidate_cert: std::path::PathBuf,
    candidate_key: std::path::PathBuf,
    candidate_ca: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(name: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!(
        "sito_dist_test_{name}_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let certs = generate_ha_certs(&dir.join("certs"), true, true).unwrap();
    let key = Arc::new(Ed25519SigningKey::generate().unwrap());

    let ha = HaConfig {
        cert: Some(
            certs
                .master_cert_path
                .clone()
                .expect("generated master certificate"),
        ),
        ca: Some(certs.ca_cert_path.clone()),
        promotion: sito_ha_types::config::PromotionConfig {
            enabled: true,
            cluster_id: Some("home-dns".to_string()),
            node_id: Some("node-a".to_string()),
            candidate_node_id: Some("node-b".to_string()),
            candidate_fingerprint: Some("ab".repeat(32)),
            state_distribution: "public_artifacts".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let master = MasterDistribution::build(&ha).unwrap().unwrap();

    let candidate_dir = dir.join("candidate");
    std::fs::create_dir_all(&candidate_dir).unwrap();
    let candidate_cert = candidate_dir.join("master.crt");
    let candidate_key = candidate_dir.join("master.key");
    let candidate_ca = candidate_dir.join("ca.crt");
    std::fs::copy(
        certs.master_cert_path.as_ref().expect("master cert"),
        &candidate_cert,
    )
    .unwrap();
    std::fs::copy(
        certs.master_key_path.as_ref().expect("master key"),
        &candidate_key,
    )
    .unwrap();
    std::fs::copy(&certs.ca_cert_path, &candidate_ca).unwrap();
    std::fs::write(candidate_dir.join("ha_signing.key"), key.pkcs8_bytes()).unwrap();
    let slave = SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::PublicArtifacts,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir: candidate_dir,
        master_pubkey: key.public_key(),
        configured_cert: Some(candidate_cert.clone()),
        configured_key: Some(candidate_key.clone()),
        configured_ca: Some(candidate_ca.clone()),
        witness_ca: None,
        server_name: Some("localhost".to_string()),
    })
    .unwrap();

    let cert_fingerprint = master.certificates.leaf_fingerprint.clone();
    Fixture {
        dir,
        key,
        master,
        slave,
        cert_fingerprint,
        master_cert: certs
            .master_cert_path
            .clone()
            .expect("generated master certificate"),
        ca_cert: certs.ca_cert_path.clone(),
        candidate_cert,
        candidate_key,
        candidate_ca,
    }
}

fn bundle(version: u64, term: u64, doc: &str, key: &Ed25519SigningKey) -> ConfigBundle {
    let mut bundle = ConfigBundle {
        version,
        term,
        config_toml: doc.to_string(),
        timestamp: 1,
        ..ConfigBundle::default()
    };
    seal_bundle_identity(&mut bundle, &key.public_key());
    bundle
}

fn state_json(
    bundle: ConfigBundle,
    key: &Ed25519SigningKey,
    published_version: u64,
    published_hash: &str,
) -> String {
    let state = PersistedMasterState {
        protocol_version: crate::protocol::PROTOCOL_VERSION,
        bundle,
        signing_key_pubkey: Some(key.public_key_hex()),
        publication_state: Some(PublicationState::Published),
        published_version: Some(published_version),
        published_hash: Some(published_hash.to_string()),
        pending_hash: None,
        promotion_origin: None,
        lease_holder: None,
        cluster_id: Some("home-dns".to_string()),
        node_id: Some("node-b".to_string()),
        promoted_at_unix_ms: None,
        last_applied_version: None,
        last_applied_hash: None,
    };
    serde_json::to_string_pretty(&state).unwrap()
}

fn offer(
    fixture: &Fixture,
    version: u64,
    term: u64,
    doc: &str,
    distribution_id: &str,
) -> (StateDistributionManifest, String) {
    offer_inner(fixture, version, term, doc, distribution_id, true)
}

/// Builds a self-consistent offer without the master-side public scan, so a
/// test can exercise the candidate's own defense-in-depth check.
fn raw_offer(
    fixture: &Fixture,
    version: u64,
    term: u64,
    doc: &str,
    distribution_id: &str,
) -> (StateDistributionManifest, String) {
    offer_inner(fixture, version, term, doc, distribution_id, false)
}

fn offer_inner(
    fixture: &Fixture,
    version: u64,
    term: u64,
    doc: &str,
    distribution_id: &str,
    validate_public: bool,
) -> (StateDistributionManifest, String) {
    let bundle = bundle(version, term, doc, &fixture.key);
    let push = build_and_sign_push(&bundle, &fixture.key).unwrap();
    let bundle_hash = push_payload_hash(&push).unwrap();
    let state = state_json(bundle, &fixture.key, version, &bundle_hash);
    let state_hash = crate::distribution::manifest::blake3_prefixed(state.as_bytes());
    let (payload, payload_hash) = if validate_public {
        build_payload(state, &fixture.master.certificates).unwrap()
    } else {
        let payload = StateDistributionPayload {
            state_json: state,
            certificates: fixture.master.certificates.bundle(),
        };
        let bytes = payload.canonical_bytes().unwrap();
        let hash = crate::distribution::manifest::blake3_prefixed(&bytes);
        (payload, hash)
    };
    let payload_bytes = payload.canonical_bytes().unwrap();
    let payload_b64 = BASE64_STANDARD.encode(payload_bytes);
    let now = Utc::now().timestamp_millis();
    let mut manifest = StateDistributionManifest {
        schema: DISTRIBUTION_SCHEMA,
        distribution_id: distribution_id.to_string(),
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        term,
        version,
        bundle_hash: bundle_hash.trim_start_matches("blake3:").to_string(),
        state_hash,
        published_version: version,
        published_hash: bundle_hash.trim_start_matches("blake3:").to_string(),
        cert_fingerprint: fixture
            .cert_fingerprint
            .trim_start_matches("blake3:")
            .to_string(),
        signing_key_fingerprint: crate::bundle::signing_key_fingerprint(&fixture.key.public_key())
            .trim_start_matches("blake3:")
            .to_string(),
        payload_hash: payload_hash.trim_start_matches("blake3:").to_string(),
        phase: DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS,
        envelope_id: None,
        created_unix_ms: now,
        expires_unix_ms: now + 60_000,
        signature: String::new(),
    };
    sign_manifest(&mut manifest, &fixture.key).unwrap();
    (manifest, payload_b64)
}

#[test]
fn valid_public_offer_installs_state_and_certs_atomically() {
    let fixture = fixture("valid");
    let (manifest, payload) = offer(&fixture, 7, 3, "config_version = 2\n", "d-1");
    let outcome = fixture
        .slave
        .handle_offer(&manifest, &payload, None)
        .unwrap();
    assert!(matches!(
        outcome,
        InstallOutcome::Pending { version: 7, .. }
    ));
    let installed = fixture.slave.install_pending(None).unwrap().unwrap();
    assert!(matches!(
        installed,
        InstallOutcome::Installed { version: 7, .. }
    ));
    assert_eq!(
        fixture.slave.phase(),
        crate::distribution::InstallPhase::Idle
    );

    let state_path = fixture.dir.join("candidate").join("ha_state.toml");
    let state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(state["published_version"], 7);
    assert_eq!(state["node_id"], "node-b");
    assert_eq!(state["cluster_id"], "home-dns");
    assert_eq!(state["bundle"]["term"], 3);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(
        fixture
            .dir
            .join("candidate")
            .join("ha_distribution")
            .join("master_leaf.pem")
            .exists()
    );
    assert!(
        !fixture
            .dir
            .join("candidate")
            .join("ha_distribution.pending.json")
            .exists()
    );

    // Idempotent replay of the same distribution id is a no-op.
    let outcome = fixture
        .slave
        .handle_offer(&manifest, &payload, None)
        .unwrap();
    assert!(matches!(outcome, InstallOutcome::AlreadyInstalled { .. }));
}

#[test]
fn staged_install_does_not_touch_the_state_file_until_installed() {
    let fixture = fixture("stage");
    let (manifest, payload) = offer(&fixture, 4, 1, "config_version = 2\n", "d-stage");
    let staged = fixture
        .slave
        .stage_offer(&manifest, &payload, None)
        .unwrap()
        .expect("new distribution must be staged");
    assert!(!fixture.slave.is_installing());
    assert!(fixture.slave.has_pending());
    assert_eq!(staged.manifest.version, 4);
    assert!(!fixture.dir.join("candidate").join("ha_state.toml").exists());
    assert!(
        fixture
            .dir
            .join("candidate")
            .join("ha_distribution.pending.json")
            .exists()
    );
    fixture.slave.install_pending(None).unwrap();
    assert!(fixture.dir.join("candidate").join("ha_state.toml").exists());
    assert!(
        !fixture
            .dir
            .join("candidate")
            .join("ha_distribution.pending.json")
            .exists()
    );
}

#[test]
fn binding_rejections_cover_cluster_node_expiry_and_signature() {
    let fixture = fixture("binding");
    let (manifest, payload) = offer(&fixture, 2, 1, "config_version = 2\n", "d-2");

    let mut wrong_cluster = manifest.clone();
    wrong_cluster.cluster_id = "other".to_string();
    sign_manifest(&mut wrong_cluster, &fixture.key).unwrap();
    assert_eq!(
        fixture
            .slave
            .handle_offer(&wrong_cluster, &payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_binding_mismatch"
    );

    let mut wrong_node = manifest.clone();
    wrong_node.node_id = "node-c".to_string();
    sign_manifest(&mut wrong_node, &fixture.key).unwrap();
    assert_eq!(
        fixture
            .slave
            .handle_offer(&wrong_node, &payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_binding_mismatch"
    );

    let mut expired = manifest.clone();
    expired.expires_unix_ms = Utc::now().timestamp_millis() - 1;
    sign_manifest(&mut expired, &fixture.key).unwrap();
    assert_eq!(
        fixture
            .slave
            .handle_offer(&expired, &payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_expired"
    );

    let mut unsigned = manifest.clone();
    unsigned.signature = format!("ed25519:{}", "00".repeat(64));
    assert_eq!(
        fixture
            .slave
            .handle_offer(&unsigned, &payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_signature_invalid"
    );
}

#[test]
fn stale_replay_and_fork_are_rejected() {
    let fixture = fixture("replay");
    let (first, first_payload) = offer(&fixture, 7, 3, "config_version = 2\n", "d-7");
    fixture
        .slave
        .handle_offer(&first, &first_payload, None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();

    let (stale, stale_payload) = offer(&fixture, 6, 3, "config_version = 2\n", "d-6");
    assert_eq!(
        fixture
            .slave
            .handle_offer(&stale, &stale_payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_stale"
    );

    // Same term/version but different content is a fork, even with a valid
    // signature and self-consistent hashes.
    let (forked, forked_payload) = offer(
        &fixture,
        7,
        3,
        "config_version = 2\n[filtering]\nenabled = true\n",
        "d-7b",
    );
    assert_eq!(
        fixture
            .slave
            .handle_offer(&forked, &forked_payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_forked"
    );
}

#[test]
fn private_material_is_rejected_and_identity_mismatch_fails_closed() {
    let fixture = fixture("secret");
    let (manifest, payload) = raw_offer(
        &fixture,
        3,
        1,
        "config_version = 2\n[ha]\nslave_token = \"secret\"\n",
        "d-secret",
    );
    assert_eq!(
        fixture
            .slave
            .handle_offer(&manifest, &payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_secret_present"
    );

    // A missing local signing key is an identity mismatch (phase 1 keeps the
    // private signing key manual).
    let (manifest, payload) = offer(&fixture, 4, 1, "config_version = 2\n", "d-key");
    std::fs::remove_file(fixture.dir.join("candidate").join("ha_signing.key")).unwrap();
    assert_eq!(
        fixture
            .slave
            .handle_offer(&manifest, &payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_identity_mismatch"
    );
}

#[test]
fn cert_fingerprint_mismatch_is_rejected() {
    let fixture = fixture("cert");
    let (manifest, payload) = offer(&fixture, 5, 1, "config_version = 2\n", "d-cert");
    let mut wrong = manifest.clone();
    wrong.cert_fingerprint = "ab".repeat(32);
    sign_manifest(&mut wrong, &fixture.key).unwrap();
    assert_eq!(
        fixture
            .slave
            .handle_offer(&wrong, &payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_cert_mismatch"
    );
}

#[test]
fn master_sends_only_to_capable_serving_sessions() {
    let fixture = fixture("master");
    let key = Arc::clone(&fixture.key);
    let metrics = sito_stats::MetricsRegistry::new("2.0.0", "test");
    let coordinator = MasterCoordinator::new("node-a".to_string(), 0, key, metrics).with_term(1);
    coordinator
        .update_bundle(bundle(1, 1, "config_version = 2\n", &fixture.key))
        .unwrap();
    let hash = coordinator.active_payload_hash().unwrap();
    coordinator.set_promotion_bookkeeping(Some(PromotionBookkeeping::published(
        PublicationBaseline {
            version: 1,
            hash: hash.trim_start_matches("blake3:").to_string(),
        },
    )));
    let ha = HaConfig {
        cert: Some(fixture.master_cert.clone()),
        ca: Some(fixture.ca_cert.clone()),
        promotion: sito_ha_types::config::PromotionConfig {
            enabled: true,
            cluster_id: Some("home-dns".to_string()),
            node_id: Some("node-a".to_string()),
            candidate_node_id: Some("node-b".to_string()),
            candidate_fingerprint: Some("ab".repeat(32)),
            state_distribution: "public_artifacts".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let distribution = MasterDistribution::build(&ha).unwrap().unwrap();
    let coordinator = coordinator.with_distribution(Some(Arc::new(distribution)));

    let (tx, mut rx) = mpsc::channel(4);
    coordinator.slaves.lock().unwrap().insert(
        "node-b".to_string(),
        ActiveSlave {
            instance: "node-b".to_string(),
            remote_addr: "127.0.0.1:1000".parse().unwrap(),
            synced_version: 0,
            last_ping: std::time::Instant::now(),
            connected_at: Utc::now(),
            last_stats: None,
            sender: tx,
            capabilities: vec![crate::distribution::CAPABILITY.to_string()],
            have_term: 0,
            have_version: 0,
            have_bundle_hash: None,
            connection_id: 1,
        },
    );
    coordinator
        .queued_bytes
        .lock()
        .unwrap()
        .insert(("node-b".to_string(), 1), 0);
    bind_candidate_fingerprint(&coordinator, "node-b", 1, &"ab".repeat(32));
    coordinator.process_distribution_request("node-b", 1, "node-b", 0, 0);
    let message = rx.try_recv().expect("capable session gets an offer");
    assert!(matches!(
        message,
        crate::protocol::HaMessage::StateDistribution { .. }
    ));

    // A capable authenticated peer that is not the configured candidate gets
    // no distribution frame.
    let (evil_tx, mut evil_rx) = mpsc::channel(4);
    coordinator.slaves.lock().unwrap().insert(
        "evil".to_string(),
        ActiveSlave {
            instance: "evil".to_string(),
            remote_addr: "127.0.0.1:1003".parse().unwrap(),
            synced_version: 0,
            last_ping: std::time::Instant::now(),
            connected_at: Utc::now(),
            last_stats: None,
            sender: evil_tx,
            capabilities: vec![crate::distribution::CAPABILITY.to_string()],
            have_term: 0,
            have_version: 0,
            have_bundle_hash: None,
            connection_id: 4,
        },
    );
    coordinator
        .queued_bytes
        .lock()
        .unwrap()
        .insert(("evil".to_string(), 4), 0);
    bind_candidate_fingerprint(&coordinator, "evil", 4, &"ab".repeat(32));
    coordinator.process_distribution_request("evil", 4, "node-c", 0, 0);
    assert!(
        evil_rx.try_recv().is_err(),
        "a non-candidate node must not receive public distribution"
    );

    // A peer that claims the candidate's node_id but authenticated with a
    // different client certificate is an impersonation attempt and gets no
    // frame.
    let (imposter_tx, mut imposter_rx) = mpsc::channel(4);
    coordinator.slaves.lock().unwrap().insert(
        "imposter".to_string(),
        ActiveSlave {
            instance: "imposter".to_string(),
            remote_addr: "127.0.0.1:1005".parse().unwrap(),
            synced_version: 0,
            last_ping: std::time::Instant::now(),
            connected_at: Utc::now(),
            last_stats: None,
            sender: imposter_tx,
            capabilities: vec![crate::distribution::CAPABILITY.to_string()],
            have_term: 0,
            have_version: 0,
            have_bundle_hash: None,
            connection_id: 6,
        },
    );
    coordinator
        .queued_bytes
        .lock()
        .unwrap()
        .insert(("imposter".to_string(), 6), 0);
    bind_candidate_fingerprint(&coordinator, "imposter", 6, &"cd".repeat(32));
    coordinator.process_distribution_request("imposter", 6, "node-b", 0, 0);
    assert!(
        imposter_rx.try_recv().is_err(),
        "a peer claiming the candidate node_id without the candidate certificate must be refused"
    );

    // Fenced/read-only master stops sending, even to a capable session.
    coordinator.mark_fenced();
    coordinator.process_distribution_request("node-b", 1, "node-b", 0, 0);
    assert!(rx.try_recv().is_err());
}

#[test]
fn local_slave_certificate_is_not_used_as_the_master_identity() {
    let fixture = fixture("localcert");
    // Point the candidate at the slave certificate instead of the distributed
    // master leaf: phase 1 verifies the pairing but keeps TLS provisioning
    // manual, so a wrong local certificate fails closed.
    let certs = generate_ha_certs(&fixture.dir.join("other-certs"), true, true).unwrap();
    let slave = SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::PublicArtifacts,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir: fixture.dir.join("candidate"),
        master_pubkey: fixture.key.public_key(),
        configured_cert: certs.slave_cert_path.clone(),
        configured_key: None,
        configured_ca: Some(certs.ca_cert_path.clone()),
        witness_ca: None,
        server_name: Some("localhost".to_string()),
    })
    .unwrap();
    let (manifest, payload) = offer(&fixture, 6, 1, "config_version = 2\n", "d-localcert");
    let before = std::fs::read_to_string(&fixture.candidate_cert).unwrap();
    let outcome = slave.handle_offer(&manifest, &payload, None).unwrap();
    assert!(outcome.is_pending());
    assert_eq!(
        std::fs::read_to_string(&fixture.candidate_cert).unwrap(),
        before,
        "phase 1 stages the future master certificate without replacing the live client certificate"
    );
}

#[test]
fn watermark_fork_and_stale_term_are_rejected() {
    let fixture = fixture("watermark");
    let (manifest, payload) = offer(&fixture, 5, 2, "config_version = 2\n", "d-wm");
    let mut watermark = sito_ha_types::bundle::AppliedWatermark {
        protocol_version: 2,
        version: 5,
        term: 2,
        payload_hash: "zz".to_string(),
        signing_key_fingerprint: None,
        timestamp: 1,
        forked: false,
        forked_at_version: 0,
        applied_config_digest: None,
    };
    // Same term/version, different content: a latched/observed fork.
    watermark.payload_hash = "ab".repeat(32);
    assert_eq!(
        fixture
            .slave
            .handle_offer(&manifest, &payload, Some(&watermark))
            .unwrap_err()
            .code(),
        "state_distribution_forked"
    );

    watermark.term = 3;
    watermark.version = 1;
    assert_eq!(
        fixture
            .slave
            .handle_offer(&manifest, &payload, Some(&watermark))
            .unwrap_err()
            .code(),
        "state_distribution_stale"
    );
}

#[test]
fn incapable_or_full_sessions_never_block_normal_pushes() {
    let fixture = fixture("queue");
    let key = Arc::clone(&fixture.key);
    let coordinator = MasterCoordinator::new(
        "node-a".to_string(),
        0,
        key,
        sito_stats::MetricsRegistry::new("2.0.0", "test"),
    )
    .with_term(1);
    coordinator
        .update_bundle(bundle(1, 1, "config_version = 2\n", &fixture.key))
        .unwrap();
    let hash = coordinator.active_payload_hash().unwrap();
    coordinator.set_promotion_bookkeeping(Some(PromotionBookkeeping::published(
        PublicationBaseline {
            version: 1,
            hash: hash.trim_start_matches("blake3:").to_string(),
        },
    )));
    let ha = HaConfig {
        cert: Some(fixture.master_cert.clone()),
        ca: Some(fixture.ca_cert.clone()),
        promotion: sito_ha_types::config::PromotionConfig {
            enabled: true,
            cluster_id: Some("home-dns".to_string()),
            node_id: Some("node-a".to_string()),
            candidate_node_id: Some("node-b".to_string()),
            candidate_fingerprint: Some("ab".repeat(32)),
            state_distribution: "public_artifacts".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let coordinator = coordinator.with_distribution(Some(Arc::new(
        MasterDistribution::build(&ha).unwrap().unwrap(),
    )));

    // A session that did not advertise the capability gets no frame.
    let (tx, mut rx) = mpsc::channel(4);
    coordinator.slaves.lock().unwrap().insert(
        "legacy".to_string(),
        ActiveSlave {
            instance: "legacy".to_string(),
            remote_addr: "127.0.0.1:1001".parse().unwrap(),
            synced_version: 0,
            last_ping: std::time::Instant::now(),
            connected_at: Utc::now(),
            last_stats: None,
            sender: tx,
            capabilities: Vec::new(),
            have_term: 0,
            have_version: 0,
            have_bundle_hash: None,
            connection_id: 2,
        },
    );
    coordinator
        .queued_bytes
        .lock()
        .unwrap()
        .insert(("legacy".to_string(), 2), 0);
    bind_candidate_fingerprint(&coordinator, "legacy", 2, &"ab".repeat(32));
    coordinator.process_distribution_request("legacy", 2, "node-b", 0, 0);
    assert!(rx.try_recv().is_err(), "no capability, no distribution");

    // A full queue must not block or panic: the offer is dropped and the
    // candidate falls back to manual on the next reconnect.
    let (tx, mut rx) = mpsc::channel(1);
    coordinator.slaves.lock().unwrap().insert(
        "full".to_string(),
        ActiveSlave {
            instance: "full".to_string(),
            remote_addr: "127.0.0.1:1002".parse().unwrap(),
            synced_version: 0,
            last_ping: std::time::Instant::now(),
            connected_at: Utc::now(),
            last_stats: None,
            sender: tx,
            capabilities: vec![crate::distribution::CAPABILITY.to_string()],
            have_term: 0,
            have_version: 0,
            have_bundle_hash: None,
            connection_id: 3,
        },
    );
    coordinator
        .queued_bytes
        .lock()
        .unwrap()
        .insert(("full".to_string(), 3), 0);
    bind_candidate_fingerprint(&coordinator, "full", 3, &"ab".repeat(32));
    // Fill the only slot, then ask for a distribution.
    {
        let slaves = coordinator.slaves.lock().unwrap();
        slaves
            .get("full")
            .unwrap()
            .sender
            .try_send(crate::protocol::HaMessage::Ping { ts: 1 })
            .unwrap();
    }
    coordinator.process_distribution_request("full", 3, "node-b", 0, 0);
    assert!(
        matches!(
            rx.try_recv(),
            Ok(crate::protocol::HaMessage::Ping { ts: 1 })
        ),
        "the normal queued push must be preserved"
    );
}

#[test]
fn installed_state_is_reverified_after_restart_and_drives_the_lease_baseline() {
    let fixture = fixture("restart");
    let (manifest, payload) = offer(&fixture, 7, 3, "config_version = 2\n", "d-restart");
    fixture
        .slave
        .handle_offer(&manifest, &payload, None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();

    // A fresh process rebuilds the runtime; the same distribution id is
    // re-verified against the durable metadata and is an idempotent no-op.
    let restarted = SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::PublicArtifacts,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir: fixture.dir.join("candidate"),
        master_pubkey: fixture.key.public_key(),
        configured_cert: Some(fixture.candidate_cert.clone()),
        configured_key: Some(fixture.candidate_key.clone()),
        configured_ca: Some(fixture.candidate_ca.clone()),
        witness_ca: None,
        server_name: Some("localhost".to_string()),
    })
    .unwrap();
    assert!(matches!(
        restarted.handle_offer(&manifest, &payload, None).unwrap(),
        InstallOutcome::AlreadyInstalled { .. }
    ));

    // The installed published baseline is what the candidate would send to
    // the witness; it is not derived from a pending version.
    let store = HaStateStore::new(fixture.dir.join("candidate").join("ha_state.toml"))
        .with_identity("home-dns", "node-b");
    let loaded = store.load().unwrap();
    let bookkeeping = match &loaded {
        LoadedState::Present { bookkeeping, .. } => bookkeeping.clone().unwrap(),
        LoadedState::Missing => panic!("installed state is missing"),
    };
    assert_eq!(bookkeeping.published_version, 7);

    let record = crate::witness::LeaseRecord {
        schema: 1,
        cluster_id: "home-dns".to_string(),
        holder: "node-a/old".to_string(),
        node_id: "node-a".to_string(),
        term: 3,
        revision: 1,
        version: 7,
        bundle_hash: bookkeeping.published_hash.clone(),
        acquired_unix_ms: 1,
        expires_unix_ms: 1,
    };
    let local = crate::promotion::LocalContent::candidate(0, 6, None, Some(bookkeeping));
    match crate::promotion::decide_acquisition(
        crate::promotion::AcquisitionRole::Candidate,
        &local,
        Some(&record),
        "node-b/boot",
        Some(Utc::now().timestamp_millis()),
    ) {
        crate::promotion::AcquisitionDecision::Acquire(plan) => {
            assert_eq!(plan.term, 4);
            assert_eq!(plan.baseline.version, 7);
            assert_eq!(plan.publish_version, 8);
        }
        crate::promotion::AcquisitionDecision::Refuse(reason) => {
            panic!("distributed baseline should allow acquisition: {reason:?}");
        }
    }
}

#[test]
fn pending_install_survives_a_cold_restart_and_installs_at_the_barrier() {
    let fixture = fixture("pending-restart");
    let (manifest, payload) = offer(&fixture, 9, 4, "config_version = 2\n", "d-pending");
    fixture
        .slave
        .handle_offer(&manifest, &payload, None)
        .unwrap();
    assert!(fixture.slave.has_pending());
    assert!(!fixture.dir.join("candidate").join("ha_state.toml").exists());

    let restarted = SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::PublicArtifacts,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir: fixture.dir.join("candidate"),
        master_pubkey: fixture.key.public_key(),
        configured_cert: Some(fixture.candidate_cert.clone()),
        configured_key: Some(fixture.candidate_key.clone()),
        configured_ca: Some(fixture.candidate_ca.clone()),
        witness_ca: None,
        server_name: Some("localhost".to_string()),
    })
    .unwrap();
    assert_eq!(
        restarted.phase(),
        crate::distribution::InstallPhase::Pending
    );
    let outcome = restarted.install_pending(None).unwrap().unwrap();
    assert!(matches!(
        outcome,
        InstallOutcome::Installed { version: 9, .. }
    ));
    assert_eq!(restarted.phase(), crate::distribution::InstallPhase::Idle);
    assert!(
        !fixture
            .dir
            .join("candidate")
            .join("ha_distribution.pending.json")
            .exists()
    );
}

#[test]
fn failed_install_restores_state_metadata_and_certificates() {
    let fixture = fixture("rollback");
    let (first, first_payload) = offer(&fixture, 5, 1, "config_version = 2\n", "d-first");
    fixture
        .slave
        .handle_offer(&first, &first_payload, None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();

    // The candidate's live certificate is deliberately a sentinel; a failed
    // second install must restore it, not leave the new material behind.
    std::fs::write(&fixture.candidate_cert, "previous-certificate-sentinel").unwrap();
    let (second, second_payload) = offer(&fixture, 6, 1, "config_version = 2\n", "d-second");
    fixture
        .slave
        .handle_offer(&second, &second_payload, None)
        .unwrap();
    fixture.slave.fail_after_cert_write();
    let error = fixture.slave.install_pending(None).unwrap_err();
    assert_eq!(error.code(), "state_distribution_install_failed");
    assert_eq!(
        std::fs::read_to_string(&fixture.candidate_cert).unwrap(),
        "previous-certificate-sentinel"
    );
    let state: serde_json::Value = serde_json::from_slice(
        &std::fs::read(fixture.dir.join("candidate").join("ha_state.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(state["published_version"], 5, "state must roll back");
    assert_eq!(
        fixture.slave.phase(),
        crate::distribution::InstallPhase::Idle
    );

    // A normal retry after the failure works (operator fixed the cause).
    fixture.slave.clear_install_failure();
    fixture
        .slave
        .handle_offer(&second, &second_payload, None)
        .unwrap();
    let outcome = fixture.slave.install_pending(None).unwrap().unwrap();
    assert!(matches!(
        outcome,
        InstallOutcome::Installed { version: 6, .. }
    ));
}

#[test]
fn standard_slave_certificate_is_staged_without_breaking_the_live_client_identity() {
    let fixture = fixture("std-slave-cert");
    let certs = generate_ha_certs(&fixture.dir.join("slave-certs"), false, true).unwrap();
    // The candidate starts as a normal slave: it has the slave certificate and
    // a pin list that still contains that slave certificate.
    std::fs::copy(
        certs.slave_cert_path.as_ref().unwrap(),
        &fixture.candidate_cert,
    )
    .unwrap();
    let live_before = std::fs::read_to_string(&fixture.candidate_cert).unwrap();
    let slave = SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::PublicArtifacts,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir: fixture.dir.join("candidate"),
        master_pubkey: fixture.key.public_key(),
        configured_cert: Some(fixture.candidate_cert.clone()),
        configured_key: Some(fixture.candidate_key.clone()),
        configured_ca: Some(fixture.candidate_ca.clone()),
        witness_ca: None,
        server_name: Some("localhost".to_string()),
    })
    .unwrap();
    let (manifest, payload) = offer(&fixture, 3, 1, "config_version = 2\n", "d-std");
    slave.handle_offer(&manifest, &payload, None).unwrap();
    slave.install_pending(None).unwrap();
    assert_eq!(
        std::fs::read_to_string(&fixture.candidate_cert).unwrap(),
        live_before,
        "phase 1 must not replace the live client TLS identity"
    );
    let staged = std::fs::read_to_string(
        fixture
            .dir
            .join("candidate")
            .join("ha_distribution")
            .join("master_leaf.pem"),
    )
    .unwrap();
    let expected = std::fs::read_to_string(&fixture.master_cert).unwrap();
    assert_eq!(
        staged, expected,
        "the master leaf is staged for the future role"
    );
}

#[test]
fn higher_term_with_lower_version_and_same_version_trust_changes_are_forks_or_stale() {
    let fixture = fixture("term-version");
    let mut watermark = sito_ha_types::bundle::AppliedWatermark {
        protocol_version: 2,
        version: 5,
        term: 2,
        payload_hash: "ab".repeat(32),
        signing_key_fingerprint: None,
        timestamp: 1,
        forked: false,
        forked_at_version: 0,
        applied_config_digest: None,
    };
    // Higher term but a lower version is still a content rollback.
    watermark.payload_hash = "ab".repeat(32);
    let (lower, lower_payload) = offer(&fixture, 4, 3, "config_version = 2\n", "d-4");
    assert_eq!(
        fixture
            .slave
            .handle_offer(&lower, &lower_payload, Some(&watermark))
            .unwrap_err()
            .code(),
        "state_distribution_stale"
    );

    // Install a valid version, then present the same term/version with a
    // different state hash and a valid signature: a trust/content change at the
    // same version is a fork.
    let installed = offer(&fixture, 7, 3, "config_version = 2\n", "d-7");
    fixture
        .slave
        .handle_offer(&installed.0, &installed.1, None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();

    let bundle = bundle(7, 3, "config_version = 2\n", &fixture.key);
    let push = build_and_sign_push(&bundle, &fixture.key).unwrap();
    let bundle_hash = push_payload_hash(&push).unwrap();
    let mut changed_state = state_json(bundle, &fixture.key, 7, &bundle_hash);
    changed_state.push('\n');
    let (payload2, payload_hash) =
        build_payload(changed_state.clone(), &fixture.master.certificates).unwrap();
    let payload_b64 = BASE64_STANDARD.encode(payload2.canonical_bytes().unwrap());
    let now = Utc::now().timestamp_millis();
    let mut forked = installed.0.clone();
    forked.distribution_id = "d-7-fork".to_string();
    forked.state_hash = crate::distribution::manifest::blake3_prefixed(changed_state.as_bytes());
    forked.payload_hash = payload_hash.trim_start_matches("blake3:").to_string();
    forked.created_unix_ms = now;
    forked.expires_unix_ms = now + 60_000;
    sign_manifest(&mut forked, &fixture.key).unwrap();
    assert_eq!(
        fixture
            .slave
            .handle_offer(&forked, &payload_b64, None)
            .unwrap_err()
            .code(),
        "state_distribution_forked"
    );
}

#[test]
fn oversize_distribution_is_rejected_before_queueing() {
    let fixture = fixture("oversize");
    let key = Arc::clone(&fixture.key);
    let coordinator = MasterCoordinator::new(
        "node-a".to_string(),
        0,
        key,
        sito_stats::MetricsRegistry::new("2.0.0", "test"),
    )
    .with_term(1);
    coordinator
        .update_bundle(bundle(1, 1, "config_version = 2\n", &fixture.key))
        .unwrap();
    let hash = coordinator.active_payload_hash().unwrap();
    coordinator.set_promotion_bookkeeping(Some(PromotionBookkeeping::published(
        PublicationBaseline {
            version: 1,
            hash: hash.trim_start_matches("blake3:").to_string(),
        },
    )));
    // A large public pin list makes the public payload exceed the WebSocket
    // cap without touching the signed configuration bundle.
    let ha = HaConfig {
        cert: Some(fixture.master_cert.clone()),
        ca: Some(fixture.ca_cert.clone()),
        pinned_slave_fingerprints: (0..30_000).map(|index| format!("{index:064x}")).collect(),
        promotion: sito_ha_types::config::PromotionConfig {
            enabled: true,
            cluster_id: Some("home-dns".to_string()),
            node_id: Some("node-a".to_string()),
            candidate_node_id: Some("node-b".to_string()),
            candidate_fingerprint: Some("ab".repeat(32)),
            state_distribution: "public_artifacts".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let coordinator = coordinator.with_distribution(Some(Arc::new(
        MasterDistribution::build(&ha).unwrap().unwrap(),
    )));
    let (tx, mut rx) = mpsc::channel(4);
    coordinator.slaves.lock().unwrap().insert(
        "oversize-peer".to_string(),
        ActiveSlave {
            instance: "oversize-peer".to_string(),
            remote_addr: "127.0.0.1:1004".parse().unwrap(),
            synced_version: 0,
            last_ping: std::time::Instant::now(),
            connected_at: Utc::now(),
            last_stats: None,
            sender: tx,
            capabilities: vec![crate::distribution::CAPABILITY.to_string()],
            have_term: 0,
            have_version: 0,
            have_bundle_hash: None,
            connection_id: 5,
        },
    );
    coordinator
        .queued_bytes
        .lock()
        .unwrap()
        .insert(("oversize-peer".to_string(), 5), 0);
    bind_candidate_fingerprint(&coordinator, "oversize-peer", 5, &"ab".repeat(32));
    coordinator.process_distribution_request("oversize-peer", 5, "node-b", 0, 0);
    assert!(
        rx.try_recv().is_err(),
        "an offer above MAX_WS_MESSAGE_SIZE must not be queued"
    );
}

#[test]
fn encrypted_key_mode_still_performs_phase_one() {
    let mut fixture = fixture("encrypted-key");
    let ha = HaConfig {
        cert: Some(fixture.master_cert.clone()),
        ca: Some(fixture.ca_cert.clone()),
        promotion: sito_ha_types::config::PromotionConfig {
            enabled: true,
            cluster_id: Some("home-dns".to_string()),
            node_id: Some("node-a".to_string()),
            candidate_node_id: Some("node-b".to_string()),
            candidate_fingerprint: Some("ab".repeat(32)),
            state_distribution: "encrypted_key".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    fixture.master = MasterDistribution::build(&ha).unwrap().unwrap();
    assert_eq!(fixture.master.phase(), 1);
    let (manifest, payload) = offer(&fixture, 2, 1, "config_version = 2\n", "d-enc");
    fixture
        .slave
        .handle_offer(&manifest, &payload, None)
        .unwrap();
    let outcome = fixture.slave.install_pending(None).unwrap().unwrap();
    assert!(matches!(
        outcome,
        InstallOutcome::Installed { version: 2, .. }
    ));
}

#[tokio::test]
async fn websocket_hello_request_offer_and_ack_roundtrip() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;
    use tokio_tungstenite::tungstenite::protocol::Role;
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

    let fixture = fixture("ws");
    let key = Arc::clone(&fixture.key);
    let coordinator = MasterCoordinator::new(
        "node-a".to_string(),
        0,
        key,
        sito_stats::MetricsRegistry::new("2.0.0", "test"),
    )
    .with_term(1);
    coordinator
        .update_bundle(bundle(1, 1, "config_version = 2\n", &fixture.key))
        .unwrap();
    let hash = coordinator.active_payload_hash().unwrap();
    coordinator.set_promotion_bookkeeping(Some(PromotionBookkeeping::published(
        PublicationBaseline {
            version: 1,
            hash: hash.trim_start_matches("blake3:").to_string(),
        },
    )));
    let ha = HaConfig {
        cert: Some(fixture.master_cert.clone()),
        ca: Some(fixture.ca_cert.clone()),
        promotion: sito_ha_types::config::PromotionConfig {
            enabled: true,
            cluster_id: Some("home-dns".to_string()),
            node_id: Some("node-a".to_string()),
            candidate_node_id: Some("node-b".to_string()),
            candidate_fingerprint: Some("ab".repeat(32)),
            state_distribution: "public_artifacts".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let coordinator = coordinator.with_distribution(Some(Arc::new(
        MasterDistribution::build(&ha).unwrap().unwrap(),
    )));

    let (server_socket, client_socket) = tokio::io::duplex(256 * 1024);
    let server_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        server_socket,
        Role::Server,
        Some(WebSocketConfig::default()),
    )
    .await;
    let mut client_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        client_socket,
        Role::Client,
        Some(WebSocketConfig::default()),
    )
    .await;
    let session = tokio::spawn(async move {
        coordinator
            .handle_connection_with_peer_certificate(
                server_ws,
                "127.0.0.1:1000".parse().unwrap(),
                Some("ab".repeat(32)),
            )
            .await;
    });

    let hello = crate::protocol::HaMessage::Hello {
        instance: "candidate".to_string(),
        have_version: 0,
        have_term: 0,
        capabilities: vec![crate::distribution::CAPABILITY.to_string()],
        token: None,
        role: Some("slave".to_string()),
        protocol_version: Some(crate::protocol::PROTOCOL_VERSION),
        have_bundle_hash: None,
    };
    client_ws
        .send(WsMessage::Text(hello.to_json().unwrap().into()))
        .await
        .unwrap();
    let request = crate::protocol::HaMessage::StateDistributionRequest {
        node_id: "node-b".to_string(),
        have_term: 0,
        have_version: 0,
        distribution_id: None,
    };
    client_ws
        .send(WsMessage::Text(request.to_json().unwrap().into()))
        .await
        .unwrap();

    let offer = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let frame = client_ws.next().await.expect("frame").expect("ok frame");
            let Some(text) = crate::session::frame_text(&frame) else {
                continue;
            };
            let message = crate::protocol::HaMessage::from_json(text).expect("message");
            if let crate::protocol::HaMessage::StateDistribution {
                manifest,
                payload_b64,
            } = message
            {
                return (manifest, payload_b64);
            }
        }
    })
    .await
    .expect("a distribution offer over the real WebSocket");
    let (manifest, payload_b64) = offer;
    assert_eq!(manifest.node_id, "node-b");

    let outcome = fixture
        .slave
        .handle_offer(&manifest, &payload_b64, None)
        .unwrap();
    assert!(outcome.is_pending());
    let ack = crate::protocol::HaMessage::StateDistributionAck {
        distribution_id: manifest.distribution_id.clone(),
        applied: false,
        pending: true,
        reason: None,
    };
    client_ws
        .send(WsMessage::Text(ack.to_json().unwrap().into()))
        .await
        .unwrap();
    fixture.slave.install_pending(None).unwrap();
    assert!(fixture.dir.join("candidate").join("ha_state.toml").exists());
    session.abort();
}

#[test]
fn cold_restart_restores_backups_from_a_crashed_install_before_retrying() {
    let fixture = fixture("crash-recovery");
    let (first, first_payload) = offer(&fixture, 5, 1, "config_version = 2\n", "d-first");
    fixture
        .slave
        .handle_offer(&first, &first_payload, None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();

    let (second, second_payload) = offer(&fixture, 6, 1, "config_version = 2\n", "d-second");
    fixture
        .slave
        .handle_offer(&second, &second_payload, None)
        .unwrap();
    // Simulate a process kill after cert/state writes but before metadata and
    // cleanup: backups exist, the live files are partially new, pending stays.
    let state_path = fixture.dir.join("candidate").join("ha_state.toml");
    let state_backup = fixture
        .dir
        .join("candidate")
        .join("ha_state.toml.distribution.bak");
    std::fs::copy(&state_path, &state_backup).unwrap();
    let cert_backup = fixture
        .dir
        .join("candidate")
        .join("master.crt.distribution.bak");
    std::fs::copy(&fixture.candidate_cert, &cert_backup).unwrap();
    std::fs::write(&state_path, "{\"partial\":true}").unwrap();
    let live_cert_before = std::fs::read_to_string(&fixture.candidate_cert).unwrap();

    let restarted = SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::PublicArtifacts,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir: fixture.dir.join("candidate"),
        master_pubkey: fixture.key.public_key(),
        configured_cert: Some(fixture.candidate_cert.clone()),
        configured_key: Some(fixture.candidate_key.clone()),
        configured_ca: Some(fixture.candidate_ca.clone()),
        witness_ca: None,
        server_name: Some("localhost".to_string()),
    })
    .unwrap();
    assert_eq!(
        restarted.phase(),
        crate::distribution::InstallPhase::Pending
    );
    assert_ne!(
        std::fs::read_to_string(&state_path).unwrap(),
        "{\"partial\":true}"
    );
    assert_eq!(
        std::fs::read_to_string(&fixture.candidate_cert).unwrap(),
        live_cert_before,
        "the live client certificate is never touched by the install"
    );
    let outcome = restarted.install_pending(None).unwrap().unwrap();
    assert!(matches!(
        outcome,
        InstallOutcome::Installed { version: 6, .. }
    ));
}

#[test]
fn cert_write_failure_and_backup_failure_leave_live_files_untouched() {
    let fixture = fixture("early-failure");
    let (manifest, payload) = offer(&fixture, 4, 1, "config_version = 2\n", "d-early");
    fixture
        .slave
        .handle_offer(&manifest, &payload, None)
        .unwrap();
    let state_path = fixture.dir.join("candidate").join("ha_state.toml");
    let cert_path = fixture.dir.join("candidate").join("ha_distribution");
    // Make the certificate directory path a file so create_dir_all fails.
    std::fs::write(&cert_path, "not-a-directory").unwrap();
    let error = fixture.slave.install_pending(None).unwrap_err();
    assert_eq!(error.code(), "state_distribution_install_failed");
    assert!(!state_path.exists());
    assert_eq!(
        fixture.slave.phase(),
        crate::distribution::InstallPhase::Idle
    );
    std::fs::remove_file(&cert_path).unwrap();

    // A backup-path failure must not touch the live state or cert directory.
    let (manifest2, payload2) = offer(&fixture, 5, 1, "config_version = 2\n", "d-early2");
    fixture
        .slave
        .handle_offer(&manifest2, &payload2, None)
        .unwrap();
    let backup = fixture
        .dir
        .join("candidate")
        .join("ha_distribution")
        .join("master_leaf.pem.distribution.bak");
    std::fs::create_dir_all(fixture.dir.join("candidate").join("ha_distribution")).unwrap();
    std::fs::write(
        fixture
            .dir
            .join("candidate")
            .join("ha_distribution")
            .join("master_leaf.pem"),
        "old",
    )
    .unwrap();
    std::fs::create_dir_all(&backup).unwrap();
    let error = fixture.slave.install_pending(None).unwrap_err();
    assert_eq!(error.code(), "state_distribution_install_failed");
    assert!(!state_path.exists());
    assert_eq!(
        fixture.slave.phase(),
        crate::distribution::InstallPhase::Idle
    );
    std::fs::remove_dir_all(&backup).unwrap();
}

#[test]
fn stale_pending_is_discarded_and_acquisition_continues() {
    let fixture = fixture("stale-pending");
    let (manifest, payload) = offer(&fixture, 5, 1, "config_version = 2\n", "d-stale-pending");
    fixture
        .slave
        .handle_offer(&manifest, &payload, None)
        .unwrap();
    assert!(fixture.slave.has_pending());
    let watermark = sito_ha_types::bundle::AppliedWatermark {
        protocol_version: 2,
        version: 6,
        term: 1,
        payload_hash: "ab".repeat(32),
        signing_key_fingerprint: None,
        timestamp: 1,
        forked: false,
        forked_at_version: 0,
        applied_config_digest: None,
    };
    assert!(
        fixture
            .slave
            .install_pending(Some(&watermark))
            .unwrap()
            .is_none(),
        "a stale pending offer must be discarded, not hard-block acquisition"
    );
    assert_eq!(
        fixture.slave.phase(),
        crate::distribution::InstallPhase::Idle
    );
    assert!(
        !fixture
            .dir
            .join("candidate")
            .join("ha_distribution.pending.json")
            .exists()
    );
    assert!(!fixture.dir.join("candidate").join("ha_state.toml").exists());
}

#[test]
fn legacy_metadata_without_published_hash_still_matches() {
    let fixture = fixture("legacy-metadata");
    let (manifest, payload) = offer(&fixture, 6, 2, "config_version = 2\n", "d-legacy");
    fixture
        .slave
        .handle_offer(&manifest, &payload, None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();
    let metadata_path = fixture
        .dir
        .join("candidate")
        .join("ha_distribution.state.json");
    let mut metadata: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&metadata_path).unwrap()).unwrap();
    metadata.as_object_mut().unwrap().remove("published_hash");
    std::fs::write(&metadata_path, serde_json::to_vec(&metadata).unwrap()).unwrap();

    let outcome = fixture
        .slave
        .handle_offer(&manifest, &payload, None)
        .unwrap();
    assert!(
        matches!(outcome, InstallOutcome::AlreadyInstalled { .. }),
        "legacy metadata must not reject the same offer"
    );
}

#[test]
fn distribution_mode_validation_is_explicit() {
    assert_eq!(
        DistributionMode::parse("manual").unwrap(),
        DistributionMode::Manual
    );
    assert_eq!(
        DistributionMode::parse("public_artifacts").unwrap().phase(),
        1
    );
    assert!(
        DistributionError::new("state_distribution_stale", "x")
            .reason()
            .starts_with("state_distribution_stale")
    );
}
