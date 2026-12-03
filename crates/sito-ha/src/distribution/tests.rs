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
    DISTRIBUTION_PHASE_ENCRYPTED_KEY, DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS, DISTRIBUTION_SCHEMA,
    EncryptedKeyEnvelope, StateDistributionManifest, StateDistributionPayload,
};
use sito_ha_types::status::PublicationState;
use tokio::sync::mpsc;

use crate::bundle::{build_and_sign_push, push_payload_hash, seal_bundle_identity};
use crate::crypto::{Ed25519SigningKey, generate_ha_certs};
use crate::distribution::envelope::EnvelopeBinding;
use crate::distribution::manifest::{blake3_prefixed, build_payload, sign_manifest};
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
        distribution_identity_file: None,
        revoked_recipients: Vec::new(),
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
        envelope_hash: None,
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
        distribution_identity_file: None,
        revoked_recipients: Vec::new(),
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
        distribution_identity_file: None,
        revoked_recipients: Vec::new(),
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
        distribution_identity_file: None,
        revoked_recipients: Vec::new(),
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
        distribution_identity_file: None,
        revoked_recipients: Vec::new(),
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
fn encrypted_key_mode_builds_phase_two_and_phase_one_still_installs() {
    let mut fixture = fixture("encrypted-key");
    let identity = age::x25519::Identity::generate();
    let ha = HaConfig {
        cert: Some(fixture.master_cert.clone()),
        ca: Some(fixture.ca_cert.clone()),
        promotion: sito_ha_types::config::PromotionConfig {
            enabled: true,
            cluster_id: Some("home-dns".to_string()),
            node_id: Some("node-a".to_string()),
            candidate_node_id: Some("node-b".to_string()),
            candidate_fingerprint: Some("ab".repeat(32)),
            distribution_recipient: Some(identity.to_public().to_string()),
            state_distribution: "encrypted_key".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    fixture.master = MasterDistribution::build(&ha).unwrap().unwrap();
    assert_eq!(fixture.master.phase(), 2);
    // A phase-1 consumer still installs public state/certs unchanged.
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
                ..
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
        distribution_identity_file: None,
        revoked_recipients: Vec::new(),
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

// ---------------------------------------------------------------------------
// Phase 2: encrypted signing-key envelope (ADR-0010 update 2026-11-28)
// ---------------------------------------------------------------------------

struct Phase2Fixture {
    dir: std::path::PathBuf,
    key: Arc<Ed25519SigningKey>,
    master: MasterDistribution,
    slave: SlaveDistribution,
    identity: age::x25519::Identity,
    identity_path: std::path::PathBuf,
    candidate_dir: std::path::PathBuf,
    candidate_cert: std::path::PathBuf,
    candidate_key: std::path::PathBuf,
    candidate_ca: std::path::PathBuf,
}

impl Drop for Phase2Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write_age_identity(path: &std::path::Path, identity: &age::x25519::Identity) {
    use age::secrecy::ExposeSecret as _;
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    // Match the real `age-keygen -o` output: two header comments then the
    // secret key line. The parser must skip the comments.
    file.write_all(
        format!(
            "# created: 2026-11-28T12:00:00Z\n# public key: {}\n{}\n",
            identity.to_public(),
            identity.to_string().expose_secret()
        )
        .as_bytes(),
    )
    .unwrap();
}

fn phase2_slave(
    data_dir: std::path::PathBuf,
    key: &Ed25519SigningKey,
    identity_path: Option<std::path::PathBuf>,
    revoked: Vec<String>,
    candidate_cert: &std::path::Path,
    candidate_key: &std::path::Path,
    candidate_ca: &std::path::Path,
) -> SlaveDistribution {
    SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::EncryptedKey,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir,
        master_pubkey: key.public_key(),
        configured_cert: Some(candidate_cert.to_path_buf()),
        configured_key: Some(candidate_key.to_path_buf()),
        configured_ca: Some(candidate_ca.to_path_buf()),
        witness_ca: None,
        distribution_identity_file: identity_path,
        revoked_recipients: revoked,
        server_name: Some("localhost".to_string()),
    })
    .unwrap()
}

fn phase2_fixture(name: &str) -> Phase2Fixture {
    let dir = std::env::temp_dir().join(format!(
        "sito_dist_phase2_{name}_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let certs = generate_ha_certs(&dir.join("certs"), true, true).unwrap();
    let key = Arc::new(Ed25519SigningKey::generate().unwrap());
    let identity = age::x25519::Identity::generate();
    let identity_path = dir.join("candidate.age-identity");
    write_age_identity(&identity_path, &identity);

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
            distribution_recipient: Some(identity.to_public().to_string()),
            distribution_identity_file: Some(identity_path.clone()),
            state_distribution: "encrypted_key".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let master = MasterDistribution::build(&ha).unwrap().unwrap();
    let slave = phase2_slave(
        candidate_dir.clone(),
        &key,
        Some(identity_path.clone()),
        Vec::new(),
        &candidate_cert,
        &candidate_key,
        &candidate_ca,
    );
    Phase2Fixture {
        dir,
        key,
        master,
        slave,
        identity,
        identity_path,
        candidate_dir,
        candidate_cert,
        candidate_key,
        candidate_ca,
    }
}

fn phase2_offer(
    fixture: &Phase2Fixture,
    version: u64,
    term: u64,
    distribution_id: &str,
    distributed_key: &Ed25519SigningKey,
    recipient: &str,
    envelope_id: &str,
) -> (StateDistributionManifest, String, EncryptedKeyEnvelope) {
    let bundle = bundle(version, term, "config_version = 2\n", distributed_key);
    let push = build_and_sign_push(&bundle, distributed_key).unwrap();
    let bundle_hash = push_payload_hash(&push).unwrap();
    let state = state_json(bundle, distributed_key, version, &bundle_hash);
    let state_hash = blake3_prefixed(state.as_bytes());
    let (payload, payload_hash) = build_payload(state, &fixture.master.certificates).unwrap();
    let payload_b64 = BASE64_STANDARD.encode(payload.canonical_bytes().unwrap());
    let key_fingerprint = crate::bundle::signing_key_fingerprint(&distributed_key.public_key())
        .trim_start_matches("blake3:")
        .to_string();
    let now = Utc::now().timestamp_millis();
    let envelope = crate::distribution::envelope::seal_signing_key(
        distributed_key,
        recipient,
        EnvelopeBinding {
            distribution_id,
            cluster_id: "home-dns",
            node_id: "node-b",
            term,
            version,
            bundle_hash: bundle_hash.trim_start_matches("blake3:"),
            key_fingerprint: &key_fingerprint,
        },
        envelope_id.to_string(),
        now,
        60_000,
    )
    .unwrap();
    let envelope_hash = blake3_prefixed(&envelope.canonical_bytes().unwrap());
    let mut manifest = StateDistributionManifest {
        schema: DISTRIBUTION_SCHEMA,
        distribution_id: distribution_id.to_string(),
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        term,
        version,
        bundle_hash: bundle_hash.trim_start_matches("blake3:").to_string(),
        state_hash: state_hash.trim_start_matches("blake3:").to_string(),
        published_version: version,
        published_hash: bundle_hash.trim_start_matches("blake3:").to_string(),
        cert_fingerprint: fixture
            .master
            .certificates
            .leaf_fingerprint
            .trim_start_matches("blake3:")
            .to_string(),
        signing_key_fingerprint: key_fingerprint,
        payload_hash: payload_hash.trim_start_matches("blake3:").to_string(),
        phase: DISTRIBUTION_PHASE_ENCRYPTED_KEY,
        envelope_id: Some(envelope_id.to_string()),
        envelope_hash: Some(envelope_hash),
        created_unix_ms: now,
        expires_unix_ms: now + 60_000,
        signature: String::new(),
    };
    sign_manifest(&mut manifest, &fixture.key).unwrap();
    (manifest, payload_b64, envelope)
}

fn phase1_offer_for(
    fixture: &Phase2Fixture,
    version: u64,
    term: u64,
    distribution_id: &str,
    distributed_key: &Ed25519SigningKey,
) -> (StateDistributionManifest, String) {
    let bundle = bundle(version, term, "config_version = 2\n", distributed_key);
    let push = build_and_sign_push(&bundle, distributed_key).unwrap();
    let bundle_hash = push_payload_hash(&push).unwrap();
    let state = state_json(bundle, distributed_key, version, &bundle_hash);
    let state_hash = blake3_prefixed(state.as_bytes());
    let (payload, payload_hash) = build_payload(state, &fixture.master.certificates).unwrap();
    let payload_b64 = BASE64_STANDARD.encode(payload.canonical_bytes().unwrap());
    let now = Utc::now().timestamp_millis();
    let mut manifest = StateDistributionManifest {
        schema: DISTRIBUTION_SCHEMA,
        distribution_id: distribution_id.to_string(),
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        term,
        version,
        bundle_hash: bundle_hash.trim_start_matches("blake3:").to_string(),
        state_hash: state_hash.trim_start_matches("blake3:").to_string(),
        published_version: version,
        published_hash: bundle_hash.trim_start_matches("blake3:").to_string(),
        cert_fingerprint: fixture
            .master
            .certificates
            .leaf_fingerprint
            .trim_start_matches("blake3:")
            .to_string(),
        signing_key_fingerprint: crate::bundle::signing_key_fingerprint(
            &distributed_key.public_key(),
        )
        .trim_start_matches("blake3:")
        .to_string(),
        payload_hash: payload_hash.trim_start_matches("blake3:").to_string(),
        phase: DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS,
        envelope_id: None,
        envelope_hash: None,
        created_unix_ms: now,
        expires_unix_ms: now + 60_000,
        signature: String::new(),
    };
    sign_manifest(&mut manifest, &fixture.key).unwrap();
    (manifest, payload_b64)
}

fn install_envelope(
    fixture: &Phase2Fixture,
    manifest: &StateDistributionManifest,
    payload: &str,
    envelope: &EncryptedKeyEnvelope,
) {
    let outcome = fixture
        .slave
        .handle_offer_with_envelope(manifest, payload, Some(envelope), None)
        .unwrap();
    assert!(outcome.is_pending());
    let installed = fixture.slave.install_pending(None).unwrap().unwrap();
    assert!(matches!(installed, InstallOutcome::Installed { .. }));
}

#[test]
fn valid_encrypted_key_envelope_installs_only_the_expected_key() {
    let fixture = phase2_fixture("valid");
    let (manifest, payload, envelope) = phase2_offer(
        &fixture,
        7,
        3,
        "d-p2-1",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-1",
    );
    install_envelope(&fixture, &manifest, &payload, &envelope);

    let key_path = fixture.candidate_dir.join("ha_signing.key");
    let installed = std::fs::read(&key_path).unwrap();
    assert_eq!(installed, fixture.key.pkcs8_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let state: serde_json::Value = serde_json::from_slice(
        &std::fs::read(fixture.candidate_dir.join("ha_state.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(state["signing_key_pubkey"], fixture.key.public_key_hex());
    assert_eq!(state["published_version"], 7);
    assert!(
        !fixture
            .candidate_dir
            .join("ha_distribution.pending.json")
            .exists()
    );
}

#[test]
fn missing_wrong_and_revoked_recipient_keys_fail_closed() {
    let fixture = phase2_fixture("fail-closed");
    let (manifest, payload, envelope) = phase2_offer(
        &fixture,
        4,
        1,
        "d-p2-fail",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-fail",
    );
    let key_path = fixture.candidate_dir.join("ha_signing.key");
    let pending = fixture.candidate_dir.join("ha_distribution.pending.json");

    // Missing identity file.
    let missing = phase2_slave(
        fixture.candidate_dir.clone(),
        &fixture.key,
        Some(fixture.dir.join("absent-identity")),
        Vec::new(),
        &fixture.candidate_cert,
        &fixture.candidate_key,
        &fixture.candidate_ca,
    );
    let error = missing
        .handle_offer_with_envelope(&manifest, &payload, Some(&envelope), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_key_unavailable");
    assert!(!key_path.exists());
    assert!(!pending.exists());

    // Wrong identity (a different key pair).
    let other = age::x25519::Identity::generate();
    write_age_identity(&fixture.identity_path, &other);
    let error = fixture
        .slave
        .handle_offer_with_envelope(&manifest, &payload, Some(&envelope), None)
        .unwrap_err();
    assert!(
        matches!(
            error.code(),
            "state_distribution_key_recipient_mismatch" | "state_distribution_key_unwrap_failed"
        ),
        "{error}"
    );
    assert!(!key_path.exists());
    assert!(!pending.exists());
    write_age_identity(&fixture.identity_path, &fixture.identity);

    // Revoked recipient.
    let revoked = phase2_slave(
        fixture.candidate_dir.clone(),
        &fixture.key,
        Some(fixture.identity_path.clone()),
        vec![format!(" {} ", fixture.identity.to_public())],
        &fixture.candidate_cert,
        &fixture.candidate_key,
        &fixture.candidate_ca,
    );
    let error = revoked
        .handle_offer_with_envelope(&manifest, &payload, Some(&envelope), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_key_revoked");
    assert!(!key_path.exists());
    assert!(!pending.exists());

    // A master must not build an envelope to a revoked recipient.
    let mut ha = HaConfig {
        cert: Some(fixture.candidate_cert.clone()),
        promotion: sito_ha_types::config::PromotionConfig {
            enabled: true,
            cluster_id: Some("home-dns".to_string()),
            node_id: Some("node-a".to_string()),
            candidate_node_id: Some("node-b".to_string()),
            candidate_fingerprint: Some("ab".repeat(32)),
            distribution_recipient: Some(fixture.identity.to_public().to_string()),
            revoked_distribution_recipients: vec![fixture.identity.to_public().to_string()],
            state_distribution: "encrypted_key".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let error = MasterDistribution::build(&ha).unwrap_err();
    assert!(error.to_string().contains("revoked"), "{error}");
    ha.promotion.revoked_distribution_recipients.clear();
    assert!(MasterDistribution::build(&ha).unwrap().is_some());
}

#[test]
fn tampered_envelope_and_manifest_are_rejected() {
    let fixture = phase2_fixture("tamper");
    let (manifest, payload, envelope) = phase2_offer(
        &fixture,
        2,
        1,
        "d-p2-tamper",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-tamper",
    );

    // Tampered ciphertext without updating the signed manifest hash.
    let mut tampered = envelope.clone();
    let mut bytes = BASE64_STANDARD.decode(&tampered.ciphertext_b64).unwrap();
    bytes[0] ^= 0xff;
    tampered.ciphertext_b64 = BASE64_STANDARD.encode(bytes);
    let error = fixture
        .slave
        .handle_offer_with_envelope(&manifest, &payload, Some(&tampered), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_envelope_binding_mismatch");

    // Tampered ciphertext with a re-signed manifest still fails to decrypt.
    let envelope_hash = blake3_prefixed(&tampered.canonical_bytes().unwrap());
    let mut resigned = manifest.clone();
    resigned.envelope_hash = Some(envelope_hash);
    sign_manifest(&mut resigned, &fixture.key).unwrap();
    let error = fixture
        .slave
        .handle_offer_with_envelope(&resigned, &payload, Some(&tampered), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_key_unwrap_failed");

    // Tampered signed field without re-signing.
    let mut wrong_term = manifest.clone();
    wrong_term.term += 1;
    let error = fixture
        .slave
        .handle_offer_with_envelope(&wrong_term, &payload, Some(&envelope), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_signature_invalid");

    // Missing envelope entirely.
    let error = fixture
        .slave
        .handle_offer_with_envelope(&manifest, &payload, None, None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_key_unavailable");
}

#[test]
fn rotation_installs_the_new_envelope_and_rejects_the_old_key() {
    let fixture = phase2_fixture("rotation");
    let recipient_a = fixture.identity.to_public().to_string();
    let (first, payload, envelope) = phase2_offer(
        &fixture,
        5,
        2,
        "d-p2-rot-1",
        &fixture.key,
        &recipient_a,
        "e-rot-1",
    );
    install_envelope(&fixture, &first, &payload, &envelope);

    // Rotate the recipient only (same signing key/term/version). The new
    // envelope is accepted; the previous one is no longer decryptable.
    let identity_b = age::x25519::Identity::generate();
    let recipient_b = identity_b.to_public().to_string();
    write_age_identity(&fixture.identity_path, &identity_b);
    let (second, payload2, envelope_b) = phase2_offer(
        &fixture,
        5,
        2,
        "d-p2-rot-2",
        &fixture.key,
        &recipient_b,
        "e-rot-2",
    );
    install_envelope(&fixture, &second, &payload2, &envelope_b);

    let error = fixture
        .slave
        .handle_offer_with_envelope(&first, &payload, Some(&envelope), None)
        .unwrap_err();
    assert!(matches!(
        error.code(),
        "state_distribution_key_recipient_mismatch" | "state_distribution_key_unwrap_failed"
    ));
    assert_eq!(
        std::fs::read(fixture.candidate_dir.join("ha_signing.key")).unwrap(),
        fixture.key.pkcs8_bytes()
    );

    // Rotate the signing key itself with a strictly higher term/version.
    let rotated_key = Ed25519SigningKey::generate().unwrap();
    let (third, payload3, envelope_c) = phase2_offer(
        &fixture,
        6,
        3,
        "d-p2-rot-3",
        &rotated_key,
        &recipient_b,
        "e-rot-3",
    );
    install_envelope(&fixture, &third, &payload3, &envelope_c);
    assert_eq!(
        std::fs::read(fixture.candidate_dir.join("ha_signing.key")).unwrap(),
        rotated_key.pkcs8_bytes()
    );

    // The old key bundle cannot be replayed below the installed baseline.
    let error = fixture
        .slave
        .handle_offer_with_envelope(&second, &payload2, Some(&envelope_b), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_stale");

    // A same-version signing-key change is a trust change, not a rotation.
    let another = Ed25519SigningKey::generate().unwrap();
    let (forked, payload4, envelope_d) = phase2_offer(
        &fixture,
        6,
        3,
        "d-p2-rot-4",
        &another,
        &recipient_b,
        "e-rot-4",
    );
    let error = fixture
        .slave
        .handle_offer_with_envelope(&forked, &payload4, Some(&envelope_d), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_forked");
}

#[test]
fn rollback_restores_the_previous_signing_key_after_a_failed_install() {
    let fixture = phase2_fixture("rollback");
    let recipient = fixture.identity.to_public().to_string();
    let (first, payload, envelope) = phase2_offer(
        &fixture,
        3,
        1,
        "d-p2-rb-1",
        &fixture.key,
        &recipient,
        "e-rb-1",
    );
    install_envelope(&fixture, &first, &payload, &envelope);
    let key_path = fixture.candidate_dir.join("ha_signing.key");
    let state_path = fixture.candidate_dir.join("ha_state.toml");
    let first_key = std::fs::read(&key_path).unwrap();
    let first_state = std::fs::read(&state_path).unwrap();

    let next_key = Ed25519SigningKey::generate().unwrap();
    let (second, payload2, envelope2) =
        phase2_offer(&fixture, 4, 2, "d-p2-rb-2", &next_key, &recipient, "e-rb-2");
    fixture
        .slave
        .handle_offer_with_envelope(&second, &payload2, Some(&envelope2), None)
        .unwrap();
    fixture.slave.fail_after_key_write();
    let error = fixture.slave.install_pending(None).unwrap_err();
    assert_eq!(error.code(), "state_distribution_install_failed");
    assert_eq!(
        std::fs::read(&key_path).unwrap(),
        first_key,
        "a failed install must restore the previous signing key"
    );
    assert_eq!(
        std::fs::read(&state_path).unwrap(),
        first_state,
        "a failed install must restore the previous state"
    );
    assert_eq!(
        fixture.slave.phase(),
        crate::distribution::InstallPhase::Idle
    );

    // The rejected pending offer is consumed; a fresh offer installs normally.
    fixture.slave.clear_install_failure();
    let (third, payload3, envelope3) =
        phase2_offer(&fixture, 4, 2, "d-p2-rb-3", &next_key, &recipient, "e-rb-3");
    install_envelope(&fixture, &third, &payload3, &envelope3);
    assert_eq!(std::fs::read(&key_path).unwrap(), next_key.pkcs8_bytes());
}

#[test]
fn phase_transitions_require_a_higher_term_version() {
    let fixture = phase2_fixture("phases");

    // Phase 2 is refused by a phase-1-only candidate.
    let (manifest, payload, envelope) = phase2_offer(
        &fixture,
        2,
        1,
        "d-p2-phase",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-phase",
    );
    let public_only = SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::PublicArtifacts,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir: fixture.candidate_dir.clone(),
        master_pubkey: fixture.key.public_key(),
        configured_cert: Some(fixture.candidate_cert.clone()),
        configured_key: Some(fixture.candidate_key.clone()),
        configured_ca: Some(fixture.candidate_ca.clone()),
        witness_ca: None,
        distribution_identity_file: None,
        revoked_recipients: Vec::new(),
        server_name: Some("localhost".to_string()),
    })
    .unwrap();
    let error = public_only
        .handle_offer_with_envelope(&manifest, &payload, Some(&envelope), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_phase_unsupported");

    // Phase 1 is part of encrypted_key, but without a local key the candidate
    // fails closed rather than installing state it cannot use.
    let (phase1, payload1) = phase1_offer_for(&fixture, 2, 1, "d-p1", &fixture.key);
    let error = fixture
        .slave
        .handle_offer_with_envelope(&phase1, &payload1, None, None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_identity_mismatch");

    // With the key pre-provisioned, phase 1 installs; a same-term/version
    // upgrade to phase 2 is a trust change and is rejected.
    std::fs::write(
        fixture.candidate_dir.join("ha_signing.key"),
        fixture.key.pkcs8_bytes(),
    )
    .unwrap();
    fixture
        .slave
        .handle_offer_with_envelope(&phase1, &payload1, None, None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();
    let error = fixture
        .slave
        .handle_offer_with_envelope(&manifest, &payload, Some(&envelope), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_forked");

    // A strictly higher version is accepted as the trust-change decision.
    let (upgraded, payload_up, envelope_up) = phase2_offer(
        &fixture,
        3,
        1,
        "d-p2-upgrade",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-upgrade",
    );
    install_envelope(&fixture, &upgraded, &payload_up, &envelope_up);
}

#[test]
fn ciphertext_never_contains_plaintext_key_material() {
    use age::secrecy::ExposeSecret as _;

    let fixture = phase2_fixture("no-plaintext");
    let (manifest, payload, envelope) = phase2_offer(
        &fixture,
        2,
        1,
        "d-p2-plain",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-plain",
    );
    let staged = fixture
        .slave
        .stage_offer_with_envelope(&manifest, &payload, Some(&envelope), None)
        .unwrap()
        .unwrap();
    let pending_bytes =
        std::fs::read(fixture.candidate_dir.join("ha_distribution.pending.json")).unwrap();
    let pending = String::from_utf8(pending_bytes).unwrap();
    let key_b64 = BASE64_STANDARD.encode(fixture.key.pkcs8_bytes());
    assert!(
        !pending.contains(&key_b64),
        "the staged offer leaked the key"
    );
    assert!(!pending.contains("PRIVATE KEY"));
    assert!(!pending.contains(&fixture.key.public_key_hex()));
    assert!(!format!("{staged:?}").contains(&key_b64));
    assert!(!format!("{envelope:?}").contains(&key_b64));

    // The identity is the only plaintext secret an operator provisions; its
    // Debug/error surfaces never echo it.
    let identity = fixture.identity.to_string().expose_secret().to_string();
    assert!(!format!("{envelope:?}").contains(&identity));
    assert!(!pending.contains(&identity));
}

#[test]
fn unwrapped_key_debug_is_redacted() {
    let fixture = phase2_fixture("debug");
    let (_, _, envelope) = phase2_offer(
        &fixture,
        2,
        1,
        "d-p2-debug",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-debug",
    );
    let unwrapped = crate::distribution::envelope::unwrap_signing_key(
        &envelope,
        &fixture.identity_path,
        &[],
        Utc::now().timestamp_millis(),
    )
    .unwrap();
    let debug = format!("{unwrapped:?}");
    assert!(debug.contains("redacted"), "{debug}");
    assert!(!debug.contains(&BASE64_STANDARD.encode(fixture.key.pkcs8_bytes())));
    assert!(!debug.contains(&fixture.key.public_key_hex()));
}

#[tokio::test]
async fn master_offer_over_websocket_delivers_the_key_and_the_candidate_can_promote() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;
    use tokio_tungstenite::tungstenite::protocol::Role;
    use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

    let fixture = phase2_fixture("e2e");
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
    let coordinator = coordinator.with_distribution(Some(Arc::new(fixture.master.clone())));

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

    client_ws
        .send(WsMessage::Text(
            crate::protocol::HaMessage::Hello {
                instance: "candidate".to_string(),
                have_version: 0,
                have_term: 0,
                capabilities: vec![crate::distribution::CAPABILITY.to_string()],
                token: None,
                role: Some("slave".to_string()),
                protocol_version: Some(crate::protocol::PROTOCOL_VERSION),
                have_bundle_hash: None,
            }
            .to_json()
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    client_ws
        .send(WsMessage::Text(
            crate::protocol::HaMessage::StateDistributionRequest {
                node_id: "node-b".to_string(),
                have_term: 0,
                have_version: 0,
                distribution_id: None,
            }
            .to_json()
            .unwrap()
            .into(),
        ))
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
                envelope,
            } = message
            {
                return (manifest, payload_b64, envelope);
            }
        }
    })
    .await
    .expect("a phase-2 distribution offer over the real WebSocket");

    let (manifest, payload_b64, envelope) = offer;
    assert_eq!(manifest.phase, DISTRIBUTION_PHASE_ENCRYPTED_KEY);
    assert!(manifest.envelope_id.is_some());
    let envelope = envelope.expect("phase-2 offer carries an envelope");
    fixture
        .slave
        .handle_offer_with_envelope(&manifest, &payload_b64, Some(&envelope), None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();
    session.abort();

    // The installed key is the master identity: a bundle signed with it
    // verifies against the pinned master public key, and the persisted state
    // names the same key. This is the identity a promoted candidate publishes
    // with after it acquires the lease.
    let installed = Ed25519SigningKey::from_pkcs8(
        &std::fs::read(fixture.candidate_dir.join("ha_signing.key")).unwrap(),
    )
    .unwrap();
    assert_eq!(installed.public_key(), fixture.key.public_key());
    let state: serde_json::Value = serde_json::from_slice(
        &std::fs::read(fixture.candidate_dir.join("ha_state.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(state["signing_key_pubkey"], installed.public_key_hex());
    let push = build_and_sign_push(
        &bundle(2, 2, "config_version = 2\n", &installed),
        &installed,
    )
    .unwrap();
    let verified = crate::bundle::verify_and_unpack_push(&push, 0, &installed.public_key())
        .expect("a bundle signed by the installed key verifies against the pinned master pubkey");
    assert_eq!(verified.version, 2);
    assert_eq!(verified.term, 2);
}

#[test]
fn identity_file_wider_than_0600_is_refused() {
    let fixture = phase2_fixture("identity-mode");
    let (manifest, payload, envelope) = phase2_offer(
        &fixture,
        2,
        1,
        "d-p2-mode",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-mode",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &fixture.identity_path,
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }
    let error = fixture
        .slave
        .handle_offer_with_envelope(&manifest, &payload, Some(&envelope), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_key_unavailable");
    assert!(
        !fixture
            .candidate_dir
            .join("ha_distribution.pending.json")
            .exists()
    );
}

#[test]
fn expired_envelope_is_rejected() {
    let fixture = phase2_fixture("expiry");
    let (manifest, payload, mut envelope) = phase2_offer(
        &fixture,
        2,
        1,
        "d-p2-expiry",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-expiry",
    );
    envelope.expires_unix_ms = Utc::now().timestamp_millis() - 1;
    let mut manifest = manifest;
    manifest.envelope_hash = Some(blake3_prefixed(&envelope.canonical_bytes().unwrap()));
    sign_manifest(&mut manifest, &fixture.key).unwrap();
    let error = fixture
        .slave
        .handle_offer_with_envelope(&manifest, &payload, Some(&envelope), None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_expired");
}

#[test]
fn key_backup_copy_failure_never_touches_the_live_key() {
    let fixture = phase2_fixture("backup-failure");
    let recipient = fixture.identity.to_public().to_string();
    let (first, payload, envelope) = phase2_offer(
        &fixture,
        3,
        1,
        "d-p2-bf-1",
        &fixture.key,
        &recipient,
        "e-bf-1",
    );
    install_envelope(&fixture, &first, &payload, &envelope);
    let key_path = fixture.candidate_dir.join("ha_signing.key");
    let live_before = std::fs::read(&key_path).unwrap();

    let next_key = Ed25519SigningKey::generate().unwrap();
    let (second, payload2, envelope2) =
        phase2_offer(&fixture, 4, 2, "d-p2-bf-2", &next_key, &recipient, "e-bf-2");
    fixture
        .slave
        .handle_offer_with_envelope(&second, &payload2, Some(&envelope2), None)
        .unwrap();
    // A directory at the backup name makes the atomic copy's rename fail.
    let backup = fixture
        .candidate_dir
        .join("ha_signing.key.distribution.bak");
    std::fs::create_dir(&backup).unwrap();
    let error = fixture.slave.install_pending(None).unwrap_err();
    assert_eq!(error.code(), "state_distribution_install_failed");
    assert_eq!(
        std::fs::read(&key_path).unwrap(),
        live_before,
        "a failed key backup must never truncate or replace the live key"
    );
    assert!(
        std::fs::read_dir(&fixture.candidate_dir)
            .unwrap()
            .filter_map(Result::ok)
            .all(|entry| !entry
                .file_name()
                .to_string_lossy()
                .starts_with("ha_signing.key.distribution.bak.tmp.")),
        "a failed atomic backup must remove its unique temp file"
    );
    assert_eq!(
        fixture.slave.phase(),
        crate::distribution::InstallPhase::Idle
    );
}

#[test]
fn cold_restart_restores_the_key_backup_before_retrying_pending_install() {
    let fixture = phase2_fixture("key-restart");
    let recipient = fixture.identity.to_public().to_string();
    let (first, payload, envelope) = phase2_offer(
        &fixture,
        3,
        1,
        "d-p2-kr-1",
        &fixture.key,
        &recipient,
        "e-kr-1",
    );
    install_envelope(&fixture, &first, &payload, &envelope);
    let key_path = fixture.candidate_dir.join("ha_signing.key");
    let first_key = std::fs::read(&key_path).unwrap();

    let next_key = Ed25519SigningKey::generate().unwrap();
    let (second, payload2, envelope2) =
        phase2_offer(&fixture, 4, 2, "d-p2-kr-2", &next_key, &recipient, "e-kr-2");
    fixture
        .slave
        .handle_offer_with_envelope(&second, &payload2, Some(&envelope2), None)
        .unwrap();
    // Simulate a process kill after the key backup and key write but before
    // metadata/cleanup.
    std::fs::copy(
        &key_path,
        fixture
            .candidate_dir
            .join("ha_signing.key.distribution.bak"),
    )
    .unwrap();
    std::fs::write(&key_path, next_key.pkcs8_bytes()).unwrap();

    let restarted = phase2_slave(
        fixture.candidate_dir.clone(),
        &fixture.key,
        Some(fixture.identity_path.clone()),
        Vec::new(),
        &fixture.candidate_cert,
        &fixture.candidate_key,
        &fixture.candidate_ca,
    );
    assert_eq!(
        std::fs::read(&key_path).unwrap(),
        first_key,
        "startup must restore the complete key backup before re-verifying"
    );
    assert_eq!(
        restarted.phase(),
        crate::distribution::InstallPhase::Pending
    );
    restarted.install_pending(None).unwrap().unwrap();
    assert_eq!(std::fs::read(&key_path).unwrap(), next_key.pkcs8_bytes());
}

#[test]
fn successful_install_retains_timestamped_previous_backups() {
    let fixture = phase2_fixture("retain");
    let recipient = fixture.identity.to_public().to_string();
    let (first, payload, envelope) = phase2_offer(
        &fixture,
        3,
        1,
        "d-p2-retain-1",
        &fixture.key,
        &recipient,
        "e-retain-1",
    );
    install_envelope(&fixture, &first, &payload, &envelope);
    let first_key = std::fs::read(fixture.candidate_dir.join("ha_signing.key")).unwrap();

    let next_key = Ed25519SigningKey::generate().unwrap();
    let (second, payload2, envelope2) = phase2_offer(
        &fixture,
        4,
        2,
        "d-p2-retain-2",
        &next_key,
        &recipient,
        "e-retain-2",
    );
    install_envelope(&fixture, &second, &payload2, &envelope2);

    let previous_root = fixture.candidate_dir.join("ha_distribution.previous");
    let mut dirs = std::fs::read_dir(&previous_root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    dirs.sort();
    assert_eq!(
        dirs.len(),
        1,
        "one timestamped backup per successful install"
    );
    let backed_up = std::fs::read(dirs[0].join("ha_signing.key.distribution.bak")).unwrap();
    assert_eq!(
        backed_up, first_key,
        "the retained backup must hold the previous signing key"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dirs[0]).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(dirs[0].join("ha_signing.key.distribution.bak"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn phase2_to_phase1_same_version_downgrade_is_rejected() {
    let fixture = phase2_fixture("downgrade");
    let recipient = fixture.identity.to_public().to_string();
    let (phase2, payload, envelope) = phase2_offer(
        &fixture,
        5,
        2,
        "d-p2-down",
        &fixture.key,
        &recipient,
        "e-down",
    );
    install_envelope(&fixture, &phase2, &payload, &envelope);

    let (phase1, payload1) = phase1_offer_for(&fixture, 5, 2, "d-p1-down", &fixture.key);
    let error = fixture
        .slave
        .handle_offer_with_envelope(&phase1, &payload1, None, None)
        .unwrap_err();
    assert_eq!(error.code(), "state_distribution_forked");

    // A strictly higher version is an explicit trust decision.
    let (upgraded, payload2) = phase1_offer_for(&fixture, 6, 2, "d-p1-down-2", &fixture.key);
    fixture
        .slave
        .handle_offer_with_envelope(&upgraded, &payload2, None, None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();
}

#[test]
fn key_and_identity_never_appear_in_captured_logs() {
    use age::secrecy::ExposeSecret as _;
    use std::sync::{Mutex as StdMutex, Once, OnceLock};

    #[derive(Clone)]
    struct SharedWriter(Arc<StdMutex<Vec<u8>>>);
    impl std::io::Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    static LOGS: OnceLock<Arc<StdMutex<Vec<u8>>>> = OnceLock::new();
    static INIT: Once = Once::new();
    let buffer = LOGS
        .get_or_init(|| Arc::new(StdMutex::new(Vec::new())))
        .clone();
    INIT.call_once(|| {
        let buffer = Arc::clone(&buffer);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || SharedWriter(Arc::clone(&buffer)))
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
    });
    buffer.lock().unwrap().clear();

    let fixture = phase2_fixture("logs");
    let (manifest, payload, envelope) = phase2_offer(
        &fixture,
        2,
        1,
        "d-p2-logs",
        &fixture.key,
        &fixture.identity.to_public().to_string(),
        "e-logs",
    );

    fixture
        .slave
        .handle_offer_with_envelope(&manifest, &payload, Some(&envelope), None)
        .unwrap();
    fixture.slave.install_pending(None).unwrap();

    // Force a key-related rejection on a second candidate.
    let other = age::x25519::Identity::generate();
    write_age_identity(&fixture.identity_path, &other);
    let _ = fixture
        .slave
        .handle_offer_with_envelope(&manifest, &payload, Some(&envelope), None);

    let logs = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    assert!(!logs.is_empty(), "test tracing capture is not active");
    let key_b64 = BASE64_STANDARD.encode(fixture.key.pkcs8_bytes());
    let identity = fixture.identity.to_string().expose_secret().to_string();
    for forbidden in [
        key_b64.as_str(),
        identity.as_str(),
        "AGE-SECRET-KEY",
        "PRIVATE KEY",
    ] {
        assert!(!logs.contains(forbidden), "logs leaked {forbidden}: {logs}");
    }
    assert!(
        logs.contains("ha.state_distribution.key_unwrapped")
            || logs.contains("ha.state_distribution.verified"),
        "the expected audit event was not captured: {logs}"
    );
}

#[test]
fn predictable_backup_temp_is_ignored_and_planted_file_is_untouched() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = phase2_fixture("temp-plant");
    let recipient = fixture.identity.to_public().to_string();
    let (first, payload, envelope) = phase2_offer(
        &fixture,
        3,
        1,
        "d-temp-plant-1",
        &fixture.key,
        &recipient,
        "e-temp-plant-1",
    );
    install_envelope(&fixture, &first, &payload, &envelope);
    let first_key = std::fs::read(fixture.candidate_dir.join("ha_signing.key")).unwrap();

    let backup = fixture
        .candidate_dir
        .join("ha_signing.key.distribution.bak");
    let predictable = fixture
        .candidate_dir
        .join("ha_signing.key.distribution.bak.tmp");
    std::fs::write(&predictable, b"PLANTED-NOT-A-KEY").unwrap();
    std::fs::set_permissions(&predictable, std::fs::Permissions::from_mode(0o644)).unwrap();

    let next_key = Ed25519SigningKey::generate().unwrap();
    let (second, payload2, envelope2) = phase2_offer(
        &fixture,
        4,
        2,
        "d-temp-plant-2",
        &next_key,
        &recipient,
        "e-temp-plant-2",
    );
    install_envelope(&fixture, &second, &payload2, &envelope2);

    // The old predictable path is never opened, truncated or renamed.
    assert_eq!(std::fs::read(&predictable).unwrap(), b"PLANTED-NOT-A-KEY");
    assert_eq!(
        std::fs::metadata(&predictable)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        std::fs::read(fixture.candidate_dir.join("ha_signing.key")).unwrap(),
        next_key.pkcs8_bytes()
    );

    // The retained backup is a 0600 regular file with the previous key.
    let previous = only_previous_backup_dir(&fixture.candidate_dir);
    let retained = previous.join("ha_signing.key.distribution.bak");
    assert_eq!(std::fs::read(&retained).unwrap(), first_key);
    assert_eq!(
        std::fs::metadata(&retained).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!backup.exists());
}

#[test]
fn forced_temp_file_and_symlink_are_rejected_without_following() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "sito_dist_forced_temp_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("source");
    std::fs::write(&source, b"SECRET-SOURCE").unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
    let target = dir.join("target.bak");

    // A pre-planted 0644 regular file at the chosen temp path fails `O_EXCL`
    // and is not truncated.
    let planted = dir.join("chosen.tmp");
    std::fs::write(&planted, b"PLANTED").unwrap();
    std::fs::set_permissions(&planted, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        crate::distribution::slave::copy_private_with_temp(&source, &target, &planted).is_err()
    );
    assert_eq!(std::fs::read(&planted).unwrap(), b"PLANTED");
    assert!(!target.exists());

    // A pre-planted symlink at the chosen temp path fails closed and never
    // follows to the victim.
    let victim = dir.join("victim");
    std::fs::write(&victim, b"VICTIM-MUST-NOT-CHANGE").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
    let link = dir.join("chosen-symlink.tmp");
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    assert!(crate::distribution::slave::copy_private_with_temp(&source, &target, &link).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"VICTIM-MUST-NOT-CHANGE");
    assert!(!target.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn planted_symlinks_at_temp_and_backup_paths_are_replaced_safely() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = phase2_fixture("symlink-plant");
    let recipient = fixture.identity.to_public().to_string();
    let (first, payload, envelope) = phase2_offer(
        &fixture,
        3,
        1,
        "d-symlink-1",
        &fixture.key,
        &recipient,
        "e-symlink-1",
    );
    install_envelope(&fixture, &first, &payload, &envelope);
    let first_key = std::fs::read(fixture.candidate_dir.join("ha_signing.key")).unwrap();

    let victim_a = fixture.candidate_dir.join("victim-temp");
    let victim_b = fixture.candidate_dir.join("victim-backup");
    std::fs::write(&victim_a, b"VICTIM-A").unwrap();
    std::fs::write(&victim_b, b"VICTIM-B").unwrap();
    let predictable = fixture
        .candidate_dir
        .join("ha_signing.key.distribution.bak.tmp");
    let backup = fixture
        .candidate_dir
        .join("ha_signing.key.distribution.bak");
    std::os::unix::fs::symlink(&victim_a, &predictable).unwrap();
    std::os::unix::fs::symlink(&victim_b, &backup).unwrap();

    let next_key = Ed25519SigningKey::generate().unwrap();
    let (second, payload2, envelope2) = phase2_offer(
        &fixture,
        4,
        2,
        "d-symlink-2",
        &next_key,
        &recipient,
        "e-symlink-2",
    );
    install_envelope(&fixture, &second, &payload2, &envelope2);

    assert_eq!(std::fs::read(&victim_a).unwrap(), b"VICTIM-A");
    assert_eq!(std::fs::read(&victim_b).unwrap(), b"VICTIM-B");
    assert_eq!(
        std::fs::read(fixture.candidate_dir.join("ha_signing.key")).unwrap(),
        next_key.pkcs8_bytes()
    );
    let previous = only_previous_backup_dir(&fixture.candidate_dir);
    let retained = previous.join("ha_signing.key.distribution.bak");
    assert!(
        std::fs::symlink_metadata(&retained)
            .unwrap()
            .file_type()
            .is_file()
    );
    assert_eq!(std::fs::read(&retained).unwrap(), first_key);
    assert_eq!(
        std::fs::metadata(&retained).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn restore_refuses_planted_symlink_and_wider_backup() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!(
        "sito_dist_restore_secure_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let live = dir.join("ha_signing.key");
    let next_key = Ed25519SigningKey::generate().unwrap();
    std::fs::write(&live, next_key.pkcs8_bytes()).unwrap();
    std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o600)).unwrap();
    let backup = dir.join("ha_signing.key.distribution.bak");
    let victim = dir.join("victim");
    std::fs::write(&victim, b"VICTIM").unwrap();
    std::os::unix::fs::symlink(&victim, &backup).unwrap();

    assert!(
        crate::distribution::slave::restore_secure_backup(&live, &backup).is_err(),
        "a planted backup symlink must be refused"
    );
    assert_eq!(std::fs::read(&live).unwrap(), next_key.pkcs8_bytes());
    assert_eq!(std::fs::read(&victim).unwrap(), b"VICTIM");

    // A wider-than-0600 backup is refused and the live key is untouched.
    std::fs::remove_file(&backup).unwrap();
    let previous_key = Ed25519SigningKey::generate().unwrap();
    std::fs::write(&backup, previous_key.pkcs8_bytes()).unwrap();
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        crate::distribution::slave::restore_secure_backup(&live, &backup).is_err(),
        "a 0644 backup must be refused"
    );
    assert_eq!(std::fs::read(&live).unwrap(), next_key.pkcs8_bytes());

    // A secure 0600 backup restores and the live file is 0600.
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600)).unwrap();
    crate::distribution::slave::restore_secure_backup(&live, &backup).unwrap();
    assert_eq!(std::fs::read(&live).unwrap(), previous_key.pkcs8_bytes());
    assert_eq!(
        std::fs::metadata(&live).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let _ = std::fs::remove_dir_all(dir);
}

fn only_previous_backup_dir(data_dir: &std::path::Path) -> std::path::PathBuf {
    let mut dirs = std::fs::read_dir(data_dir.join("ha_distribution.previous"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    dirs.sort();
    assert_eq!(
        dirs.len(),
        1,
        "expected exactly one retained backup directory"
    );
    dirs.remove(0)
}
