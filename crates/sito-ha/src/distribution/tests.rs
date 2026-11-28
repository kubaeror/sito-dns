//! Phase-1 distribution tests: manifest bounds, install, identity and master
//! exchange.

use std::sync::Arc;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use chrono::Utc;
use sito_ha_types::bundle::ConfigBundle;
use sito_ha_types::config::HaConfig;
use sito_ha_types::distribution::{
    DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS, DISTRIBUTION_SCHEMA, StateDistributionManifest,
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

struct Fixture {
    dir: std::path::PathBuf,
    key: Arc<Ed25519SigningKey>,
    master: MasterDistribution,
    slave: SlaveDistribution,
    cert_fingerprint: String,
    master_cert: std::path::PathBuf,
    ca_cert: std::path::PathBuf,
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
            state_distribution: "public_artifacts".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let master = MasterDistribution::build(&ha).unwrap().unwrap();

    let candidate_dir = dir.join("candidate");
    std::fs::create_dir_all(&candidate_dir).unwrap();
    Ed25519SigningKey::load_or_create(&candidate_dir.join("ha_signing.key")).unwrap();
    // Use the real generated key as the proxy master identity: overwrite the
    // candidate key with the master key so the identity check passes.
    std::fs::write(candidate_dir.join("ha_signing.key"), key.pkcs8_bytes()).unwrap();
    let slave = SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::PublicArtifacts,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir: candidate_dir,
        master_pubkey: key.public_key(),
        configured_cert: Some(
            certs
                .master_cert_path
                .clone()
                .expect("generated master certificate"),
        ),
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
    let bundle = bundle(version, term, doc, &fixture.key);
    let push = build_and_sign_push(&bundle, &fixture.key).unwrap();
    let bundle_hash = push_payload_hash(&push).unwrap();
    let state = state_json(bundle, &fixture.key, version, &bundle_hash);
    let state_hash = crate::distribution::manifest::blake3_prefixed(state.as_bytes());
    let (payload, payload_hash) = build_payload(state, &fixture.master.certificates).unwrap();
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
        InstallOutcome::Installed { version: 7, .. }
    ));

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
    assert!(!fixture.dir.join("candidate").join("ha_state.toml").exists());
    assert!(
        fixture
            .dir
            .join("candidate")
            .join("ha_distribution.pending.json")
            .exists()
    );
    fixture.slave.install_staged(&staged).unwrap();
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
    let (manifest, payload) = offer(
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
    coordinator.process_distribution_request("node-b", 1, "node-b", 0, 0);
    let message = rx.try_recv().expect("capable session gets an offer");
    assert!(matches!(
        message,
        crate::protocol::HaMessage::StateDistribution { .. }
    ));

    // Fenced/read-only master stops sending, even to a capable session.
    coordinator.mark_fenced();
    coordinator.process_distribution_request("node-b", 1, "node-b", 0, 0);
    assert!(rx.try_recv().is_err());
}

#[test]
fn local_certificate_mismatch_is_an_identity_error() {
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
    })
    .unwrap();
    let (manifest, payload) = offer(&fixture, 6, 1, "config_version = 2\n", "d-localcert");
    assert_eq!(
        slave
            .handle_offer(&manifest, &payload, None)
            .unwrap_err()
            .code(),
        "state_distribution_identity_mismatch"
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

    // A fresh process rebuilds the runtime; the same distribution id is
    // re-verified against the durable metadata and is an idempotent no-op.
    let restarted = SlaveDistribution::build(SlaveDistributionConfig {
        mode: DistributionMode::PublicArtifacts,
        cluster_id: "home-dns".to_string(),
        node_id: "node-b".to_string(),
        data_dir: fixture.dir.join("candidate"),
        master_pubkey: fixture.key.public_key(),
        configured_cert: Some(fixture.master_cert.clone()),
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
