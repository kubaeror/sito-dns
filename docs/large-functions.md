# Production functions over 200 lines

`scripts/check-function-size.sh` enforces the WP-1.5 module budget: a production
Rust function may exceed 200 lines only when it is listed here with a reason.
The metric is the physical line span from the `fn` signature to its closing
brace, excluding `#[cfg(test)]` items and the `sito-test`/`sito-test-support`
crates (the same rule the file-size checker uses).

The exceptions below are deliberate. Each is a single transactional sequence,
protocol state machine, or protocol renderer whose intermediate state is
meaningful only as a whole; extracting fragments would either pass state
through wide tuples or duplicate invariants that the WP-1.5 refactor must not
change. New code should stay under 200 lines. Adding a row here is a reviewed
change: state why the function cannot be split without changing behavior.

| Function | File | Lines | Reason |
|---|---|---|---|
| `main` | `crates/sito/src/main.rs` | 466 | CLI dispatch and startup orchestration; each arm owns process-level setup/teardown. Splitting would duplicate the async runtime and error-exit handling. |
| `run_server_with_lease` | `crates/sito/src/server/startup.rs` | 765 | Ordered startup transaction from the caller-held service lease to listener bind and watcher registration. A stage cannot be skipped or retried independently, and a failed stage must still run the corresponding cleanup. `run_server_full` is a thin convenience wrapper that acquires the lease first. |
| `init_ha` | `crates/sito/src/server/ha.rs` | 396 | Role-dependent HA runtime construction: the master branch builds the signing key, coordinator, distribution and promotion state as one sequence, while the slave branch builds the tracker/distribution and drift baseline. A partially constructed runtime has no valid role or write gate, so the branches return one coherent runtime tuple. |
| `run_supervisor` | `crates/sito/src/server/promotion.rs` | 293 | Long-lived promotion supervisor state machine: witness boot, master/candidate read-only waits and the post-promotion renewal/self-fence loop. Every transition shares the engine, write gate, backoff and shutdown receiver; extracting a phase would duplicate that state or require wide mutable tuples. |
| `init_tls_and_acme` | `crates/sito/src/server/tls.rs` | 263 | TLS/ACME bootstrap ordering: choose material, build acceptors, bind challenge listeners, then start renewal. The fail-closed decisions depend on the preceding stage's result. |
| `with_config_and_storage_full` | `crates/sito-api/src/auth/manager/construction.rs` | 249 | Auth manager construction loads and validates every persisted store (users, sessions, tokens) under one consistency contract; partial construction is not a valid state. |
| `insert_with_status_at_epochs` | `crates/sito-cache/src/cache.rs` | 263 | Cache insertion, TTL/indeterminate limits and the policy/filter epoch checks must remain atomic; splitting would expose an intermediate entry without its generation guard. |
| `validate_clients_section` | `crates/sito-core/src/config/validate.rs` | 277 | Validates the raw clients table, group filter-list references, entries and identifiers as one pass so every error names the exact config path from the same source document. |
| `migrate` | `crates/sito-core/src/config_migrate.rs` | 213 | Ordered v1-to-v2 rewrite pipeline: table-level precedence, alias movement, removals and default materialization run in an order that later steps depend on, and every change is recorded in the same report. Reordering or partially applying stages would change the effective configuration. |
| `ds_response_status` | `crates/sito-dnssec/src/chain.rs` | 272 | DS response classification walks answers/authorities with authenticated denial and signature checks; the classification is one decision, not independent stages. |
| `validate_with_key_fetcher_deadline` | `crates/sito-dnssec/src/verify.rs` | 203 | Validation + bounded fetch loop with a shared budget and deadline; the loop owns the decision state across iterations. |
| `build_validated_key_set` | `crates/sito-dnssec/src/verify.rs` | 240 | Builds one authenticated DNSKEY set from a chain; partial sets are invalid, so the construction is intentionally a single function. |
| `fetch_or_cached` | `crates/sito-filter/src/subscription.rs` | 392 | HTTP/cache fetch with conditional requests, size caps, and atomic cache writes; the error and cache-update paths share one bounded reader. |
| `build_distribution_offer` | `crates/sito-ha/src/master/coordinator/distribution.rs` | 223 | One signed-distribution transaction: the active push, active bundle, published baseline and certificate material must agree at a single instant before the manifest is signed. Staging fragments could distribute a pending/hash-mismatched baseline. |
| `spawn_master_server` | `crates/sito-ha/src/master/coordinator/server.rs` | 220 | Listener bootstrap with fail-closed mTLS/plaintext guards followed by the accept loop. Each guard marks the same replication failure and returns before binding; extracting guards would scatter the ordering that ensures plaintext or partially configured peers never serve. |
| `acquire` | `crates/sito-ha/src/promotion/engine/install.rs` | 263 | Witness acquisition decision state machine: read the lease, validate the published baseline, choose the next term/version and persist pending state. Every early return must also update phase/bookkeeping/audit while leaving the write gate closed, so the sequence is one transaction. |
| `rotate_master_signing_key` | `crates/sito-ha/src/rotation.rs` | 264 | Offline signing-key rotation transaction: read and validate the old key, back up key and state, re-seal `ha_state.toml` at a strictly higher term/version, and atomically replace the files. A partially completed rotation is unsafe, so the function is intentionally one sequence. |
| `validate` | `crates/sito-ha-types/src/config.rs` | 244 | Single promotion-config validation pass. Errors must name the exact field in document order, and the checks that run when promotion is disabled depend on the enabled-gated rules above them. |
| `apply_config_push` | `crates/sito-ha/src/slave/worker/apply.rs` | 288 | Slave apply transaction: verify, persist, apply, ACK or mark degraded. Partial application must not ACK, so the sequence is one function. |
| `handle_master_message` | `crates/sito-ha/src/slave/worker/session.rs` | 383 | Slave bundle/control message state machine: each arm shares the same ACK/rollback bookkeeping, so extracting an arm would duplicate the pending-bundle, watermark and failure-reporting state that must stay consistent across messages. |
| `obtain_or_renew_certificate_for_transports` | `crates/sito-transport/src/acme.rs` | 212 | ACME order/renewal sequence with challenge selection and post-issuance reload; the reload must observe the certificate produced by the order. |
| `start_doh3_listener_with_limits` | `crates/sito-transport/src/doh3.rs` | 537 | DoH3 listener setup and per-connection loop share admission limits; the connection lifecycle spans handshake, request admission, body cap and stream handling. |
| `start_doq_listener` | `crates/sito-transport/src/doq.rs` | 320 | DoQ listener setup and stream admission are one bounded-resource contract; limits are applied before any read. |
| `handle_dot_connection` | `crates/sito-transport/src/dot.rs` | 215 | DoT connection lifecycle: handshake, length-prefixed reads, timeout and shutdown all bound one connection budget. |
