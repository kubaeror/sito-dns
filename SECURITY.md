# Security Policy

The `sito` security team takes vulnerabilities in network services seriously. Because `sito` operates directly on network query paths and handles sensitive DNS traffic, security, memory integrity, and prompt vulnerability resolution are paramount.

---

## 1. Supported Versions

We release security patches and vulnerability fixes for the **current minor release** and the **preceding minor release**:

| Release Line | Supported Status | Notes |
|---|---|---|
| `2.0.x` (2.0.1 current patch; 2.0.0 previous) | :white_check_mark: Supported | Current patch: **2.0.1**, published 2026-12-04 (repository latest) with H10 run 47318101852 and hosted E5 run 47320021140 SUCCESS. It changes Compose pins, release metadata and the runtime base only; no resolver/API/config/DB/HA behavior changes, runtime source `c4833dc` unchanged. Image `sha256:7302d60e5530c0f5d72b1aade7ffe13e45eafe1e573a4c75b924f6f35fb3f9af` for `linux/amd64`, `linux/arm64` and `linux/arm/v7`; the version (`2.0.1`), minor (`2.0`) and `latest` tags all resolve to it, and it is built on digest-pinned `debian:13.8-slim`. The first H10 attempt failed the distroless `libssl3t64` scan after a pre-scan tag push; PR #36 fixed the base and the rerun passed. Previous release: **2.0.0**, published 2026-12-04, tag `v2.0.0` -> `f1d5c0a`, image `sha256:7521210792591b7582f3700496a18c73e1c345854f7062f5e28b2e89bad75ccb` for `linux/amd64`, `linux/arm64` and `linux/arm/v7`. H10 run 47247375431 and hosted E5 run 47248855337 are SUCCESS; the first H10 attempt failed on `libzstd1` CVE-2026-124851 and was fixed by `9bc224f`/`f1d5c0a`. The historical Phase 3 review at `39ba6da` and the pre-hardening H4 update at `a9b0928` are superseded by the H4 delta on `c4833dc` (**PASS WITH RESIDUALS**; R-24/R-25 closed, R-26/R-27/R-28 accepted/2.1). **H2 is waived by the release owner on 2026-12-03, not green**: the attempted run had a 3.002-day span but host power-offs caused 38,983 s and 46,912 s gaps and 2 bad rows; no continuous soak is claimed. Security reports are triaged against this line. |
| `1.9.x` (1.9.5) | :white_check_mark: Supported | Previous minor line; security fixes and critical backports. `1.9.5` remains `sha256:440e881c2d0bc8c814ad4a0210501bd9e7e361a08a9483326c38ca11cb5bf77e`. |
| `1.8.x` | :x: Unsupported | Older than the preceding minor line; upgrade recommended |
| Older releases | :x: Unsupported | Upgrade recommended |

Patch releases within a supported stable line are published from the matching
release branch and tagged `vX.Y.Z`; see [CHANGELOG.md](CHANGELOG.md) for the
current release. The 2.0 line uses config v2 and is a deliberate breaking
change; see [docs/2.0-migration.md](docs/2.0-migration.md). The current threat
model, control summary and Phase 3 review are in
[docs/security-audit.md](docs/security-audit.md) and
[docs/phase3-security-review.md](docs/phase3-security-review.md).

---

## 2. Reporting a Vulnerability

**Please DO NOT report security vulnerabilities via public GitHub issues, discussions, or social media channels.**

To report a vulnerability:
1. **GitHub Private Security Advisory (Preferred):** Open a draft advisory through the repository's [Security Advisories tab](https://github.com/kubaeror/sito-dns/security/advisories/new).
2. **Email (Alternative):** Contact the maintainer listed on the GitHub profile for the repository with detailed disclosure and reproduction steps. Public issues are not an acceptable channel for vulnerability reports.

### Report Contents
To assist in rapid triage, please include:
- A descriptive summary of the vulnerability and attack vector.
- Affected component(s) (e.g. `sito-proto`, `sito-transport`, `sito-filter`, `sito-api`).
- Proof-of-concept (PoC) code, packet captures (`.pcap`), or step-by-step reproduction instructions.
- Potential impact (e.g. denial of service, memory exhaustion, filter bypass, authorization bypass).
- Any proposed remediation or patch if available.

---

## 3. Response SLA and Disclosure Process

We commit to the following Service Level Agreement (SLA) for confirmed reports:

- **Initial Response / Acknowledgment:** Within **72 hours** of receipt.
- **Triage & Severity Assessment:** Within **5 business days**, including CVSS score assignment.
- **Fix & Patch Development:** High/Critical severity issues are prioritized for rapid resolution and backporting.
- **Coordinated Disclosure:** We adhere to responsible coordinated disclosure. Public advisories and releases will be coordinated with the reporter, allowing a reasonable embargo period (typically 30–90 days depending on complexity) for downstream users to update.

---

## 4. Security Philosophy and Hardening

`sito` is engineered from the ground up for resilience against network-borne attacks:
- **Memory Safety:** Implemented in pure Rust with strict compile-time checks, eliminating memory corruption risks (buffer overflows, use-after-free).
- **ReDoS Prevention:** Rule parsing DFA engines (`regex-automata`) are guaranteed linear-time and non-backtracking.
- **Backpressure Protection:** Unbounded queues and channel buffers are strictly prohibited on the DNS query hot path to protect against DoS-induced resource exhaustion.
- **Dependency Audits:** Automated `cargo-deny` checks run on **every pull request** (including docs-only changes), on `main`, and in the weekly quality workflow, so a new advisory is caught even when the dependency set is unchanged. Two unmaintained-crate advisories are reviewed and suppressed in `deny.toml`: `RUSTSEC-2026-0374` (`basic-toml`, build-time via `askama_derive`) and `RUSTSEC-2026-0543` (`chrono`, reachable in production; no safe upgrade yet). Impact, reachability and the 2027-01-31 review date are recorded in [docs/phase3-security-review.md](docs/phase3-security-review.md#11-denytoml-suppression-review).
- **Fuzzing:** The 2.0 branch has a five-target cargo-fuzz workspace. Pull requests build the targets. Before Phase 3 the scheduled workflow produced an invalid job matrix and did not run; the Phase 3 workflow builds a valid target × shard matrix in a `prepare` job, and the nightly smoke runs 600 s per target with corpus, dictionary and a 10 s per-input timeout. The final H1 campaign on `c4833dc` is **green** ([run 46508137849](https://github.com/kubaeror/sito-dns/actions/runs/46508137849): 1 matrix-prepare + 25/25 fuzz shards, 17,280 s each, zero crash artifacts). The historical `39ba6da` run ([45922217501](https://github.com/kubaeror/sito-dns/actions/runs/45922217501)) and the cancelled run on `a9b0928` ([46267500028](https://github.com/kubaeror/sito-dns/actions/runs/46267500028): 25 shards cancelled, 1 setup success, 0 failures) are background only. Fuzzing is not a pull-request execution gate. See [docs/ci.md](docs/ci.md#fuzzing-is-nightlyrelease-not-a-pr-gate) and [fuzz/README.md](fuzz/README.md).
- **Benchmarks:** The nightly `bench.yml` comparison is **active**. It runs on GitHub-hosted `ubuntu-24.04`, compares against the committed `benches/baseline.json` (`environment: github-ubuntu-24.04`), and fails above the committed tolerance — the 2.0.0 baseline stores **50%** with one documented `+100%` noise entry (the default is 10%). A local comparison on different hardware must use `--reference-only` and is not the release gate; regenerate the baseline only through the GitHub-hosted `update_baseline=true` workflow. The final comparison on `c4833dc` is green ([run 46508132385](https://github.com/kubaeror/sito-dns/actions/runs/46508132385)); the pre-hardening `a9b0928` comparison is historical. See [docs/ci.md](docs/ci.md#benchmark-baseline).
- **Health endpoint:** `/health` is an intentionally generic `200 {"status":"ok"}`/`503 {"status":"unavailable"}` probe. It exposes no setup state, component names, reasons, paths or configuration values; authenticated detail is on `/api/v2/status` and `/api/v2/ha/status`. ACME/TLS readiness distinguishes a current certificate with a failed renewal (degraded), an expiring certificate (degraded) and an expired/unparseable certificate (not ready). See [docs/runbook-ha.md](docs/runbook-ha.md#health-and-status-endpoint-semantics-wp-17).
