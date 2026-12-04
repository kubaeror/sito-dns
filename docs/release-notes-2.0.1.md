# sito 2.0.1 — release notes

Target release: **2.0.1** (patch). This is a packaging and release-metadata
patch on top of 2.0.0. There are **no resolver, API, configuration, database or
HA behavior changes**; the runtime source is unchanged at `c4833dc`. 2.0.0
remains the previous release.

## What changed

### Compose image pins

The shipped `docker-compose.yml` and `docker-compose.ha.yml` still pinned the
1.9.5 image. All image references now use
`ghcr.io/kubaeror/sito-dns:2.0.1`: the single-node service, the HA master and
slave services, and the commented optional second slave. A checked-out 2.0 tree
therefore deploys the 2.0 line without a manual tag edit. Pin the published
2.0.1 digest for reproducible deploys; it is recorded after the 2.0.1 H10 run.

### Release metadata

The workspace version and every internal `[workspace.dependencies]` path
version are 2.0.1. `Cargo.lock` and the OpenAPI `info.version` snapshot are
refreshed. The Compose and installation documentation now identify 2.0.1 as the
current patch and 2.0.0 as the previous release.

### Carried release-tree fixes

The 2.0.1 tree includes the two release-engineering fixes made during the 2.0.0
release:

- `9bc224f` refreshed the digest-pinned distroless `cc-debian13` base for
  `libzstd1` CVE-2026-124851 (base digest `29ee7076...`).
- `f1d5c0a` aligned the artifact-E2E runtime pin with `Dockerfile.release`.

Neither changes runtime behavior. The 2.0.1 image will be rebuilt from this
tree, so the patch image will carry the refreshed base and the aligned release
tooling.

## Verification and residuals

- H2 remains the **2026-12-03 release-owner waiver, not green**. No continuous
  soak is claimed; the waiver is unchanged from 2.0.0.
- H4 remains **PASS WITH RESIDUALS**, unchanged from 2.0.0.
- The 2.0.1 image digest, vulnerability scan, signature/attestation and SBOM
  evidence are **to be recorded by the 2.0.1 H10 run**. This document is not
  publication evidence.
- 2.0.0 evidence is unchanged: tag `v2.0.0` -> `f1d5c0a`, runtime source
  `c4833dc`, published image `sha256:752121...`. It remains recorded in
  [release verification](release-verification.md#published-200-release-2026-12-04).

## Upgrade notes

- No action is required. Configuration, databases, sessions, HA state and API
  contracts are unchanged from 2.0.0.
- Operators on 2.0.0 may upgrade to 2.0.1 to use the corrected Compose pins and
  the rebuilt image; runtime behavior is identical.
- To build from source, use the `v2.0.1` tree with the same feature set as
  2.0.0: `cargo build --release --locked -p sito --features "embed-ui,ha,mimalloc"`.
