# sito 2.0.1 — release notes

**Published 2026-12-04.** The
[`v2.0.1` GitHub release](https://github.com/kubaeror/sito-dns/releases/tag/v2.0.1)
is public and the repository latest, published `2026-12-04T10:50:10Z` (not a
draft, not a prerelease). The annotated tag `v2.0.1` peels to
`7872ccc6f9945cfc3327665a332cdffe6f51c84b` (`7872ccc`); `main` is
`198b50ef27655e063931c7042161e98f06f0d370` (the merge of PR #36), and the
workspace version is `2.0.1`.

2.0.1 is a packaging, runtime-base and release-metadata patch on top of 2.0.0.
There are **no resolver, API, configuration, database or HA behavior changes**;
the runtime source is unchanged at `c4833dc`. 2.0.0 remains the previous
release.

## What changed

### Compose image pins

The shipped `docker-compose.yml` and `docker-compose.ha.yml` still pinned the
1.9.5 image. All image references now use
`ghcr.io/kubaeror/sito-dns:2.0.1`: the single-node service, the HA master and
slave services, and the commented optional second slave. A checked-out 2.0 tree
therefore deploys the 2.0 line without a manual tag edit. Pin the published
2.0.1 digest
`sha256:7302d60e5530c0f5d72b1aade7ffe13e45eafe1e573a4c75b924f6f35fb3f9af`
for reproducible deploys.

### Release metadata

The workspace version and every internal `[workspace.dependencies]` path
version are 2.0.1. `Cargo.lock` and the OpenAPI `info.version` snapshot are
refreshed. The Compose and installation documentation identify 2.0.1 as the
current patch and 2.0.0 as the previous release.

### Runtime base

The 2.0.1 tree includes the two release-engineering fixes made during the 2.0.0
release and the base change required by the 2.0.1 image scan:

- The 2.0.1 runtime image is based on digest-pinned `debian:13.8-slim`
  (`sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`)
  with `apt-get update && apt-get upgrade`, installing current security
  upgrades (`libssl3t64` 3.5.10-1~deb13u1 and the fixed `libzstd1`) instead of
  the pinned distroless `cc-debian13` base that still carried OpenSSL 3.5.9.
  This is a security-driven base change; the image remains nonroot (uid/gid
  65532) with the same entrypoint, healthcheck, ports and `/var/lib/sito`
  volume, but it is larger than the 2.0.0 distroless image and includes a shell.
- The artifact-E2E runtime pin follows the same Debian base, so the archived
  binaries are verified on the image that ships.
- QEMU was added to the release and container builds for the ARM runtime-base
  upgrade.

The base change does not alter resolver, API, configuration, database or HA
behavior.

## Published evidence

| Evidence | Record |
|---|---|
| Tagged release workflow (H10) | **SUCCESS — [run 47318101852](https://github.com/kubaeror/sito-dns/actions/runs/47318101852)**: verify tag/release gate, three builds, SBOM/stage, artifact E2E, multi-arch image build/scan/sign/SBOM/attestation/live smoke, publish |
| Hosted root-gated HA (E5) | **SUCCESS — [run 47320021140](https://github.com/kubaeror/sito-dns/actions/runs/47320021140)** on `7872ccc` |
| Image | `ghcr.io/kubaeror/sito-dns@sha256:7302d60e5530c0f5d72b1aade7ffe13e45eafe1e573a4c75b924f6f35fb3f9af`; the version (`2.0.1`), minor (`2.0`) and `latest` tags all resolve to it. `2.0.0` remains `sha256:7521210792591b7582f3700496a18c73e1c345854f7062f5e28b2e89bad75ccb`; `1.9.5` remains `sha256:440e881c2d0bc8c814ad4a0210501bd9e7e361a08a9483326c38ca11cb5bf77e` |
| Platforms and attestations | `linux/amd64`, `linux/arm64`, `linux/arm/v7` plus attestation manifests |
| Scan | Trivy 0.67.0 with `--severity HIGH,CRITICAL --ignore-unfixed`: **0 HIGH/CRITICAL on all three platforms** |
| Signature, provenance and SBOM | Cosign keyless signature verified; SLSA provenance and SPDX SBOM attestations present |
| Live smoke | Image runs `sito 2.0.1`; `config.toml` valid; DNS `smoke.test` answered; `/api/v2/status` returned a real-auth 401; `/api/v1/status` 404; fresh stats schema v2; healthcheck healthy |
| Release assets | Uploaded `2026-12-04T10:46Z`: three signed archives (`.sig`/`.pem`/`.sha256`), `SHA256SUMS` and `sito.spdx.json` |
| GitHub release pointer | `v2.0.1` is not a draft, not a prerelease, and is the repository latest |

The Compose files on `main` pin `ghcr.io/kubaeror/sito-dns:2.0.1` in both
`docker-compose.yml` and `docker-compose.ha.yml` (including the commented
optional second slave).

### Release incident: the first H10 attempt was not clean

The first H10 attempt,
[run 47304618259](https://github.com/kubaeror/sito-dns/actions/runs/47304618259),
on tag `v2.0.1` at `c9910a6` failed at
"Scan the published image for vulnerabilities". Trivy's refreshed database
marked the distroless `cc-debian13` base's `libssl3t64` 3.5.9 HIGH findings as
fixed (`3.5.10-1~deb13u1`), and the distroless tag had no newer digest. The
image push step had already published the version (`2.0.1`), minor (`2.0`) and
`latest` tags to
`sha256:dde46638d0a79c953d3c6ac1ae9bd380c4901f4d2f2bdf31e782879736ada58b`
before the scan, so all three pointed at that vulnerable image until the
successful rerun; the GitHub release stayed a draft. PR #36
([#36](https://github.com/kubaeror/sito-dns/pull/36)) fixed the base,
artifact-E2E pin, QEMU setup, docs and a stale release-workflow check, and was
merged as `198b50e`. The tag was force-moved to `7872ccc`; the H10 rerun
succeeded and repointed all three tags to `sha256:7302d60e...`.

## Verification and residuals

- H2 remains the **2026-12-03 release-owner waiver, not green**. No continuous
  soak is claimed; the waiver is unchanged from 2.0.0. H1/H2 were not rerun for
  2.0.1 because the runtime source is unchanged.
- H4 remains **PASS WITH RESIDUALS**, unchanged from 2.0.0.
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
