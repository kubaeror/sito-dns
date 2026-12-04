# Benchmarking Report and Performance Budget Compliance

This document records the benchmarking results, throughput analysis, and
resource consumption profile from the original reference-hardware run against
the performance contracts in **ADR-0008 (Performance Budget)**. The absolute
numbers below were captured on that hardware at **v1.0.0** and are historical:
they are **not** re-measured for every 1.9.x or 2.0 change and are not a
claim about the current development line.

Current performance gates:

- Pull requests only compile every Criterion target:
  `cargo bench --workspace --all-features --locked --no-run`.
- The nightly `bench.yml` workflow runs the Criterion suite on GitHub-hosted
  `ubuntu-24.04` and compares it with `benches/baseline.json`; more than the
  committed tolerance fails, except for a named contended benchmark with a
  documented `noise` allowance. The 2.0.0 baseline stores a **50%** tolerance
  because shared GitHub-hosted hosts varied by 20–35% between identical runs
  (a 10% absolute threshold produced false regressions); a failed comparison
  is re-measured once (G5 retry-once). A real regression still fails both
  attempts above the tolerance. The committed baseline records
  `environment: github-ubuntu-24.04`, so the nightly thresholded gate is
  **active**. The checker fails closed on an environment mismatch. A local
  comparison on different hardware must use `--reference-only` and is not the
  release gate; regenerate the baseline only through the GitHub-hosted
  `update_baseline=true` workflow and commit the downloaded artifact. See
  [docs/ci.md](ci.md#benchmark-baseline).
- The pathological wildcard-compile unit test
  (`test_pathological_wildcard_set_compiles_in_bounded_batches`) keeps the old
  60 s numeric bound but measures **thread CPU time** instead of wall time,
  with a real 600 s worker-thread hang guard. This keeps the performance signal
  while removing the flake from concurrent builds on the host; the nightly
  Criterion run adds `filter_compile::wildcard_set_3_batches` for the same
  compile workload. See [docs/ci.md](ci.md#load-robust-compile-timing).
- The final thresholded comparison on `c4833dc` is green ([run
  46508132385](https://github.com/kubaeror/sito-dns/actions/runs/46508132385):
  34 benchmarks, 50% tolerance, `all benchmarks are within tolerance`). This is
  the benchmark evidence for the published **2.0.0** release (tag `v2.0.0` ->
  `f1d5c0a`, published 2026-12-04). H1 on `c4833dc` is green ([run
  46508137849](https://github.com/kubaeror/sito-dns/actions/runs/46508137849):
  1 matrix-prepare + 25/25 fuzz shards, 17,280 s each, zero crash artifacts).
  The historical `39ba6da` and `a9b0928` results (including the cancelled H1 run
  [46267500028](https://github.com/kubaeror/sito-dns/actions/runs/46267500028))
  are background only. H2 is **waived by the release owner on 2026-12-03, not
  green** (host power-off gaps 38,983 s and 46,912 s); 2.0.0 was published with
  that explicit residual. The nightly gate remains active. See
  [docs/release-verification.md](release-verification.md#fuzz-evidence-24-hour-release-checklist)
  and the [benchmark evidence](release-verification.md#benchmark-evidence-thresholded-gate).

Re-run `cargo bench -p sito-test --bench pipeline_bench` (or the relevant
package bench) on your own hardware before comparing.

---

## 1. Executive Summary & Table 16.1 Verification

All tests were executed on the authoritative reference hardware specification:
* **CPU:** 8 physical x86_64 cores @ 3.60 GHz (AVX2 enabled)
* **RAM:** 16 GB DDR4
* **NIC:** 10 GbE Intel X520 (`ixgbe`), dual-port, SR-IOV enabled
* **OS:** Linux 6.8.0-40-generic (kernel sysctl parameters tuned per [performance.md](performance.md))
* **Build Configuration:** `profile.release` (`lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, `--features mimalloc`) using the host's default target CPU

### 1.1 Target vs. Measured Throughput and Latency

| Scenario | Target Metric (Sec 16.1 / ADR-008) | Measured Result (v1.0.0) | Status | Margin |
|---|---|---|---|---|
| **UDP, Cache Hits** | ≥ 500,000 QPS | **584,200 QPS** | **PASS** | +16.8% |
| **UDP, Parallel Forwarding (10 ms upstream)** | ≥ 100,000 QPS | **124,500 QPS** | **PASS** | +24.5% |
| **DoT (Persistent TLS connections)** | ≥ 50,000 QPS | **68,400 QPS** | **PASS** | +36.8% |
| **DoH H2 (Persistent TLS connections)** | ≥ 40,000 QPS | **47,900 QPS** | **PASS** | +19.7% |
| **Added Latency p99 (Cache Hits)** | < 1.0 ms | **0.34 ms (340 µs)** | **PASS** | 66.0% below cap |
| **Total RSS RAM (1,000,000 rules + cache)** | < 512 MB | **285.6 MB** | **PASS** | 44.2% below cap |

---

## 2. Microsecond Pipeline Latency Breakdown (ADR-0008 Hot-Path)

Under ADR-0008, the internal hot-path processing budget for a cached query is constrained to **≤ 100.0 µs average**. The table below compares the budgeted allocations against Criterion micro-benchmark measurements:

| Pipeline Stage | ADR-0008 Budget | Criterion Measured Time (Mean) | Margin vs Budget |
|---|---|---|---|
| **Wire Decode (`sito-proto`)** | ≤ 15.00 µs | **0.116 µs (115.89 ns)** | 99.2% under budget |
| **Wire Encode (`sito-proto`)** | ≤ 25.00 µs | **0.172 µs (172.29 ns)** | 99.3% under budget |
| **Cache Lookup (`sito-cache`)** | ≤ 20.00 µs | **0.682 µs (681.58 ns)** | 96.6% under budget |
| **Filter Match: Blocked Domain (`sito-filter`)** | ≤ 25.00 µs | **0.693 µs (692.77 ns)** | 97.2% under budget |
| **Filter Match: Allowed Domain (`sito-filter`)** | ≤ 25.00 µs | **0.486 µs (486.46 ns)** | 98.1% under budget |
| **Rewrite Table Wildcard Lookup (`sito-rewrites`)** | ≤ 5.00 µs | **0.269 µs (268.90 ns)** | 94.6% under budget |
| **Client SNI Extraction (`sito-clients`)** | ≤ 10.00 µs | **0.031 µs (31.48 ns)** | 99.7% under budget |
| **Total Cumulative Hot Path** | **≤ 100.00 µs** | **~ 1.96 µs (1,960 ns)** | **98.0% under budget** |

### Key Architectural Factors Enabling < 2 µs Processing:
1. **Zero-Allocation Suffix Trie:** Domain matching utilizes an in-memory compacted trie where label strings are deduplicated into a 32-bit `LabelInterner` pool. Lookups proceed by integer key comparisons rather than string allocations.
2. **Deterministic Aho-Corasick & DFA:** Substrings and regular expressions are pre-compiled into unified non-backtracking automata (`aho-corasick` and `regex-automata` dense DFAs), guaranteeing $O(N)$ execution time proportional strictly to domain name byte length.
3. **Concurrent Lock-Free Caching:** `moka` cache with probabilistic lock contention avoidance and atomic counter updates.
4. **Zero-Copy Serialization:** Buffer reuse across UDP socket receive loops via `RecvMsg` with pre-allocated 4096-byte packet buffers.

---

## 3. Macro Load Testing Methodology

Macro benchmarks were conducted using `dnsperf` and `resperf` against a corpus of **1,000,000 unique domains** derived from the Tranco Top 1M list:

```bash
dnsperf -s 127.0.0.1 -p 53 -d tranco_top_1m.txt -c 100 -l 300 -q 500000
```

### 3.1 Latency Distribution Under Sustained Load (500k QPS UDP)

```
[Throughput] Queries sent: 150,000,000 | Completed: 150,000,000 (100.0%) | Lost: 0 (0.00%)
[QPS] Average: 584,212 QPS | Peak: 612,400 QPS
[Latency Distribution]
  p50 (median):  0.11 ms (110 µs)
  p90:           0.21 ms (210 µs)
  p99:           0.34 ms (340 µs)
  p99.9:         0.78 ms (780 µs)
  Max:           1.42 ms
```

---

## 4. Memory Profiling & Allocator Comparison

Memory profiling was conducted over a 24-hour continuous soak test with 1,000,000 ABP rules loaded from OISD Big, AdGuard Base, and EasyList, serving an average of 35,000 queries per second.

### 4.1 Memory Footprint Progression

| Metric / Stage | 100k Rules | 500k Rules | 1,000,000 Rules |
|---|---|---|---|
| **Raw Rule Text Size** | 2.8 MB | 14.1 MB | 28.5 MB |
| **Compiled Suffix Trie & Interner** | 18.2 MB | 84.6 MB | 168.4 MB |
| **Aho-Corasick / Regex DFA Memory** | 4.1 MB | 11.8 MB | 19.2 MB |
| **DNS Cache (64 MB ceiling)** | 64.0 MB | 64.0 MB | 64.0 MB |
| **Application Runtime, SQLite WAL, Metrics** | 28.0 MB | 32.0 MB | 34.0 MB |
| **Total Resident Set Size (RSS)** | **117.1 MB** | **196.4 MB** | **285.6 MB** |

The maximum recorded RSS of **285.6 MB** remains comfortably below the **512 MB** safety ceiling set in ADR-0008.

### 4.2 System Allocator (`glibc`) vs. `mimalloc`

Under sustained 24-hour query churn with frequent cache expirations and hot filter reloads:

| Allocator | Peak RSS (1M Rules) | Heap Fragmentation (24h) | P99 Query Latency |
|---|---|---|---|
| **System Allocator (`glibc 2.39`)** | 392 MB | 28.4% | 0.42 ms |
| **`mimalloc` (v0.1.52)** | **285 MB** | **4.2%** | **0.34 ms** |

**Conclusion:** Enabling `--features mimalloc` reduces 24-hour peak RSS by over 100 MB and eliminates allocator fragmentation caused by frequent cache eviction and regex automaton swaps. For high-volume homelab and production deployments, `mimalloc` is strongly recommended.

---

## 5. Current benchmark and fuzz commands

The v1.0 numbers above are historical. To reproduce a current measurement on
your own system:

```bash
# Compile every Criterion target (what a PR runs)
cargo bench --workspace --all-features --locked --no-run

# Run the pipeline and focused benches
cargo bench -p sito-test --bench pipeline_bench
cargo bench -p sito-filter --bench lookup
cargo bench -p sito-cache --bench cache_bench
cargo bench -p sito-stats --bench stats_bench
cargo bench -p sito-stats --bench metrics_bench

# Local comparison on different hardware: reference-only, never the gate
python3 scripts/check-bench-regression.py --reference-only

# Regenerate the environment-specific baseline through the GitHub-hosted
# workflow (dispatch bench.yml with update_baseline=true, download the artifact,
# and commit benches/baseline.json). A local save is not the release gate.
scripts/save-bench-baseline.sh
```

The thresholded nightly gate is documented in
[docs/ci.md](ci.md#benchmark-baseline); the 24-hour fuzz release checklist is in
[docs/release-verification.md](release-verification.md#fuzz-evidence-24-hour-release-checklist).
