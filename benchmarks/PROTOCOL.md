# Benchmark & Evaluation Protocol

This document defines the exact methodology, corpus provenance, validation gates, and honest scope limitations of the HIVE MIND benchmark suite (`crates/hive-bench`).

## 1. Frozen Corpora & Authorship Disclosure

Two disjoint evaluation corpora are hash-locked in [`benchmarks/MANIFEST.sha256`](./MANIFEST.sha256):

| Corpus | File | Scenarios | Background Distractors | SHA-256 (`MANIFEST.sha256`) | Provenance & Authorship |
|---|---|---:|---:|---|---|
| Primary suite | `benchmarks/corpus/blind_v1.1.1.json` | 120 | 360 unique | `9f610b3a5eaba5b8...` | Project-authored in `v1.1.1` across 6 categories (20 scenarios each). |
| Disjoint holdout | `benchmarks/corpus/holdout_v1.1.2.json` | 60 | 180 unique | `bc128db148807fc7...` | Project-authored in `v1.1.2` across the same 6 categories (10 scenarios each), with zero query overlap and zero document overlap against `blind_v1.1.1.json`. |

### Honest Independence Boundary
- **What is established:** `holdout_v1.1.2.json` is strictly disjoint from `blind_v1.1.1.json`, hash-verified against `MANIFEST.sha256` on every benchmark run, and no retrieval-scoring logic (`local_auction`, `EngramActor::compute_bid`, `HnswIndex`, `LocalHashEmbedder`) has changed since `holdout_v1.1.2.json` was authored (reviewers can inspect the full diff across all retrieval and node surfaces via `git log -p f8d70b8..HEAD -- crates/hive-core/src/{engram,hnsw,embeddings,node}.rs`; commits touching `node.rs` after `f8d70b8` modified egress-audit error propagation rather than `local_auction` scoring).
- **What is NOT claimed:** Both corpora were authored within the project rather than by an external third party. Therefore, `holdout_v1.1.2.json` is described strictly as a **frozen, disjoint, project-authored holdout** — **not** an independently blinded third-party benchmark. Third-party evaluators can plug in any external JSON corpus via:
  ```bash
  ./target/release/hive-bench --corpus /path/to/external_corpus.json --holdout-corpus /path/to/external_holdout.json
  ```

## 2. Five-Arm Information-Parity Ablation Ladder

Every scenario in both corpora is evaluated over the identical active document set using the built-in 64-dim hash embedder and uniform `Deep` SLA across five comparators:

1. **`flat_text_only`**: Cosine similarity on query text only.
2. **`hive_text_only`**: Full HIVE engine with query `tags=[]` and `desired_kind=None`.
3. **`flat_structured`**: Cosine similarity + identical query `tags` and `desired_kind`.
4. **`flat_equal_doc_signals`**: Cosine similarity + identical query `tags`/`kind` **plus** identical document-side `importance`, learned MemRL `q_value`, and `Contradicts` penalty (isolating architecture/graph/spreading-activation lift from input signal richness).
5. **`hive_structured`**: Full HIVE engine (hybrid lexical + relevance-gated MemRL + 2-hop spreading activation + stigmergy).

Paired differences (`HIVE - Comparator`) are computed per scenario with **1,000-resample deterministic bootstrap 95% confidence intervals** (`ChaCha8Rng`).

### Category Concentration & Recall@1 Honesty
- On `holdout_v1.1.2.json`, the `multihop_causal` category (10 of 60 scenarios) accounts for roughly **70% of the overall MRR@5 improvement** of `hive_structured` over `flat_equal_doc_signals`, while the paired 95% bootstrap CI on overall `Recall@1` includes zero.
- Accordingly, the evidence supports **improved associative and multi-hop retrieval on the evaluated corpus** — not universal retrieval superiority or statistically significant first-rank (`Recall@1`) superiority across arbitrary workloads.

## 3. Scale & End-to-End HTTP Qualification

- **Native scale suite:** Evaluates `N = 1,000`, `10,000`, `50,000`, and `100,000` memories (`200` timed queries after `25` warmup queries) plus **75 separate accuracy probes** (`25` exact-ID needles + `50` zero-sigil pure semantic paraphrases).
- **Live End-to-End HTTP suite (`e2e_http`):** Persists `N` memories into SQLite, boots the release `hived` binary in `local_only` mode, verifies exact `/health` identity (`ok: true`, `service: "hived"`, `version == crate_version`), independently reads `total_engrams` from `GET /v1/status` (asserting `persisted_engrams >= requested N`), runs `200` measured HTTP `POST /v1/recall` calls after `25` warmups, measures all `75` accuracy probes over HTTP, and confirms `0 B` outbound egress via `GET /v1/audit/egress`.
- **Release vs CI Workload Scope (Distinction Explicitly Disclosed):**
  - PR CI (`.github/workflows/ci.yml`) runs `100,000` native scale + `10,000` E2E HTTP (`--min-e2e-n 10000`) for fast PR turnaround on shared `ubuntu-latest` runners, validated by `scripts/validate-evidence.py --min-e2e-n 10000 --expected-queries 200` alongside `scripts/test-evidence-validator.py` (`64` fixture checks [`1` valid + `63` malformed] plus `56` generated boundary, producer-cap, isolated-domain, and randomized serial-timing invariant checks) and `scripts/verify-checkpoint.py` (including verbatim `README.md` reconciliation whenever the current release evidence file is checked in). **Green PR CI does not independently re-run the `100,000`-memory E2E HTTP test on GitHub runners.**
  - Checked-in release evidence artifacts (`benchmarks/evidence-vX.Y.Z.json`) are generated on reference hardware via `--scale-max 100000 --e2e-n 100000 --min-e2e-n 100000 --check-thresholds --release-gate` and validated as a blocking gate in `.github/workflows/release.yml` by:
    1. `scripts/test-evidence-validator.py` (`64` fixture checks [`1` valid + `63` malformed] + `56` generated boundary, producer-cap, isolated-domain, and randomized serial-timing property checks),
    2. `scripts/validate-evidence.py --min-e2e-n 100000 --expected-queries 200`, which enforces the defined evidence checks: exact release/daemon version and producer-representable bounded integer domains (rejecting `2**64`, `10**303`, `10**305`, `10**400` and booleans as integers before any float conversion, enforcing `--expected-queries 200` for the frozen publication protocol), overflow-safe `to_finite_float` conversions (converting oversized numeric inputs into controlled validation errors rather than uncaught `OverflowError`), prescribed scale ladder (`[1000, 10000, 50000, 100000]`) with non-decreasing `reconfigs` and bounded `ingest_rate_per_sec` / `startup_ms`, exact ordered latencies (`0 < p50 <= p95 <= p99 <= max` with zero additive order slack), finite benchmark producer QPS cap (`<= 1_000_000 * N` verified finite prior to comparison, matching `.max(1e-6)` elapsed seconds), finite overflow-free intermediate arithmetic, purely relative-tolerance serial order-statistic elapsed-time polytope bounds (`max_ms <= 1.001 * T_total`, `S_min <= 1.001 * T_total`, `T_total <= S_max * 1.25`, plus equivalent overflow-free relative-tolerance server-internal quantile checks), discrete binary probe quantization, on-disk SHA-256-verified corpus reconciliation (exact unique 6 categories, exact per-category, distractor, and total scenario counts, all 5 comparison arms per category), single-target retrieval inequalities (`R@1`, `R@5`, `MRR@5`, `NDCG@5` bounds + rank-2..5 discount gap + discrete quantization), scenario-weighted aggregate recomputation across all 40 metrics (`<= 1e-6`), all 7 mandatory bootstrap lift/ablation intervals with arm-difference mean equality, required privacy (`0 < mean_dp_perturbation_l2 <= 2.0`, no missing-as-zero) + Byzantine FL (`margins in [-1, 1]`) + Digital Immune audit sections, and exact canonical `(passed, observed, threshold)` triple equality across all `22/22` thresholds,
    3. `scripts/check-readme-reconciliation.py`, which recomputes every headline metric, scale/E2E row, 5-arm ablation row, confidence interval, multihop/non-multihop lift, and controlled privacy/FL/immune figure directly from `benchmarks/evidence-vX.Y.Z.json` and verifies unique verbatim presence in `README.md`, and
    4. `scripts/verify-checkpoint.py <VER>` (verifying disk corpus hashes, running the shared 63-mutation catalogue plus 56 generated boundary/timing property checks directly against the real release evidence bundle, and enforcing `README.md` reconciliation before publishing).
  - Reference hardware numbers (`macos/aarch64`, 18 logical CPUs) are single-machine loopback measurements and must not be extrapolated directly to virtualized or distributed multi-host deployments without re-benchmarking on target hardware.
