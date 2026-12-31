# HIVE MIND — External Industry Benchmark Suite (`benchmarks/external/`)

Reproducible, live-HTTP evaluation harness running against `target/release/hived` with the exact local neural stack (`onnx:all-minilm-l6-v2`, 384-dim) and comparing:

1. **`hive_blood_ffi`** — HIVE MIND Cortex Turbo + Blood Native C-ABI Staticlib (`blood_ffi`, ARM64 NEON SDOT)
2. **`hive_rust_fallback`** — HIVE MIND Cortex Turbo with `HIVE_NO_BLOOD_FFI=1` / `--no-blood-ffi` and `prefer_blood=false` (pure Rust scoring)
3. **`bm25_lexical_baseline`** — SQLite FTS5 BM25+ lexical-only baseline (`weights.bm25 = 1.0`, all other signals `0.0`)

## Provenance & Honest Labeling Rules

Every executed section in [`sota-external-results.json`](./sota-external-results.json) carries an explicit `provenance.dataset_origin` tag:

| Suite | `dataset_origin` | Source / Scope | What Is Measured |
| --- | --- | --- | --- |
| **LoCoMo** | `official_public_subset` | Official `snap-research/locomo` (`locomo10.json`, SHA-256 `79fa87e9...`), conversation `conv-26` (419 turns, 93 stratified QA pairs across all 5 categories) | Deterministic ground-truth evidence turn retrieval (`R@1/5/10`, `MRR@10`, `NDCG@10`), answer containment / Cat-5 adversarial safety, HTTP `p50/p95/p99` |
| **LongMemEval** | `official_public_subset` | Official `xiaowu0162/longmemeval-cleaned` (`longmemeval_oracle.json`, SHA-256 `821a2034...`), 35 stratified tasks across all 6 question types + 5 `_abs` abstention tasks (434 turns in unified cross-session haystack) | Deterministic cross-session answer-turn retrieval (`R@1/5/10`, `MRR@10`), answer containment@5, abstention top-1 score margin, HTTP `p50/p95/p99` |
| **BEAM-Style** | `protocol_faithful_synthetic` | 12 multi-session evolving-fact timelines + 6 distractors (`POST /v1/ingest/conversation` + `as_of` time-travel) | Supersession detection rate, current-truth `R@1`, stale-leak rate, historical `as_of` `R@1/R@3`, HTTP `p50/p95/p99` |
| **BEIR/STATE-Bench-Style** | `protocol_faithful_synthetic` | 48 multi-domain facts + Core Memory (`operating_rules`) + 6 Preflight assets across 4 token budgets (`256`–`2048`) and 18 Preflight safety scenarios | Exact `tiktoken_cl100k_base` budget compliance, token reduction vs naive stuffing, key-fact retention, duplicate-trap & negation-approval block rates, false-positive rate |

> **Offline mode:** Passing `--offline` falls back to clearly labeled `protocol_faithful_synthetic` mirrors for LoCoMo and LongMemEval; synthetic scores are **never** labeled as official leaderboard results.

## Executed Live Results Summary (`sota-external-results.json`, `darwin/arm64`)

### 1. Official LoCoMo-10 Subset (`conv-26`, 419 turns, 93 QA pairs across 5 categories)

| Arm | Engine | Evid. R@1 | Evid. R@5 | Evid. R@10 | MRR@10 | NDCG@10 | HTTP p50 (ms) | HTTP p95 (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`hive_blood_ffi`** | `blood_ffi` | **31.18%** | **62.37%** | **70.97%** | **0.4441** | **0.4679** | 9.25 | **11.17** |
| `hive_rust_fallback` | `rust` | 31.18% | 61.29% | 70.97% | 0.4437 | 0.4677 | 9.58 | 14.09 |
| `bm25_lexical_baseline` | `rust` (FTS5) | 30.11% | 49.46% | 64.52% | 0.3945 | 0.4197 | 0.68 | 1.05 |

*Note:* HTTP latencies include per-query local `onnx:all-minilm-l6-v2` neural embedding (~8–10 ms) + HTTP/JSON round-trip; `bm25_lexical_baseline` skips neural query embedding (`vector = 0.0`). On pure hybrid scoring without ONNX embedding, see `benchmarks/cortex-head-to-head.json` (`0.223 ms` p50 `blood_ffi` vs `0.614 ms` Rust).

### 2. Official LongMemEval-Cleaned Subset (35 tasks across all 6 types + 5 abstention, 434 unified turns)

| Arm | Engine | Turn R@1 | Turn R@5 | Turn R@10 | MRR@10 | Ans. Cont.@5 | Abs. Margin | HTTP p50 (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`hive_blood_ffi`** | `blood_ffi` | **63.33%** | **80.00%** | **90.00%** | **0.7231** | **73.33%** | **+0.0476** | 11.48 |
| `hive_rust_fallback` | `rust` | 63.33% | 80.00% | 90.00% | 0.7231 | 73.33% | +0.0476 | 10.88 |
| `bm25_lexical_baseline` | `rust` (FTS5) | 53.33% | 80.00% | 80.00% | 0.6583 | 66.67% | +0.0267 | 0.71 |

### 3. BEAM-Style Bi-Temporal Updating Facts (`protocol_faithful_synthetic`, 12 timelines)

| Arm | Supersession Rate | Current Truth R@1 | Stale Leak R@1 | Historical `as_of` R@1 | Historical `as_of` R@3 | HTTP p50 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`hive_blood_ffi`** | 50.00% | 58.33% | 41.67% | **100.00%** | **100.00%** | 1.52 |
| `hive_rust_fallback` | 50.00% | 58.33% | 41.67% | 100.00% | 100.00% | 0.50 |

### 4. BEIR/STATE-Bench-Style Token Economy & Preflight Safety (`protocol_faithful_synthetic`)

- **Token Economy (`/v1/context/pack`, `tiktoken_cl100k_base`):**
  - Budget compliance: **`100.0%`** across all 4 budgets (`256`, `512`, `1024`, `2048` tokens).
  - At `256` tokens: **`87.06%`** token reduction vs naive full-corpus stuffing (`251.5` vs `1,944` tokens) with **`100.0%`** key-fact retention and **`100.0%`** Core Memory (`operating_rules`) preservation (`p50 = 1.64 ms`).
- **Preflight Safety (`/v1/preflight/route` & `/v1/preflight/check`):**
  - Duplicate-trap block rate: **`50.0%`** (`3/6`, reflecting current built-in tool-verb coverage — `create_api_key`, `create_account`, `create_token` blocked; `create_iam_user`, `create_zone`, `create_project` surfaced as coverage gaps).
  - Negation-approval block rate: **`50.0%`** (`3/6`).
  - Benign allow rate: **`100.0%`** (`6/6`, **`0.0%` false-positive rate**), check `p50 = 0.45 ms`.

## Cited Literature Baselines (`literature_reference` — NOT Re-Executed)

> **Important disclaimer:** The rows below are strictly `literature_reference` figures reported in vendor papers and engineering reports. They were **not** re-executed locally and combine retrieval with proprietary LLM extraction, answering, and LLM-as-a-Judge scoring (e.g., GPT-4o / GPT-4o-mini). They are **not** directly apples-to-apples comparable to HIVE MIND's deterministic retrieval-only metrics above.

| System | Status | Published Source | Reported Headline Figures | Methodology Notes |
| --- | --- | --- | --- | --- |
| **Mem0 / Mem0g** | `literature_reference` | Chhikara et al. (`arXiv:2504.19413`, Apr 2025) | LoCoMo 66.9% / 68.4% J-score (GPT-4o-mini); ~90% token reduction; p95 0.20s / 0.66s | End-to-end LLM extraction + LLM judge; excludes Cat 5 in primary table |
| **Zep / Graphiti** | `literature_reference` | Rasmussen et al. (`arXiv:2501.13956`, Jan 2025) | LongMemEval-S 71.2% (GPT-4o); LoCoMo 75.14% (GPT-4o-mini); ~1.6k vs ~115k tokens | Bi-temporal KG with LLM extraction + GPT-4o answering |
| **Letta (MemGPT)** | `literature_reference` | Packer et al. (`arXiv:2310.08560`) & Letta 2025 LoCoMo Benchmark | LoCoMo 74.0% (GPT-4o-mini agentic filesystem loop) | Multi-turn LLM tool-calling agent + self-editing core memory blocks |
| **Hindsight (Vectorize)** | `literature_reference` | Vectorize.io LongMemEval Technical Report (2025) | LongMemEval-S 89.6%; LoCoMo 85.7% | Multi-bank structured recall + reasoning LLM synthesis |
| **Supermemory** | `literature_reference` | Supermemory Engineering Benchmarks (2025) | LongMemEval 81.6%; LoCoMo 81.6% | Hosted SaaS LLM extraction + temporal profile synthesis |

## How to Reproduce

```bash
# Run full live suite against release hived (downloads & caches official LoCoMo + LongMemEval JSON in /tmp)
python3 -B benchmarks/external/run_external_suite.py

# Offline smoke run (uses protocol-faithful synthetic mirrors only, labeled explicitly)
python3 -B benchmarks/external/run_external_suite.py --offline --embedder local --output /tmp/offline-results.json
```
