<!-- ue:goal v1 -->
# Goal: HIVE MIND Cortex SOTA Ultimate Expression (Rust + Blood, Phases 1–3)

**Status:** active
**Phase:** build
**Current version:** v1.0
**Empty review rounds:** 0
**Next review:** none
**Schedule reviews:** ask
**Set:** 2026-12-30

## Objective
> Build the SOTA Ultimate Expression of HIVE MIND Cortex (`feat/hive-cortex-rust-blood`) across Phases 1–3: zero-copy Blood staticlib C-ABI FFI acceleration, real local neural embeddings + cross-encoder reranking with governed egress, lossless Obsidian vault & wikilink synchronization, bi-temporal knowledge graph & multi-hop PPR ranking, automatic conversational extraction, Letta-class Core Memory + token-budget Context Compiler, hardened native Rust+Blood Preflight push/gate/learn (`PF-1..PF-10`), PSI-first / Governed RSI (L1–L2) archive/restore + 3× reuse escalation, WebGL2 10k–100k node graph rendering, external benchmark suite (LoCoMo, LongMemEval, BEAM, BEIR), Python SDK + framework adapters, and an independent REA adversarial sign-off — while preserving every v2.0.2 Enterprise security, multi-tenant, privacy, and Git SHA-256 invariant.

Sharpened: turn HIVE MIND Cortex on `feat/hive-cortex-rust-blood` into a single sovereign local-first Rust + Blood memory, graph, vault, and deterministic agent-governance engine that measurably beats every baseline on recall accuracy, latency, multi-hop/temporal reasoning, and zero-leak operational safety — proven by fresh automated tests, real neural & external benchmarks, live browser verification, and clean Anvil quality/security audits.

> **Prior Goal Preserved Verbatim:** Previous `v1.0.0 → v2.0.2` goal rotated unchanged per `goal-bill` to [`goals/2026-12-30-commercial-enterprise-v2-0-2.md`](goals/2026-12-30-commercial-enterprise-v2-0-2.md) (SHA-256 `6586ad7b9125e37f0674201f0c0205f8aedd9a78ad1171106e69ba47ca76ad11`). Pre-PSI/RSI undo copies remain at `docs/archive/pre-psi-rsi-20261229/`.

## Market map
- **Best of:**
  - **Mem0 / OpenMemory** — ergonomic automatic conversational extraction (`ADD`/`UPDATE`/`DELETE`/`NOOP`) and broad Python/framework SDK adoption (LangChain, CrewAI, AutoGen); pull-only, cloud-leaning, lacks deterministic rule gating or native vault graph.
  - **Zep / Graphiti** — bi-temporal knowledge graph (`valid_from`/`valid_to` event axis + `recorded_at`/`invalidated_at` record axis) for point-in-time `as_of` reasoning; heavy graph-DB infrastructure, no native pre-tool governance or local Obsidian vault.
  - **Letta / MemGPT** — always-in-context mutable Core Memory blocks (`persona`, `human`, `rules`) with structured self-editing and context-window paging; bound to its own agent runtime, no cross-platform push/gate or federated immune defense.
  - **HippoRAG 2** — Personalized PageRank (PPR) over knowledge-graph edges for multi-hop associative recall; research prototype without enterprise RBAC, vault sync, or real-time pre-tool guards.
  - **Hindsight** — high same-harness retrieval balance and per-prompt push hooks across Claude Code/Hermes; memory-only (no non-tool asset inventory or deterministic spend/duplicate gate).
  - **Supermemory** — fast hosted multi-connector memory push; cloud-centered, non-sovereign, no local-only guarantee or offline neural stack.
  - **Preflight (`v1.0`)** — external personal asset inventory (hardware/networks/accounts/subscriptions/domains with `key_ref` vault URIs), per-turn `<preflight>` push, deterministic pre-tool duplicate/rule gate, and post-tool acquisition learning; Python + `numpy` + MD5 TF-IDF + fragile `mcp` SDK + regex-only approval & fail-open gate bugs (`PF-1..PF-10`).
  - **Obsidian + MapMe** — human-owned local Markdown vault with flat YAML properties, `[[wikilinks]]`, JSON Canvas 1.0, Obsidian Bases `.base`, owner-confirmed Review Inbox, and serendipity leads; TypeScript/Next.js stack with $O(N^2)$ force layout and no enterprise multi-tenant RBAC, federation, or native numerical FFI accelerator.
- **Combination nobody offers:** One sovereign local-first **Rust + Blood staticlib FFI** daemon (`hived`) uniting (1) sub-ms neural + BM25+ + 2-hop PPR + RRF recall, (2) bi-temporal knowledge graph + automatic conversational extraction + Core Memory Context Compiler, (3) lossless bidirectional Obsidian Markdown/Canvas/Bases vault + WebGL2 10k–100k Barnes-Hut graph UI, (4) hardened native Preflight push/gate/learn (`PF-1..PF-10`), (5) PSI-first / Governed RSI (L1–L2) with undo-archive & 3× reuse escalation, and (6) v2.0.2 Enterprise RBAC + multi-tenancy + Ed25519 audit chain + defensive Guard-Bee immunity.
- **Open ground:** Zero-copy Blood C-ABI staticlib acceleration embedded in Rust for vector/hybrid/Barnes-Hut workloads; negation-aware, session+cost-scoped deterministic pre-tool acquisition & spend gates backed by the same memory/vault store; unified multi-benchmark harness (internal `37/37 + P0` + external LoCoMo/LongMemEval/BEAM/BEIR) on one sovereign local stack.

## Assumptions
- All Phase 1–3 contracts are frozen in [`docs/reverse-engineering/sota-phase-contracts.md`](docs/reverse-engineering/sota-phase-contracts.md) and [`docs/reverse-engineering/integration-architecture.md`](docs/reverse-engineering/integration-architecture.md).
- **PSI comes first, RSI still runs** (Bill's doctrine): every self-improvement cycle executes the 4 canonical PSI phases (`Guided Exploration` → `Out-of-Basin Utility` → `Compositional Synthesis` → `Quality-Gated Adoption` with non-destructive undo archives) before L1–L2 RSI review; `level >= 3`, `weight_rewrite`, `aide_squared`, `live_production`, `wallet`, and `credentials` fail closed unless `explicit_go == true` AND finite `cost_cap_usd > 0`. Reuse Escalation: `3×` task → skill/script; `3+` similar skills → plugin; regular-use plugin → project harness.
- All new routes are mapped fail-closed in `route_required_permission()`, default to `PrivacyTier::LocalOnly`, reject query-string tokens (`401`), and contain zero `MapMe` branding.
- Host machine Preflight hook installation (`~/.claude/settings.json`, `~/.codex/hooks.json`, `~/.cursor/hooks.json`) is a first go-live one-way door and remains un-executed pending Bill's explicit GO after Phase 2 verification.

## Versions
### v1.0 — HIVE MIND Cortex SOTA (Phases 1–3 on `feat/hive-cortex-rust-blood`) (live: not yet)
- [ ] **Phase 1A (Blood Staticlib FFI — P0.1):** `blood/hive-blood-engine/target/libhive_blood_engine.a` + `include/hive_blood.h` (`--rt-prefix hive_blood`, 5 C-ABI exports + thread/trap guards) linked into `hive-core` via `build.rs` (`active_backend: "blood_ffi"`), non-zero `batch_hamming`/`batch_cosine_i8`/`reranks` counters, and Cortex Turbo + Blood FFI strictly beats pure Rust on latency (`<0.25ms` p50 at 1.2k docs, `<2.5ms` at 100k docs) while matching/beating `MRR@10`/`NDCG@10` — evidence: C harness output + `benchmarks/cortex-head-to-head.json` + `cargo test --workspace`.
- [ ] **Phase 1B (Local Neural Embeddings, Cross-Encoder & Governed Egress — P0.2):** Real local neural embeddings (`onnx:*` / local `ollama:*`, zero external API calls) rank zero-overlap paraphrase #1 and achieve `semantic_paraphrase R@10 >= 0.90`; pooled `reqwest::Client` + SQLite `embedding_cache`; non-loopback embedders/consolidators route through `GovernedHttpClient` + `egress_audit` (incrementing `lifetime_egress` when allowed and failing closed `0 B` in `local_only`) — evidence: `--turbo-bench` JSON + egress integration tests.
- [ ] **Phase 1C (Wikilinks, Lossless Vault Round-Trip, Temporal & Multi-Hop — P0.3–P0.5):** Synchronous `[[wikilink]]` parsing on `POST /v1/ingest` resolves edges (incl. retroactive linking); `vault_rel_path` round-trip preserves custom files & unknown frontmatter byte-for-byte with 0 duplicates; `temporal_freshness R@1 >= 0.75` (`TemporalSupersession` ranks PostgreSQL 16 #1); `multihop_wikilink R@1 >= 0.50` AND `MRR@10 >= 0.65`; all 4 checks codified in mandatory `hive-bench --check-thresholds --release-gate` (`37/37 + P0` PASS) — evidence: `hive-bench` release gate output + unit/integration tests.
- [ ] **Phase 2A (Bi-Temporal KG, Auto Extraction & Core Memory Context Compiler):** Bi-temporal `valid_from`/`valid_to`/`recorded_at`/`invalidated_at` + `as_of` filtering across `/v1/recall/turbo` & `/v1/graph/snapshot`; `POST /v1/ingest/conversation` (`ADD`/`UPDATE`/`SUPERSEDE`/`NOOP`); Core Memory CRUD + version history (`/v1/core-memory*`) + token-budget `POST /v1/context/pack`; every route mapped fail-closed in `route_required_permission()` — evidence: Rust + TS SDK/MCP tests + live HTTP probes.
- [ ] **Phase 2B (Hardened Native Preflight & PSI/RSI Archive/Restore):** Native Rust+Blood Preflight (`/v1/preflight/{route,check,record,inventory}`) closing all `PF-1..PF-10` defects (negation-aware scoped approvals, fail-closed spend/destructive rules, `url::Url` parsing, `compile_safe_regex`, `credential_guard`, transactional SQLite WAL; platform hook shims built & temp-HOME tested ONLY, un-installed pending Bill's GO); `GET /v1/self-improve/archive` & `POST /v1/self-improve/restore/:id` + 3× reuse skill-draft generator — evidence: `PF-1..PF-10` regression suite + temp-HOME hook tests + RBAC tests.
- [ ] **Phase 3A (PSI/RSI UI, WebGL2 10k–100k Graph & Python SDK/Adapters):** PSI/RSI control + archive-restore UI and WebGL2-accelerated Cortex Graph (with Canvas2D fallback) maintaining interactive FPS at 10k–100k nodes (`0` inline `onclick=`, `0` XSS sinks, `0` console errors in headless Chrome); typed Python SDK (`packages/hive-py` or `sdk/python`) + LangChain/CrewAI/LlamaIndex adapters — evidence: headless Chrome FPS + screenshot + `pytest` adapter suite.
- [ ] **Phase 3B (External Benchmarks, Anvil 0/0/0 & Independent Critic Sign-Off):** Reproducible external benchmark suite (LoCoMo, LongMemEval, BEAM, BEIR) saved under `benchmarks/`; `cargo test --workspace`, `pnpm -r test`, `pnpm hive demo`, `blood test --release`, `anvil quality --scope diff --base-ref main` (`0` high, `0` net-new mocks), `anvil security` (`PASS 0/0/0`), `anvil market audit`, and final independent REA/Critic adversarial scorecard — evidence: benchmark JSONs + Anvil JSON receipts + Critic `[done] APPROVED`.

## Review log
*(No post-go-live review rounds yet; building v1.0 across Phases 1–3.)*

## Blockers
- *(None blocking Phase 1–3 build. Note: First go-live installation of host Preflight hooks into `~/.claude/settings.json`, `~/.codex/hooks.json`, or `~/.cursor/hooks.json` is held until Phase 2 finishes and requires Bill's explicit GO.)*

## Work log
- 2026-12-30 — Rotated previous `v2.0.2` goal verbatim to `goals/2026-12-30-commercial-enterprise-v2-0-2.md` (SHA-256 `6586ad7b9125e37f...`), initialized canonical `<!-- ue:goal v1 -->` `GOAL.md` per `goal-bill`, and froze Phase 1–3 Blood C-ABI FFI + Phase 2 HTTP/JSON/RBAC/SQLite `v2.2.0_sota` contracts in `docs/reverse-engineering/sota-phase-contracts.md`.
