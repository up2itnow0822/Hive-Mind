# HIVE MIND — Agent & Contributor Contract

## Architecture Overview

HIVE MIND is a **Rust + TypeScript** federated agent-memory and swarm architecture where every memory is a lightweight virtual micro-actor (`EngramActor`):

- **`crates/hive-core`** — Virtual micro-actor engine (`engram.rs`), hysteresis-guarded self-evolving memory tiers (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Perm` + `HardSwitch`, `tiers.rs`), homeostatic performance self-reconfigurator (`reconfig.rs`), hybrid incremental HNSW + rare-token index (`hnsw.rs`), stigmergy/pheromones/Waggle Dance/quorum sensing (`stigmergy.rs`), SIMD-friendly `f32`/`int8` + local `fastembed` ONNX embeddings + SQLite `embedding_cache` (`embeddings.rs`, `neural_embed.rs`, `neural_cache.rs`), Guard-Cell security & Ed25519 peer cryptography (`security.rs`), quorum-signed Vaccine/Quick-Fix packages + STIX 2.1 / OSV / TAXII 2.1 / MISP collective defense (`vaccine.rs`, `taxii.rs`), hybrid RAM arena + SQLite WAL + `memory-system` bridge (`store.rs`), verified online backup & restore (`backup.rs`), commercial P1 governance/contradictions/provenance/ROI/migration (`commercial.rs`, `contradiction.rs`, `migrate.rs`), Enterprise v2.0.0 RBAC/OIDC/multi-tenant/audit-chain/fleet/k>=5 analytics/marketplace/metrics (`enterprise_types.rs`, `enterprise_store.rs`, `enterprise.rs`, `enterprise_p2.rs`), Cortex & SOTA Phase 1–2 extensions (`turbo_index/`, `blood_bridge/`, `graph_layout/`, `vault/`, `inbox/`, `serendipity/`, `self_improve/`, `extractor/`, `context_compiler/`, `preflight/`, `credential_guard.rs`), and explicit-consent Federated Recall + Byzantine-robust FL + egress audit (`federation.rs`, `node.rs`).
- **`crates/hive-node` (`hived`)** — Async Tokio + Axum sovereign peer daemon with HTTP/JSON-RPC API (`api.rs`, `cortex_api.rs`, `preflight_api.rs`), pooled governed remote embedders (`embedders/`), deny-by-default Enterprise RBAC + OIDC middleware & `/v1/enterprise/*` + `/metrics` (`enterprise_api.rs`), per-tenant `/v1/events` WebSocket stream, peer-to-peer auctions, FL rounds, Guard-Bee forage quarantine gate, and live modular Cortex web visualizer UI (`/ui`, `ui.rs` + `ui_assets/` incl. `04b-graph-webgl.js` WebGL2 10k instanced renderer & `11-self-improve-sota.js` PSI/RSI + Core Memory + Preflight panels).
- **`crates/hive-bench`** — Native release benchmark (`37/37` canonical thresholds + `7/7` P0 gates) validating scaling, E2E HTTP, 5-arm blind/holdout ablation, FL, privacy, immune, P1.1–P1.5 commercial audits (`commercial_bench.rs`), Enterprise/P2 v2.0.0 audits (`enterprise_bench.rs`), and Cortex head-to-head recall evaluation; paired with `benchmarks/external/` (LoCoMo & LongMemEval official public subsets + BEAM/STATE-Bench-style evaluators).
- **`blood/hive-blood-engine`** — Native Blood (`v0.0.26`) numerical & graph accelerator compiled both as a zero-copy C-ABI staticlib (`target/libhive_blood_engine.a`, `include/hive_blood.h`, `--rt-prefix hive_blood`, NEON SDOT `blood_cosine_i8_topk`, `blood_hamming_topk`, `blood_hybrid_rerank`, `blood_barnes_hut_step`) and persistent `ndjson-v1` stdin/stdout `--daemon` fallback, with automatic deterministic Rust fallback.
- **`packages/hive-sdk`** — Typed Zod-validated TypeScript SDK for `hived`, including Cortex, Self-Improve & Phase 2 SOTA routes via modular `cortex-types.ts`, `cortex.ts`, `sota-types.ts`, `sota.ts`, plus the zero-dep Vercel AI SDK adapter (`ai-sdk.ts`).
- **`packages/hive-py`** — Typed Python `>=3.10` / Pydantic v2 SDK (`hive-mind-py`) with sync `HiveClient`, async `AsyncHiveClient`, WebSocket/SSE streaming, and LangGraph / CrewAI / OpenAI Agents SDK adapters.
- **`packages/hive-forager`** — Bounded concurrent Research Forager Bee swarm (`LiveHttpFetcher`, `MockWebNetwork`, pluggable `SearchProvider`s, Waggle Dance recruitment, Guard-Bee quarantine client).
- **`packages/hive-mcp`** — Native Model Context Protocol (`stdio` JSON-RPC) server exposing `47` HIVE MIND tools (`22` core/commercial/enterprise + `12` Cortex/Self-Improve + `13` Phase 2 SOTA) and `7` resources (`hive://status`, `hive://memory.md`, `hive://egress-audit`, `hive://graph`, `hive://inbox`, `hive://core-memory`, `hive://preflight`).
- **`packages/hive-cli`** — CLI (`pnpm hive demo`, `tour`, `init`, `status`, `ingest`, `recall`, `hard-switch`, `forage`, `turbo-recall`, `graph`, `vault`, `inbox`, `serendipity`, `blood`, `self-improve`, `ingest-conversation`, `core-memory`, `context-pack`, `preflight`).

---

## Critical Repository Invariants

1. **SHA-256 Git Object Format:**
   - `up2itnow0822/Hive-Mind` uses Git **SHA-256** object format (`--object-format=sha256`).
   - Do **not** use `actions/checkout@v4` in `.github/workflows/` — it initializes a SHA-1 repo and fails to fetch 64-character SHA-256 refs. Always use native `git init --object-format=sha256` with ephemeral `http.extraHeader` auth (see `.github/workflows/ci.yml`).
2. **Defensive-Only Security Boundary:**
   - All security features are **strictly defensive** (Guard Cells, prompt-injection quarantine, Byzantine peer shunning, quorum-signed Vaccine/Quick-Fix packages with local sandbox dry-run, and privacy-scrubbed TLP-tagged STIX 2.1 / TAXII 2.1 / OSV / MISP reporting).
   - Never add offensive cyber, intrusion, or hack-back ("return fire") capabilities.
3. **Privacy-by-Default & Explicit Federation Consent:**
   - Newly ingested episodic/personal memories default to `PrivacyTier::LocalOnly`, `QueryPacket.include_peers` defaults to `false`, `hived` starts in `FederationMode::LocalOnly`, and `strip_query_metadata` defaults to `true`.
   - Every allowed or blocked outbound payload must be recorded in the persistent `egress_audit` log.
   - Raw per-memory embeddings must never be transmitted across federated nodes (publish only DP-noised coarse routing centroids in `CoarseRoutingManifest`).
   - External/foraged content must pass through the Rust Guard-Bee Quarantine Gate and land only in `Temp` or corroborated `Short` — never directly into `Medium`, `Long`, or `Perm`.
4. **Enterprise Identity, Zero Query-String Tokens & Multi-Tenant Boundaries (`v2.0.2`):**
   - Never accept or emit credentials in URL query strings (`?token=`, `?api_key=`, `?access_token=`, etc.) — `enterprise_auth_middleware` rejects them with HTTP `401`.
   - Every new REST or WebSocket route MUST be mapped explicitly in `route_required_permission()` (`crates/hive-node/src/enterprise_api.rs`); unmapped routes are denied fail-closed (`403`). Under `--enterprise-auth`, `--require-peer-auth` is forced `true`, `/v1/status` and `/v1/federation/manifest` require Bearer RBAC or verified Ed25519 peer signatures (blocked when `LocalOnly`), and OIDC verification fails closed unless `--oidc-issuer-pubkey` is explicitly configured (supporting `--oidc-expected-iss` and `--oidc-expected-aud`).
   - Tenant-scoped operations MUST enforce `AuthContext::scoped_tenant()` / `write_tenant()` / `ensure_engram_tenant()` across storage, secondary indexes, provenance chains (rejecting dangling/cross-tenant `derived_from_ids`), startup revocation reconciliation, composite-PK `migration_jobs`, feedback/mitosis/sleep/forage, exports, `/metrics`, pre-limit tenant-filtered egress audit, consolidation, and live WebSocket revocation checks (`1008`).
   - Both `enterprise_audit_chain` and `enterprise_audit_checkpoints` are strictly append-only (protected by SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers + SHA-256 chain + Ed25519 signatures verified strictly against the node's trusted public key).
   - Organizational learning analytics MUST clamp `k_min >= 5` fail-closed, derive contributors strictly from server-authenticated `ingested_by` across all HTTP creation paths (falling back to `"unattributed"` under `--enterprise-auth`), and exclude revoked/deleted memories. Outbound HTTP uses fail-closed `PinnedOnlyResolver` (Rust) and pinned-IP single-lookup requests (TS `@hive-mind/forager`). Marketplace manifests enforce a canonical scope allowlist and strict 3-segment SemVer 2.0; fleet heartbeats require fresh Ed25519 signatures under `--enterprise-auth`.
5. **PSI-First + Governed L1–L2 RSI Doctrine:**
   - **PSI comes first; RSI still runs.** Improvement cycles execute the 4-phase PSI pipeline (`guided_exploration` → `out_of_basin_utility` → `compositional_synthesis` → `quality_gated_adoption`) before RSI L1–L2 sandbox review.
   - Proposals stay in `sandbox`/draft PR and archive replaced/conflicting wording non-destructively (undo copy under `docs/archive/`, never delete). Installs remain operator-controlled.
   - **Fail-closed hard block** on `rsi_level >= 3`, `weight_rewrite`, `aide_squared`, `live_production`, `wallet`, and `credentials` unless `explicit_go == true` AND `cost_cap_usd` is finite and `> 0`.
   - **3× Reuse Escalation:** recurring task `>= 3` → recommend skill/script; `>= 3` similar skills → recommend plugin; regular-use plugin → recommend project harness.

---

## Required Verification Before Pushing

Run the full Rust + TypeScript verification suite locally before opening or updating a PR:

```bash
cargo test --workspace
cargo build --workspace
pnpm install --frozen-lockfile
pnpm -r build
pnpm -r test
cargo run --release -p hive-bench
pnpm hive demo
```

---

## Branch Protection & PR Automerge Policy

- **`main` is protected** by ruleset `main: PR + green CI + resolved threads`:
  - Pull Request required (`merge` or `rebase` only — **no squash**, **no force-push**, **no deletion**).
  - Required GitHub Actions check: `build`.
  - All review threads must be resolved before merging.
- **Standing Agent Automerge Approval:**
  - The repository owner has granted standing approval for agents to merge PRs via the `pr-automerge` loop once all protection conditions are met:
    1. Every check on the current head SHA (required `build` and non-required checks) is green.
    2. Every review thread (AI or human) has been replied to and resolved (never resolve without replying; escalate rather than override human `CHANGES_REQUESTED` or open human questions).
    3. `mergeStateStatus` is `CLEAN` and verified across a settle window.
    4. Merge using a descriptive **merge commit** pinned to the verified head SHA (`--merge --match-head-commit <sha>`).
- **Enabling Headless GitHub Actions Automerge (Optional):**
  - Headless `.github/workflows/pr-automerge.yml` is intentionally not active yet because repository secrets `ANTHROPIC_API_KEY` and `AUTOMERGE_TOKEN` are not set. Once both secrets are added, copy `pr-automerge/assets/pr-automerge.yml` (replacing `actions/checkout@v4` with the SHA-256 checkout block from `.github/workflows/ci.yml`) and vendor the skill under `.github/skills/pr-automerge/`.

---

## Child DOX Index
- `blood/AGENTS.md` — owns the native Blood (`v0.0.26`) accelerator package (`hive-blood-engine`) and `ndjson-v1` wire protocol.
- `crates/hive-core/AGENTS.md` — owns the core Rust micro-actor engine, storage, security, immune, enterprise, and Cortex modules.
- `crates/hive-node/AGENTS.md` — owns `hived` HTTP/WS routing, `route_required_permission()`, `GovernedHttpClient`, and `/ui`.
- `crates/hive-bench/AGENTS.md` — owns canonical `37/37` release benchmarks and Cortex head-to-head evaluation rules.
- `docs/reverse-engineering/AGENTS.md` — owns REA dossiers, evidence summary manifest, Anvil audit guide, and frozen Cortex contracts.
- `packages/AGENTS.md` — owns TypeScript workspace packages (`hive-sdk`, `hive-forager`, `hive-mcp`, `hive-cli`).
- Parent retains: repository-wide invariants, SHA-256 Git format, verification gate, and branch protection/automerge policy.
