<div align="center">

# 🐝 HIVE MIND

### Give your AI agents a shared memory that learns from experience while keeping your data under your control.

[![CI Build](https://github.com/up2itnow0822/Hive-Mind/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/up2itnow0822/Hive-Mind/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/up2itnow0822/Hive-Mind?include_prereleases&sort=semver&color=f59e0b)](https://github.com/up2itnow0822/Hive-Mind/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7%2B-3178C6?logo=typescript)](https://www.typescriptlang.org/)
[![MCP](https://img.shields.io/badge/MCP-2024--11--05-14b8a6)](./packages/hive-mcp)
[![Privacy: Local-Only Default](https://img.shields.io/badge/Privacy-Local--Only%20Default-22c55e)](./PRIVACY.md)

</div>

---

## Why HIVE MIND?

Every time you switch between **Claude Code**, **Cursor**, **Grok**, **Claude Desktop**, or a local **Ollama** workflow—or start a new session—your AI assistants forget architecture decisions, repeat debugging mistakes, and waste time reconstructing context.

**HIVE MIND** runs a fast, local-first memory daemon (`hived`) on your own machine (or across your team's sovereign machines) that:

- **Follows you across every AI assistant** via native MCP (`47` tools, `7` resources), REST, CLI, TypeScript SDK, and open lossless cross-agent migration (`hive-portable-v1` + `claude_code`, `cursor_rules`, `mem0_jsonl` connectors).
- **Enterprise-ready governance, isolation & fleet control (`v2.0.2`)** — strict deny-by-default 5-role RBAC (`viewer`, `auditor`, `operator`, `tenant_admin`, `fleet_admin`) with SHA-256-at-rest scoped API keys (`hive_ent_*`), fail-closed `EdDSA` (RFC 8037) OIDC JWT verification (explicit `--oidc-issuer-pubkey`, optional `--oidc-expected-iss`/`--oidc-expected-aud`, rejecting `alg:none`, expired, future `nbf`, and revoked `jti`), zero URL query-string credentials (`401`), live WebSocket revocation (`1008`), automatic `--require-peer-auth` + signed peer discovery/gossip GETs under `--enterprise-auth`, and sub-millisecond persistent revocation (`E1`); hard per-tenant isolation across HNSW/token recall, SQLite + FTS5 inspection, provenance chains (rejecting dangling/cross-tenant derivations), startup revocation reconciliation, feedback/mitosis/sleep/forage, contradictions, scoped source revocations, ROI, composite-PK migration jobs (uniform `404`), `MEMORY.md`, exact `1x` `/metrics`, pre-limit filtered egress audit, and WebSocket events (`E2`); append-only SHA-256 + Ed25519 hash-chained enterprise audit logs and signed checkpoints verified against the node's trusted key and guarded by SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers catching byte edits, deletions, reordering, and truncation (`E3`); Ed25519-enrolled **Managed Fleet Administration** with signed policies, Ed25519-signed fresh heartbeats, persisted active policy versions, staged `Canary -> Wave -> Full` rollouts + safe initial-canary rollback, drift/offline detection, and fail-closed revocation (`P2.1`); privacy-preserving **Organizational Learning Analytics** with fail-closed `k >= 5` cohort suppression and server-authenticated `ingested_by` attribution across all HTTP write/import/merge paths (`P2.2`); and a **Signed Commercial Integration Marketplace** with canonical least-privilege scope allowlist, strict 3-segment SemVer 2.0, optional `--marketplace-publisher-pubkey`, emergency revocation, fail-closed `PinnedOnlyResolver` / pinned-IP SSRF defense, and RBAC-gated tenant-scoped Prometheus `/metrics` (`P2.3`).
- **Operates cleanly at commercial scale (`P1.1`–`P1.5`)** — server-side SQLite + FTS5 100k+ Memory Inspector with 12-term score breakdown (`actual_query` on recall vs `hypothetical_self_match` on single-engram inspection) & atomic audited index-clean mutations (`P1.1`), durable non-destructive Contradiction Resolution with ownership-aware reversal & atomic reversal persistence (`P1.2`), structured Source Citations with canonical `recorded_origin_unverified_truth` enforcement, canonical recursive case-insensitive `peer:`/raw cross-identity admission & atomic crash-recoverable multi-hop Transitive Revocation (`P1.3`), matched-task synthetic ROI modeling & runtime Token/Cost Telemetry (`P1.4`), and Cross-Agent Migration with bit-exact fixture parity (`f32::to_bits()`, all 7 edge variants), non-widening `privacy_ceiling` across both export and import (with metadata + body boundary/delimiter sanitization, strict line-delimited YAML frontmatter parsing, & strictest-wins duplicate-key clamping), defined-pattern serialized credential filtering, fail-closed bound resume with whitespace-trimmed canonical IDs, durable cross-job destination-ID reservations & insert-only ownership-safe rollback (with conservative ambiguity-safe legacy backfill), and exhaustive 10k single-job rollback (`P1.5`).
- **Learns from real outcomes** — relevance-gated MemRL reinforcement lifts proven fixes and demotes failed workarounds or superseded decisions while preventing reinforced memories from hijacking unrelated queries (`engram::tests::reinforced_unrelated_memory_does_not_hijack_fresh_query`).
- **Enforces local-only federation defaults through one centralized outbound HTTP transport (`GovernedHttpClient`)** — all governed outbound HTTP paths (including startup `--peers` bootstrap, API peer discovery, peer recall, FL rounds, gossip, vaccine attestation/revocation, TAXII, and MISP) share one encapsulated client enforcing granular consent, atomic consent/dispatch revocation barriers (verified in the deterministic `watch`-epoch concurrent test), verified file-backed SQLite `--db` pre-send audit logging (rejecting `:memory:` and empty-path transient stores), strictly transactional single-row audit appends and explicit schema-versioned (`schema_migrations` v2) legacy audit migrations unconditionally validating all historical rows before commit, retention-protected `pending` rows, explicit error/warning propagation on tested HTTP and in-process audit failures, cold-restart persistence (`Weak::strong_count == 0`), and mechanically wire-derived field inventories ([PRIVACY.md](./PRIVACY.md)).
- **Protects your operational history** with **verified online SQLite backups** — Ed25519-signed zero-plaintext manifests, single-manifest restore authentication, anchored `--expected-pubkey` identity checks, undeclared-artifact rejection, exclusive `.restore.lock` with explicit lock-release error propagation, exclusively owned per-invocation staging directories (`fs::create_dir` + `O_EXCL` file copy, leaving preexisting sibling scratch files untouched), strict metadata/sidecar/cleanup error reporting with exact residue paths, closed verification DB handles before rollback, WAL-inclusive logical state verification across rollback, and recovery artifact preservation on disk if rollback itself fails.
- **Evaluated at 100,000 persisted memories on single-node reference hardware** — measured end-to-end HTTP `POST /v1/recall` at `p50 = 2.84ms` / `p95 = 3.20ms` (`346 QPS`, `10.0s` cold SQLite boot, verified `100,000` live persisted engrams) on Apple Silicon (`macos/aarch64`, 18 logical CPUs) with `100.0%` exact-ID recall@5 (`25` probes) and `86.0%` zero-sigil pure semantic-paraphrase recall@5 (`50` probes).

---

## 5-Minute Quick Start

### Option A: Failure-Propagating Version-Pinned Install (macOS & Linux)

A single `&&`-chained command downloads the release-pinned `install.sh` and `SHA256SUMS.txt` for `v2.0.2`, verifies `install.sh` against `SHA256SUMS.txt` **before** executing it (aborting immediately on checksum mismatch), verifies the platform tarball SHA-256, checks the extracted binary's exact semantic version (`hived 2.0.2`) before installing it into `BIN_DIR`, validates top-level JSON `/health` (`ok: true`, `service: "hived"`, exact `version: "2.0.2"`) and `/v1/federation/consent` (`local_only`), and starts a persistent `local_only` node on `http://127.0.0.1:7701`:

```bash
curl -fsSL https://github.com/up2itnow0822/Hive-Mind/releases/download/v2.0.2/install.sh -o install.sh \
  && curl -fsSL https://github.com/up2itnow0822/Hive-Mind/releases/download/v2.0.2/SHA256SUMS.txt -o SHA256SUMS.txt \
  && grep " install.sh$" SHA256SUMS.txt | (command -v sha256sum >/dev/null && sha256sum -c - || shasum -a 256 -c -) \
  && bash install.sh --version v2.0.2
```

> **Distribution Integrity & Verification:** `SHA256SUMS.txt` verifies archive and script transport integrity against corruption or partial downloads (independent Sigstore/cosign publisher code-signing is planned for a future release). Installer failure and upgrade semantics (11 cases: corrupted checksum, missing checksum, HTTP 404, deceptive longer version `2.0.20`, deceptive regex-dot version `2x0y2`, wrong service, deceptive nested `/health` JSON, wrong running version, clean install, matching-version re-run, and authentic SHA-256-verified `v1.1.0 → 2.0.2` binary upgrade migrating legacy SQLite `egress_audit`, `commercial_v1_2` FTS5, and `enterprise_v2_0` schemas while preserving memories and legacy audit history) are verified on every CI run by [`scripts/test-install.sh`](./scripts/test-install.sh). Release publication in `.github/workflows/release.yml` binds to exact `.github/workflows/ci.yml` (`branch=main`, `event=push`, `head_sha == TAG_COMMIT`, `build` job `completed:success`), refuses to mutate already-published releases (`isDraft != true -> exit 1`; each published release's `immutable: true` status is independently verifiable via the GitHub Releases API), builds all 3 platform archives from that single immutable commit SHA, runs [`scripts/test-evidence-validator.py`](./scripts/test-evidence-validator.py) (`191` fixture checks [`1` valid `v2.0.2` + `v1.1.8`–`v2.0.1` compat + `190` malformed] + `193` boundary/producer-cap/randomized serial-timing/malformed-type property checks), [`scripts/validate-evidence.py`](./scripts/validate-evidence.py) (enforcing the defined schema, corpus reconciliation, retrieval-metric inequalities, bounded integer domains, overflow-free relative-tolerance serial elapsed-time polytope bounds with finite producer QPS cap, `--expected-queries 200`, defined cross-field validation of all 5 P1.1–P1.5 commercial audits + all 6 Enterprise/P2 audits, and `37/37` canonical thresholds), [`scripts/check-readme-reconciliation.py`](./scripts/check-readme-reconciliation.py) (machine-verifying numerical consistency of verbatim `README.md` metrics against the release evidence bundle), and [`scripts/verify-checkpoint.py`](./scripts/verify-checkpoint.py), uploads all 6 assets to a draft GitHub release, re-downloads and verifies the exact 6-asset set, remote `SHA256SUMS.txt` byte digests, 3-platform binary headers, and live execution of the downloaded Linux `x86_64` binary before publishing atomically.

Then open **`http://127.0.0.1:7701/ui`** and click **"Run Live 4-Step Walkthrough"** to execute a strictly asserted live demonstration (two balanced disposable notes, exact baseline assertion `bad === #1 && fix === #2`, identical post-feedback query asserting exact `#2 → #1` reranking with Q separation, finite numeric egress delta = `0 B`, anchored backup verification, and verified archive cleanup).

### Option B: Developer Checkout + Interactive 60-Second Tour

> **SHA-256 Git Note:** This repository uses Git's SHA-256 object format (supported natively by Git `2.42+`). Standard `git clone` works out of the box.

```bash
git clone https://github.com/up2itnow0822/Hive-Mind.git
cd Hive-Mind

cargo build --release -p hive-node
pnpm install --frozen-lockfile && pnpm -r build

# Optional: build the native Blood v0.0.26 Cortex accelerator (falls back to Rust automatically if absent)
sh scripts/build-blood.sh --release
# (or: pnpm blood:build / pnpm blood:test)

# 1. Experience the asserted 60-second interactive walkthrough in an isolated temp workspace
pnpm hive tour

# 2. Start your persistent local-only node & auto-wire Claude Code / Grok / Cursor / Claude Desktop
pnpm hive init
```

### Connect Your AI Assistants (MCP)

`./scripts/connect-apps.sh http://127.0.0.1:7701` automatically wires **Claude Code**, **Grok CLI**, **Cursor** (`~/.cursor/mcp.json`), and **Claude Desktop** (saving `.hive-mind.bak` backups before editing any config).

- **47 MCP Tools:** `hive_ingest`, `hive_recall` *(local-only default, returning citations & 12-term score breakdowns)*, `hive_feedback`, `hive_hard_switch`, `hive_forage`, `hive_status`, `hive_sleep`, `hive_immune_vaccine`, `hive_revoke_vaccine`, `hive_mitosis_split`, `hive_federation_audit`, `hive_inspect`, `hive_memory_mutate`, `hive_contradictions`, `hive_resolve_contradiction`, `hive_provenance`, `hive_roi_report`, `hive_migrate`, `hive_enterprise_audit`, `hive_fleet_status`, `hive_learning_analytics`, `hive_marketplace`, Cortex & Self-Improve tools `hive_turbo_recall`, `hive_graph_snapshot`, `hive_graph_layout`, `hive_vault_sync`, `hive_vault_canvas`, `hive_vault_bases`, `hive_inbox_list`, `hive_inbox_decide`, `hive_serendipity`, `hive_blood_status`, `hive_self_improve_status`, `hive_self_improve_cycle`, `hive_self_improve_archive`, `hive_self_improve_restore`, plus Phase 2 SOTA tools `hive_ingest_conversation`, `hive_core_memory_list`, `hive_core_memory_get`, `hive_core_memory_put`, `hive_core_memory_history`, `hive_context_pack`, `hive_preflight_route`, `hive_preflight_check`, `hive_preflight_record`, `hive_preflight_inventory_get`, `hive_preflight_inventory_put`.
- **7 MCP Resources:** `hive://status`, `hive://memory.md`, `hive://egress-audit`, `hive://graph`, `hive://inbox`, `hive://core-memory`, `hive://preflight`.

---

## HIVE MIND Cortex (Rust + Blood) — *In Development on `feat/hive-cortex-rust-blood`*

**HIVE MIND Cortex** extends `v2.0.2` with a high-DPI neural graph workspace, hybrid Turbo Recall, Obsidian-compatible vault interoperability, owner-confirmed Review Inbox, cross-cluster Serendipity Bridges, and an optional native **Blood (`v0.0.26`)** numerical/graph accelerator (`blood/hive-blood-engine`) talking persistent `ndjson-v1` over stdin/stdout with automatic deterministic Rust fallback.

- **Cortex UI Views (`/ui`):** Neural Hive Graph (high-DPI Canvas, Barnes-Hut layout, curved directional edges, pheromone particles, LOD labels, live recall activation wave), Spatial Canvas (JSON Canvas 1.0 `.canvas`), Bases Explorer (Obsidian Bases `.base` table/kanban/review views), Review Inbox & Quarantine (owner-confirmed promotion), and Recall Lab (Turbo Recall breakdown, Serendipity Bridges, Blood accelerator telemetry, Vault Sync trigger).
- **Obsidian-Compatible Vault Interop:** Bidirectional Markdown sync (`POST /v1/vault/sync`) with flat YAML frontmatter, `[[wikilinks]]`, typed edges mirrored as body wikilinks, foreign frontmatter preservation, `--import-dir` traversal/symlink confinement, credential redaction, JSON Canvas 1.0 (`GET/POST /v1/vault/canvas`), and Obsidian Bases `.base` YAML generation (`GET /v1/vault/bases`).
- **Owner-Confirmed Review Inbox & Serendipity Bridges:** Provisional discoveries, memories, links, and contradictions require explicit approval (`GET /v1/inbox`, `POST /v1/inbox/:id/decide` with SHA-256 evidence drift checks). Cross-cluster bridge discovery (`GET/POST /v1/serendipity`) runs locally and deterministically with zero outbound calls.
- **Hybrid Turbo Recall, Blood Staticlib FFI, Local ONNX Embeddings & Self-Improve:** `POST /v1/recall/turbo` runs zero-copy Blood `v0.0.26` C-ABI staticlib FFI (`libhive_blood_engine.a`, `blood_hamming_topk` → `blood_cosine_i8_topk` → `blood_hybrid_rerank`, with NDJSON/Rust fallback via `HIVE_NO_BLOOD_FFI=1`), local `fastembed` ONNX embeddings (cached in SQLite `embedding_cache`), pooled governed remote embedders (`local_only` fails closed `0 B`), multi-hop PPR bridge bonuses, and bi-temporal `as_of` filtering. `GET /v1/blood/status` reports `active_backend` (`blood_ffi` | `blood_ndjson` | `rust_fallback`), `ffi_version`, and `ffi_calls`. `GET /v1/self-improve/{status,archive}`, `POST /v1/self-improve/cycle`, and `POST /v1/self-improve/restore/:id` run the **PSI-first** 4-phase pipeline plus governed **L1–L2 RSI** sandbox review with non-destructive undo restore (fail-closed `403` on L3+, weight rewrites, AIDE², live production, wallets, or credentials without explicit GO + cost cap).
- **Phase 2 SOTA Capabilities (Bi-Temporal KG, Conversation Extractor, Core Memory, Context Compiler & Preflight):** Bi-temporal `valid_from`/`valid_to`/`recorded_at`/`invalidated_at` intervals + `as_of` point-in-time queries on `/v1/recall/turbo` and `/v1/graph/snapshot`; `POST /v1/ingest/conversation` (`ADD`/`UPDATE`/`SUPERSEDE`/`NOOP` reconciliation); versioned mutable Core Memory Blocks (`GET/PUT /v1/core-memory`, `GET/PUT /v1/core-memory/:block`, `GET /v1/core-memory/:block/history`) and token-budgeted `POST /v1/context/pack`; native Rust + Blood **Hive Preflight** (`POST /v1/preflight/{route,check,record}`, `GET/PUT /v1/preflight/inventory`, hardened against `PF-1..PF-10` with host hook installation held for explicit GO).
- **Cortex & SOTA CLI Commands:** `pnpm hive turbo-recall`, `pnpm hive graph <snapshot|layout>`, `pnpm hive vault <sync|canvas|bases>`, `pnpm hive inbox <list|decide>`, `pnpm hive serendipity [list|discover]`, `pnpm hive blood status`, `pnpm hive self-improve <status|cycle|archive|restore>`, `pnpm hive ingest-conversation`, `pnpm hive core-memory <list|get|put|history>`, `pnpm hive context-pack`, `pnpm hive preflight <route|check|record|inventory>`.
- **Phase 3 SDKs, Adapters, UI & External Evaluations:**
  - **Vercel AI SDK Adapter (`packages/hive-sdk/src/ai-sdk.ts`):** `createHiveMemoryTools` and `prepareHiveSystemContext` for token-budgeted system prompt packing and Preflight-gated tool execution (`local_only` and `include_peers=false` defaults).
  - **Python SDK & Agent Adapters (`packages/hive-py/`):** `hive-mind-py` (Python `>=3.10`, Pydantic v2) with sync `HiveClient`, async `AsyncHiveClient`, WebSocket/SSE streaming, and drop-in LangGraph, CrewAI, and OpenAI Agents SDK adapters.
  - **Operator UI & WebGL2 10k Renderer (`/ui`):** Added PSI/RSI + Undo Archive tab (`11-self-improve-sota.js`), Core Memory / Context Pack / Preflight inspector, and WebGL2 instanced rendering (`04b-graph-webgl.js`, auto-enabled above `2,000` nodes with Canvas2D fallback; measured `1.5ms` draw time on `10,000` nodes / `20,000` edges in headless SwiftShader).
  - **External Retrieval Benchmarks (`benchmarks/external/sota-external-results.json`, `onnx:all-minilm-l6-v2` 384d + `blood_ffi`, retrieval-only without LLM judge):**
    - Official `LoCoMo` subset (`conv-26`, `419` turns, `93` QA): `blood_ffi` Evidence R@5 **`62.37%`**, R@10 **`70.97%`**, MRR@10 **`0.4441`** (vs FTS5 BM25+ R@5 `49.46%`, `+12.91 pts`).
    - Official `LongMemEval` subset (`35` stratified tasks across all 6 types + `5` abstention tasks, `434` turns): `blood_ffi` Turn R@1 **`63.33%`**, R@5 **`80.00%`**, R@10 **`90.00%`**, MRR@10 **`0.7231`** (vs FTS5 BM25+ R@10 `80.00%`, `+10.0 pts`).
    - Protocol-faithful synthetic suites: BEAM-style historical `as_of` R@1 **`100.0%`** (current-truth R@1 `58.33%`, supersession `50.0%`); STATE-Bench-style `/v1/context/pack` **`100.0%`** budget compliance (`87.06%` reduction at 256-token budget, `100.0%` key-fact retention); Preflight `0.0%` benign false positives (`50.0%` dup/negation trap block across unmatched verb aliases).
- **Benchmark Status:** All headline metrics in the Reproducible Benchmarks section below remain pinned to verified `v2.0.2` (`benchmarks/evidence-v2.0.2.json`). Cortex head-to-head recall and layout measurements are tracked separately once generated from release runs and are intentionally omitted here until verified.

---

## Verified Operational Workflows

### 1. Granular Federation Consent & Centralized Governed Outbound Audit

Federation is **disabled (`local_only`) by default**. Every governed outbound HTTP operation routes exclusively through `GovernedHttpClient` (`crates/hive-node/src/egress.rs`), enforcing granular consent (`allow_peer_recall`, `allow_fl_updates`, `allow_gossip`, `allow_peer_discovery`), atomic consent/dispatch revocation barriers, verified file-backed SQLite `--db` pre-send audit logging (rejecting missing stores, `:memory:`, and empty-path transient SQLite stores), strictly transactional single-row appends and explicit schema-versioned (`schema_migrations` v2) legacy migrations unconditionally validating every historical `egress_audit` row prior to commit (regardless of JSON whitespace or preexisting statistics), retention-protected `pending` audit rows, caller-visible error/warning propagation on tested HTTP and in-process audit failures, and cold-restart persistence (`store::tests::append_egress_audit_enforces_exact_single_row_and_transactional_rollback`, `store::tests::audit_migration_enforces_exact_rows_rolls_back_faults_and_recovers_idempotently`, `store::tests::pending_egress_audit_survives_retention_pressure_and_missing_rows_fail_loudly`, `node::tests::in_process_federated_recall_preserves_audit_failure_warning_and_degraded_state`, `api::tests::governed_egress_blocks_wire_requests_on_denial_startup_missing_store_revocation_and_audit_failure`, and `api::tests::v113_transient_store_concurrent_revocation_degraded_audit_and_restart_persistence`):

```bash
# Inspect current consent policy (defaults to mode="local_only", all 4 outbound gates false, strip_query_metadata=true)
pnpm hive consent status

# Opt into peer recall + discovery ONLY (FL updates and gossip remain false unless explicitly flagged)
pnpm hive consent explicit-opt-in
# Optional granular flags: pnpm hive consent explicit-opt-in --allow-fl --allow-gossip

# Recall strictly locally (default) vs explicitly including peers
pnpm hive recall "Postgres connection pool exhaustion fix"
pnpm hive recall "staging deploy WAL checkpointing" --include-peers

# Inspect monotonic lifetime egress totals (authorized attempted + HTTP 2xx confirmed) & recent audit rows
pnpm hive egress --limit 25
```

### 2. Anchored Verified Backup & Verified-Rollback Restore (Local Disk or NAS)

Snapshots use SQLite's native **Online Backup API** (WAL-safe while `hived` is running), write a **zero-plaintext** `manifest.json` signed with your node's Ed25519 key, authenticate a single in-memory `BackupManifest` through verification and restore (zero second manifest read), reject undeclared files, verify SHA-256 digests + SQLite `PRAGMA integrity_check` + isolated restore + live HNSW recall probe, and restore under an exclusive `.restore.lock` (propagating lock-release errors) using exclusively owned per-invocation staging directories (`fs::create_dir` + `O_EXCL` copy, preserving preexisting sibling scratch files untouched), strict metadata/sidecar/cleanup error reporting with exact residue paths, closed verification DB handles before rollback, and WAL-inclusive rollback verification (re-verifying recovered original DB SHA-256, `PRAGMA integrity_check == "ok"`, and logical table/row digest across WAL-resident committed transactions — or preserving `.hive-restore-rollback-*` intact on disk if rollback itself fails):

```bash
# Trigger a verified online backup via the running daemon (anchored to node's own Ed25519 key)
pnpm hive backup create --include-key

# Or create an offline/WAL-safe backup directly to a mounted NAS volume
./target/release/hived backup create \
  --node-id my-workstation \
  --db ~/.hive-mind/my-workstation.db \
  --out /Volumes/NAS/hive-backups \
  --include-key

# Verify any snapshot anchored to your expected Ed25519 public key (hex)
./target/release/hived backup verify \
  --snapshot /Volumes/NAS/hive-backups/<SNAPSHOT_DIR> \
  --expected-pubkey <NODE_ED25519_PUBKEY_HEX>

# Restore safely with exclusive locking, staged SHA-256 re-check, and verified rollback on failure
./target/release/hived backup restore \
  --snapshot /Volumes/NAS/hive-backups/<SNAPSHOT_DIR> \
  --db ~/.hive-mind/recovered.db \
  --expected-pubkey <NODE_ED25519_PUBKEY_HEX> \
  --force
```

### 3. Commercial Memory Governance & Enterprise Control Plane (`v2.0.2`)

```bash
# Server-side paginated & FTS5-searchable inspection across 100k+ memories (with 12-term score breakdown)
pnpm hive inspect --q "SQLite WAL" --limit 25

# Scan & resolve competing assertions non-destructively (supersede | merge | retain_both | defer | reverse)
pnpm hive contradictions scan
pnpm hive contradictions resolve <CONFLICT_ID> --action supersede --winner <WINNING_ID>

# Inspect provenance lineage (recorded_origin_unverified_truth) & revoke a compromised source transitively
pnpm hive provenance <ENGRAM_ID>
pnpm hive revoke-source <SOURCE_ID> --reason "retracted_document"

# Inspect matched-task & runtime ROI cost savings (JSON or CSV export)
pnpm hive roi --csv

# Export or import portable memories (hive-portable-v1, claude_code, cursor_rules, mem0_jsonl) with dry-run & rollback
pnpm hive migrate export --format hive_portable_v1 --privacy-ceiling local_only --out backup.hive.json
pnpm hive migrate import --format claude_code --file CLAUDE.md --dry-run

# Enterprise RBAC, Multi-Tenant, Tamper-Evident Audit Chain, Managed Fleet, k>=5 Analytics, Marketplace & /metrics
pnpm hive enterprise tenants create acme-eng --name "Acme Engineering"
pnpm hive enterprise keys create --tenant acme-eng --role operator --label ci-bot
pnpm hive enterprise audit verify
pnpm hive enterprise fleet drift
pnpm hive enterprise analytics --tenant acme-eng
pnpm hive enterprise marketplace list
pnpm hive enterprise metrics
```

---

## Reproducible Benchmarks & Hardware Qualification (`v2.0.2`)

Full version-pinned machine-readable evidence is published in [`benchmarks/evidence-v2.0.2.json`](./benchmarks/evidence-v2.0.2.json) (checked against the defined schema, corpus reconciliation, retrieval-metric inequalities, bounded integer domains, overflow-free relative-tolerance serial order-statistic elapsed-time polytope bounds with finite producer QPS cap, `--expected-queries 200`, defined cross-field validation of all 5 P1.1–P1.5 commercial audits + all 6 Enterprise/P2 audits, and `37` canonical thresholds by [`scripts/validate-evidence.py`](./scripts/validate-evidence.py), machine-reconciled for numerical consistency against this README via [`scripts/check-readme-reconciliation.py`](./scripts/check-readme-reconciliation.py), plus `190` regression mutations and `193` generated boundary/timing/type-safety property checks in [`scripts/verify-checkpoint.py`](./scripts/verify-checkpoint.py) during `.github/workflows/ci.yml` and `.github/workflows/release.yml`, and hashed in `SHA256SUMS.txt`; passing these defined checks does not constitute universal adversarial completeness — see [`benchmarks/PROTOCOL.md`](./benchmarks/PROTOCOL.md) for exact evaluation scope and independence boundaries), evaluated over three SHA-256 manifest-verified, project-authored corpora (`benchmarks/MANIFEST.sha256`):
- [`benchmarks/corpus/blind_v1.1.1.json`](./benchmarks/corpus/blind_v1.1.1.json) (`120` scenarios + `360` unique distractors)
- [`benchmarks/corpus/holdout_v1.1.2.json`](./benchmarks/corpus/holdout_v1.1.2.json) (`60` disjoint holdout scenarios + `180` fresh unique distractors; project-authored rather than third-party blind)
- [`benchmarks/corpus/conflicts_v1.2.0.json`](./benchmarks/corpus/conflicts_v1.2.0.json) (`100` labeled conflict pairs: `35` direct contradiction, `20` temporal supersession, `15` uncertain hypothesis, `30` no-conflict hard negatives)

Reproduce all `37/37` canonical release gates locally and run the evidence validator — or substitute your own independent external corpus via `--corpus` / `--holdout-corpus`:

```bash
cargo build --release -p hive-node -p hive-bench
./target/release/hive-bench --scale-max 100000 --e2e-n 100000 --min-e2e-n 100000 --queries 200 --hived-bin ./target/release/hived --check-thresholds --release-gate --json > /tmp/evidence.json
python3 scripts/validate-evidence.py /tmp/evidence.json 2.0.2 --manifest benchmarks/MANIFEST.sha256 --min-e2e-n 100000 --expected-queries 200
```

### 1. Scale, 75-Probe Accuracy & End-to-End HTTP Latency (`200` timed queries after `25` warmup)

Evaluated on `macos/aarch64` (Apple Silicon, 18 logical CPUs, release profile) against combinatorial distractors (`48` subsystems × `20` actions × `16` metric patterns × `12` environments), measuring **25 exact-ID needle probes** and **50 zero-sigil pure semantic-paraphrase probes**:

| Workload | Population (`N`) | Strategy | Latency (`macos/aarch64`, 18 CPUs) | Exact-ID R@5 (`25` probes) | Pure Semantic R@5 (`50` probes) |
|---|---:|---|---|---:|---:|
| Internal `local_auction` | `1,000` | `exact_f32` | `p50=1.39ms` · `p95=1.50ms` · `p99=1.54ms` (`719 QPS`) | `100.0%` | `100.0%` |
| Internal `local_auction` | `10,000` | `quantized_int8` | `p50=1.95ms` · `p95=2.10ms` · `p99=2.15ms` (`511 QPS`) | `100.0%` | `100.0%` |
| Internal `local_auction` | `50,000` | `hnsw_ann` | `p50=2.14ms` · `p95=2.27ms` · `p99=2.33ms` (`465 QPS`) | `100.0%` | `92.0%` |
| Internal `local_auction` | `100,000` | `hnsw_ann` | `p50=2.69ms` · `p95=2.99ms` · `p99=3.14ms` (`367 QPS`) | `100.0%` | `88.0%` |
| **End-to-End HTTP `POST /v1/recall`** | **`100,000`** *(live `/v1/status`-verified SQLite)* | `hnsw_ann` | **`p50=2.84ms` · `p95=3.20ms` · `p99=3.34ms` (`346 QPS`)** | **`100.0%`** | **`86.0%`** |

> **Hardware & Scope Qualification:** Single-machine loopback benchmark, not a multi-host distributed load test. Cold startup loading `100,000` persisted SQLite memories and rebuilding HNSW measured `10.0s` on Apple Silicon (`0 B` outbound egress in `local_only` mode; daemon version `2.0.2` and persisted `total_engrams == 100000` verified live via `/health` and `/v1/status`). Shared virtualized CI runners (`ubuntu-latest`) run `100,000` native + `10,000` E2E HTTP on PRs rather than `100,000` E2E HTTP; latency on virtualized hardware differs from Apple Silicon and should be benchmarked on your target deployment hardware.

### 2. Five-Arm Information-Parity Ablation Ladder (`1,000`-Resample Paired 95% Bootstrap CIs)

To avoid conflating query-side parity, document-side parity, and full system architecture lift, `hive-bench` evaluates **five arms** on the exact same active document population (using the zero-dependency 64-dim local embedder and uniform `Deep` SLA):

1. `Flat Text` — cosine similarity on query text only.
2. `HIVE Text` — HIVE system with query `tags=[]`, `desired_kind=None` *(system-level lift on text-only queries)*.
3. `Flat Struct` — cosine + identical query `tags` and `desired_kind` *(query-side parity)*.
4. `Flat EqDoc` — cosine + identical query `tags`/`kind` **plus** identical document-side `importance`, learned `q_value`, and `Contradicts` penalty *(document-side + query-side parity)*.
5. `HIVE Struct` — full HIVE engine *(hybrid lexical + relevance-gated MemRL + 2-hop spreading activation + stigmergy)*.

| Corpus | Metric | Flat Text | HIVE Text | Flat Struct | Flat EqDoc | **HIVE Struct** | HIVE vs Flat EqDoc MRR Lift (`95% CI`) |
|---|---|---:|---:|---:|---:|---:|---|
| **`blind_v1.1.1`** (`120` + `360` dist.) | Recall@1 | `30.8%` | `65.8%` | `71.7%` | `79.2%` | **`79.2%`** | `R@1 Δ = +0.0pp [-2.5, +2.5]` |
| **`blind_v1.1.1`** | Recall@5 | `58.3%` | `90.8%` | `82.5%` | `84.2%` | **`98.3%`** | — |
| **`blind_v1.1.1`** | **MRR@5** | `0.4281` | `0.7426` | `0.7708` | `0.8107` | **`0.8556`** | **`+0.0449` `[+0.0217, +0.0700]`** |
| **`holdout_v1.1.2`** *(disjoint, `60` + `180` dist.)* | Recall@1 | `35.0%` | `78.3%` | `71.7%` | `80.0%` | **`83.3%`** | `R@1 Δ = +3.3pp [+0.0, +8.3]` *(spans 0)* |
| **`holdout_v1.1.2`** *(disjoint)* | Recall@5 | `60.0%` | `98.3%` | `85.0%` | `86.7%` | **`100.0%`** | — |
| **`holdout_v1.1.2`** *(disjoint)* | **MRR@5** | `0.4561` | `0.8475` | `0.7714` | `0.8228` | **`0.8844`** | **`+0.0617` `[+0.0303, +0.0978]`** |

- **System-Level Text-Query Lift (`HIVE Text - Flat Text`):** `+0.3146` MRR (`[+0.2528, +0.3769]`) on `blind_v1.1.1`; `+0.3914` MRR (`[+0.2997, +0.4894]`) on disjoint `holdout_v1.1.2`.
- **Published Limitations, Category Concentration & Trade-Offs:**
  - On `multihop_causal` (disjoint symptom vs remediation vocabulary), `R@1 = 0.0%` while `R@5 = 90.0%` on `blind_v1.1.1` (`18/20` scenarios retrieve the remediation in Ranks `#2–#5`, `2/20` outside top 5; vs `0.0%–5.0%` for flat arms [`FlatTxt 0.0%`, `FlatStr 5.0%`, `FlatEqDoc 5.0%`]), and `R@5 = 100.0%` on `holdout_v1.1.2` (`10/10` in Ranks `#2–#5`; vs `0.0%–20.0%` for flat arms [`FlatTxt 0.0%`, `FlatStr 10.0%`, `FlatEqDoc 20.0%`]).
  - **Lift concentration & R@1 caveat:** The equal-document MRR@5 advantage is concentrated in `multihop_causal` (`+0.2567` blind, `+0.2533` holdout), while across the remaining 5 categories combined the equal-document MRR@5 difference is `+0.0025` on `blind_v1.1.1` and `+0.0233` on `holdout_v1.1.2`, and the paired 95% bootstrap CI for overall `Recall@1` spans zero on both corpora (`[-0.0250, +0.0250]` on `blind_v1.1.1`, `[+0.0000, +0.0833]` on `holdout_v1.1.2`). The recorded evidence therefore supports **improved associative and multi-hop retrieval on these evaluated tasks**, not universal retrieval or first-rank superiority.
  - **Authorship disclosure:** Both retrieval corpora and the `conflicts_v1.2.0.json` suite are project-authored and hash-locked in `benchmarks/MANIFEST.sha256`; they do **not** constitute third-party blind evaluation. External evaluators should run `hive-bench --corpus <external.json>` on independent private workloads (see [`benchmarks/PROTOCOL.md`](./benchmarks/PROTOCOL.md)).

### 3. Controlled Privacy, FL & Immune Audit (Recorded in `benchmarks/evidence-v2.0.2.json`)

- **Cross-Node Privacy Audit (`300` recalls / `2,400` bids):** `0` `LocalOnly` leaks · `0` raw PII/secret leaks · `0` query metadata leaks (`strip_query_metadata=true`) · `4` coarse DP centroids for `50` shareable cells (`max_cos_to_LocalOnly = 0.425`, `mean_DP_L2 = 0.501`). Empirical controlled-condition audit; see [PRIVACY.md](./PRIVACY.md) for exact scope and third-party audit caveats.
- **Byzantine FL Poisoning Defense (`Multi-Krum` / `TrimmedMean`):** `3/3` attacker rounds rejected (`100%`; cold-start bid margin `0.5112 → 0.5277`).
- **Digital Immune System:** Canary dry-run `passed=true` (`0` benign false positives, `1` rule added) · `1/1` first-contact peer injection blocked · scrubbed `STIX 2.1` (`4` objects) + `OSV 1.6.0` verified.

### 4. Commercial P1.1–P1.5 Verification Evidence (Recorded in `benchmarks/evidence-v2.0.2.json`)

| Commercial Capability | Verified Evidence (`benchmarks/evidence-v2.0.2.json`) |
|---|---|
| **P1.1 Memory Inspector (`100,000` SQLite + FTS5)** | `p50=7.99ms` · **`p95=30.33ms`** (`<500ms`) · `0` post-delete index leaks · `12` score terms |
| **P1.2 Contradiction Resolution (`100`-pair frozen corpus)** | **Precision `100.0%`** · **Recall `92.7%`** · Temporal `100.0%` · Hard-Neg `100.0%` |
| **P1.3 Provenance & Transitive Revocation** | **Citation support `100.0%`** (`32/32`) · `0` ext leaks · `0/0/0` rev leaks |
| **P1.4 Matched-Task ROI (`3` workflows, `10` tasks/workflow/arm, `30` tasks/arm, `90` total arm executions)** | **Modeled net cost `-75.3%`** vs no-mem (`-68.3%` vs flat RAG; HIVE op `$0.0165`) · Quality `+10.0pp` |
| **P1.5 Cross-Agent Migration (`hive-portable-v1`)** | **`10,002`-memory fixture bit-exact parity `100.00%`** (`143` edges across all `7` variants, `1`-ULP checked) · `6/6` canaries blocked (`0` leaks) · `0` widenings · cross-job ownership isolation + exhaustive `10,002`-ID rollback + cold restart · `3` external adapters |

### 5. Enterprise v2.0.2 & P2.1–P2.3 Verification Evidence (Recorded in `benchmarks/evidence-v2.0.2.json`)

| Enterprise / P2 Capability | Verified Evidence (`benchmarks/evidence-v2.0.2.json`) |
|---|---|
| **E1 Enterprise RBAC, OIDC `EdDSA` JWT & Revocation** | **`5` roles** (`14` denied `403`, `6` unauth `401`) · `3` query-token vectors `401` · key/JWT revocation `0.3ms`/`0.3ms` · `0` plaintext leaks · cold-restart persisted |
| **E2 Hard Multi-Tenant Isolation** | **`3` tenants** · `30` live HTTP recalls + FTS5 + ROI + migration + scoped revocations · **`0` cross-tenant leaks** · spoof/probe/cross-edge blocked · cold-restart isolated |
| **E3 Append-Only Tamper-Evident Audit Chain** | `25` SHA-256 + Ed25519 entries · `1` signed checkpoint · SQLite `UPDATE`/`DELETE` triggers active · **`4/4` offline tamper vectors detected** |
| **P2.1 Managed Fleet Administration (`1,000` nodes)** | **`1,000` Ed25519-signed nodes** (`865` compliant, `100/100` drifted, `25/25` offline, `10/10` revoked rejected) · `hb p95=0.02ms` · `drift=0.02ms` |
| **P2.2 Organizational Learning Analytics (`k >= 5`)** | Clamped `k=1 -> 5` · `3` large cohorts published · `4` small cohorts suppressed (`0` leaks) · `6` revoked excluded (`0` leaks) |
| **P2.3 Signed Commercial Marketplace & `/metrics`** | `5` Ed25519 manifests verified & installed · tampered sig/overbroad scope/bad SemVer/emergency revocation enforced · `12` Prometheus series RBAC-gated |

> **Honest Scope Caveats (P1.1–P1.5 & Enterprise v2.0.2):** Single-engram `inspect` score breakdowns report `score_context: "hypothetical_self_match"` (contrasted with `"actual_query"` on real recall bids). P1.2 reports `93%` four-class accuracy alongside `100.0%` binary precision / `92.7%` binary recall on the frozen 100-pair corpus. Provenance records carry `verification_status: "recorded_origin_unverified_truth"` (enforced fail-closed across ingest and portable import) — source URIs and signatures prove **recorded origin**, never factual truth. P1.4 ROI figures come from a deterministic controlled synthetic simulation harness (`3` workflows × `10` tasks/workflow/arm = `30` tasks/arm, `90` total arm executions) with explicit dated pricing and deducted HIVE operating costs — they do **not** establish demonstrated customer economics or audited third-party LLM invoices; operators should collect live workload telemetry via `POST /v1/analytics/roi/record` and `GET /v1/analytics/roi?format=csv`. P1.5 fixture parity (`100.00%` bit-exact) and exhaustive single-job `10,002`-ID rollback apply to the evaluated fixture; cross-job destination-ID ownership isolation (`migration_id_reservations`, insert-only SQLite persistence, and transactional `owner_migration_job_id` rollback checks) is separately verified across forward/reverse interleaved migrations, cold restarts, and out-of-band conflict probes. P1.5 credential filtering enforces the defined pattern scanner and 6-canary synthetic test contract as defense-in-depth rather than a universal secret-detection guarantee for arbitrary unknown formats. Enterprise v2.0.2 controls (`E1`–`E3`, `P2.1`–`P2.3`) are verified via live loopback HTTP & SQLite test/benchmark suites under controlled conditions; organizations deploying into regulated environments should commission an independent third-party security/compliance audit (see [PRIVACY.md](./PRIVACY.md) and [SECURITY.md](./SECURITY.md)).

---

## How It Works Under the Hood

```mermaid
flowchart LR
  subgraph Clients["AI Agents & Operator Control Plane"]
    MCP["Claude Code · Cursor · Grok · Claude Desktop (MCP stdio)"]
    CLI["Hive CLI & TypeScript SDK"]
    UI["Control Plane UI & Asserted 60s Tour (/ui)"]
  end

  subgraph Node["Sovereign HiveNode (hived — Rust + Tokio + Axum)"]
    API["REST + WebSocket + Centralized GovernedHttpClient (egress.rs)"]
    CORE["Micro-Actor Engine (Relevance-Gated MemRL + Hybrid HNSW/Rare-Token + Stigmergy)"]
    TIERS["Self-Evolving Tiers + Hard Switch + Nurse-Bee Consolidation"]
    IMMUNE["Guard-Bee Quarantine & Digital Immune Registry"]
    STORE["SQLite WAL + Anchored Verified-Rollback Backups + 0600 Ed25519 Key"]
  end

  subgraph Optional["Optional Opt-In Ecosystem (All Off by Default)"]
    OLLAMA["Local Ollama SLM (e.g. llama3.2:3b)"]
    FORAGE["Research Forager Swarm (Guard-Bee Gated)"]
    PEERS["Trusted Peer Nodes (Mutual Ed25519 + Replay Nonce + DP Gossip)"]
    INTEL["STIX 2.1 / OSV 1.6 / TAXII 2.1 / MISP"]
  end

  MCP & CLI & UI --> API
  API --> CORE
  CORE --> TIERS
  CORE --> STORE
  TIERS -.-> OLLAMA
  FORAGE -.->|"Untrusted Temp/Short"| IMMUNE
  IMMUNE --> CORE
  API -.->|"Single GovernedHttpClient + Durable SQLite Audit"| PEERS
  IMMUNE -.->|"Human-Approved, Scrubbed & Audited"| INTEL
```

| Core Subsystem | Location | Role |
|---|---|---|
| **Virtual Micro-Actor Memories** | `crates/hive-core/src/engram.rs` | Relevance-gated 12-feature utility policy `(theta_fed + delta_i) · x`, MemRL Q-values, spreading activation with ACT-R fan-in damping |
| **Hybrid HNSW + Rare-Token Index** | `crates/hive-core/src/hnsw.rs` | Incremental Rust `int8` HNSW ANN (Malkov & Yashunin Alg. 4) paired with a bounded O(1) discriminative token index |
| **Self-Evolving Tiers & Consolidation** | `crates/hive-core/src/tiers.rs`, `consolidator.rs` | Autonomous hysteresis evolution (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Archived` with autophagy) + 1-click `HardSwitch(Perm \| Temp)` + optional local Ollama Nurse-Bee distillation |
| **Centralized Egress & Verified Backups** | `crates/hive-node/src/egress.rs`, `crates/hive-core/src/backup.rs` | Encapsulated `GovernedHttpClient`, granular `FederationPolicy`, mandatory durable SQLite pre-send audit, and single-manifest verified-rollback SQLite Online Backups |
| **Strictly Defensive Immune System** | `crates/hive-core/src/security.rs`, `vaccine.rs`, `taxii.rs` | Mutual Ed25519 HTTP auth + replay nonces, Guard-Bee prompt-injection quarantine, Web-of-Trust peer co-signing, signed revocation, STIX 2.1 / OSV / TAXII / MISP |
| **Forager Swarm, SDK, MCP & CLI** | `packages/hive-{sdk,forager,mcp,cli}` | Zod-validated TS SDK, SSRF-hardened concurrent web foragers, native stdio MCP server, and `hive init / tour / consent / egress / backup` CLI |

---

## Additional Deployment Modes

### Minimal REST API Examples

```bash
# Store a memory (defaults to tier="short", privacy_tier="local_only")
curl -s http://127.0.0.1:7701/v1/ingest \
  -H 'content-type: application/json' \
  -d '{"content":"Enable SQLite WAL mode for concurrent daemon readers"}'

# Local-only recall (default: include_peers=false)
curl -s http://127.0.0.1:7701/v1/recall \
  -H 'content-type: application/json' \
  -d '{"query_text":"SQLite concurrent readers WAL mode"}'

# Stream MemRL task reward feedback (-1.0 to 1.0)
curl -s http://127.0.0.1:7701/v1/feedback \
  -H 'content-type: application/json' \
  -d '{"engram_id":"<ID>","reward":1.0}'

# Trigger verified online backup
curl -s -X POST http://127.0.0.1:7701/v1/admin/backup \
  -H 'content-type: application/json' \
  -d '{"include_key":false}'
```

### 3-Node Authenticated Docker Compose Mesh (Explicit `--federation-mode=mesh`)

```bash
docker compose up -d --build
```

Launches `hive-alpha` (`:7711`), `hive-beta` (`:7712`), and `hive-gamma` (`:7713`) with persistent SQLite volumes (`--db`), mutual Ed25519 auth (`--require-peer-auth`), explicit `--federation-mode=mesh`, and 5-second P2P gossip.

### Multi-Host Tailscale / LAN Peer Node

```bash
./scripts/install-node.sh \
  --node-id macbook-pro \
  --port 7701 \
  --peers http://<PRIMARY_TAILSCALE_IP>:7701
```

> When binding a non-loopback interface, always set `--api-token` or `HIVE_API_TOKEN`.

---

## Documentation & Community

- [PRIVACY.md](./PRIVACY.md) — Centralized `GovernedHttpClient` boundary, granular consent matrix, provenance/revocation boundaries, durability caveats, and honest limitations
- [docs/PORTABLE_FORMAT.md](./docs/PORTABLE_FORMAT.md) — Open `hive-portable-v1` migration schema, SHA-256 integrity, non-widening privacy contract & 3 external ecosystem connectors
- [SECURITY.md](./SECURITY.md) — Strictly defensive security model and vulnerability disclosure
- [CHANGELOG.md](./CHANGELOG.md) — Release history (`v1.0.0` → `v2.0.2`)
- [benchmarks/PROTOCOL.md](./benchmarks/PROTOCOL.md) — Benchmark methodology, authorship disclosure & validation protocol
- [benchmarks/evidence-v2.0.2.json](./benchmarks/evidence-v2.0.2.json) — Version-pinned 37-gate release evidence bundle (verified against the defined schema, retrieval, bounded-integer, serial-timing, commercial P1.1–P1.5, and Enterprise/P2 v2.0.2 checks by `scripts/validate-evidence.py` and reconciled for numerical consistency against this README by `scripts/check-readme-reconciliation.py`)
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development setup, testing requirements, and PR guidelines
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — Community standards
- [AGENTS.md](./AGENTS.md) — Engineering contract for AI coding agents & contributors

## License

Licensed under the [Apache License 2.0](./LICENSE).
