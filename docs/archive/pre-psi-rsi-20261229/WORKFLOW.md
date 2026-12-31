# Workflow: HIVE MIND Commercial & Enterprise Readiness
**Status:** active
**Objective:** Iterate through independent critical evaluations and clean GitHub Release stopping points (`v1.1.8` → `v1.2.0`–`v1.2.6` → `v2.0.0` → `v2.0.2`), adhering strictly to PR branch protection rules on `main`.

## Phases

### Phase 1: v1.1.1 – v1.1.8 — Trust Invariant & Arithmetic Closure (Independent P0 Gate Closure) — done
- [x] **1A–1D Shipped & Audited (Checkpoints #2 – #2H):** Score progressed `32 -> 44 -> 59 -> 66 -> 70 -> 72 -> 76 -> 78 -> 79/100`. Immutable Releases `v1.1.5` (`480109779`)–`v1.1.8` (`480404467`, PR #33 `ca67c29`) preserved unmodified. **Checkpoint #2H UNCONDITIONAL GO for `v1.2.0`.**

### Phase 2: v1.2.0 → v1.2.6 — Commercial Release & Acceptance Closure (All 5 P1s) — done
- [x] **2A–2R Releases `v1.2.0`–`v1.2.6` Published & Unanimously Approved:** Immutable Releases `v1.2.0` (`480513787`) through `v1.2.6` (`488585174`, PR #40 `1dd84c9f`) preserved unmodified. Dual-Critic Checkpoint #3F returned **unanimous `GO FOR v2.0.0`** (Code Critic `96/100` GO; Security Auditor `0` Critical/High/Medium findings; live published binary verified).

### Phase 3: v2.0.0 → v2.0.2 — Enterprise Release & Final Dual-Critic Closure — in_progress
- [x] **3A–3F (`v2.0.0`):** Published immutable Release `v2.0.0` (`a900e8b6`, PR #41, ID `488625209`, preserved unmodified) and audited (`eval_v2_0_0.md`).
- [x] **3G–3H (`v2.0.1`):** Published immutable Release `v2.0.1` (`2e049f78`, PR #42, ID `488661833`, preserved unmodified) and audited (`eval_v2_0_1.md`: `0` Critical, Code Critic `78/100`, Security Auditor `78/100`).
- [x] **3I (`v2.0.2` Final Closure):** Closed all `N1`–`N9` & `NEW-H1`/`NEW-M1`–`NEW-M2`/`NEW-L1`–`NEW-L4` with permanent regression tests and fresh `benchmarks/evidence-v2.0.2.json` (`37/37` gates).
- [x] **3J (`v2.0.2` Merge):** Merged PR #43 (`25f0b4a`) into `main`.

### Phase 4: `feat/hive-cortex-rust-blood` — HIVE MIND Cortex (Rust + Blood + Obsidian + Canvas) — in_progress
- [x] **Wave 1 (`re-analyst`):** Workspace setup, Git SHA-256 branch `feat/hive-cortex-rust-blood`, REA `7.2.0` analysis (`ev_1e10017d...`, `ev_45bfb2a0...`, `ev_ca166771...`), dossiers (`mapme-dossier.md`, `obsidian-force-graph-dossier.md`), frozen API/RBAC/Blood contract (`integration-architecture.md`), `rea-evidence-summary.json`, and `anvil-audit-guide.md`.
- [ ] **Wave 2A (`rust-core`):** Rust Cortex core modules (`vault_sync`, `inbox`, `serendipity`, `turbo_recall`, `graph_layout`, `blood_bridge`, `credential_guard`), SQLite WAL tables, 10 new Axum routes, and fail-closed `route_required_permission()` RBAC mappings.
- [x] **Wave 2B (`blood-eng`):** Shipped `blood/hive-blood-engine/` (`blood 0.0.26`, `15/15` tests, `0` lint, `ndjson-v1` persistent `--daemon` supporting `ping`, `batch_hamming`, `batch_cosine_i8`, `rerank`, `layout`, `stats`, `quit`).
- [ ] **Wave 2C (`ui-graphics`):** High-DPI Barnes-Hut Canvas Cortex Graph tab + Vault/Inbox/Serendipity/Blood panels in `crates/hive-node/src/ui.rs` (zero inline `onclick=`, zero query-string tokens, zero MapMe branding).
- [ ] **Wave 2D (`mcp-sdk`):** Typed SDK methods (`packages/hive-sdk`), 9 MCP tools (`packages/hive-mcp`), and CLI subcommands (`packages/hive-cli`).
- [ ] **Wave 3 (`critic`):** Full Rust + TS + `hive-bench` + `hive demo` + Anvil (`quality`, `security`, `market audit`, black-box HTTP UAT on all 10 routes in local and `--enterprise-auth` modes).

## Local Verification Checks for `feat/hive-cortex-rust-blood`
- All checks in `AGENTS.md`: `cargo test --workspace`, `cargo build --workspace`, `pnpm install --frozen-lockfile`, `pnpm -r build`, `pnpm -r test`, `cargo run --release -p hive-bench`, `pnpm hive demo`.
- Anvil harness (`/Users/billwilson/projects/hive-cortex-work/Anvil/bin/anvil`, NEVER Foundry): `quality --scope diff --base-ref main`, `security`, `market audit`, `uat capture_http` + `revalidate`, `ship preflight`.
- Baseline `v2.0.2` reference retained: `benchmarks/evidence-v2.0.2.json` (`37/37` thresholds, `72/72` Rust tests, `12/12` TS tests).
