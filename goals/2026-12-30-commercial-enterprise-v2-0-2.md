<!-- ue:goal v1 -->
# Goal: HIVE MIND Commercial & Enterprise Readiness (v1.1.8 → v1.2.0–v1.2.6 → v2.0.0 → v2.0.2)

**Status:** active
**Phase:** iterating
**Current version:** v2.0.2 (Final Dual-Critic Closure implemented & locally verified across 37/37 canonical thresholds, 72/72 Rust tests, 12/12 TS tests, 191 fixture + 193 property validator checks, 32/32 verbatim README checks; closing all remaining High/Medium/Low findings from v2.0.1 audit)
**Empty review rounds:** 0
**Next review:** Independent Dual-Critic Final Sign-Off (Code Critic + Security Auditor + Live Published-Binary Enterprise Adversarial Harness) on published immutable Release v2.0.2 (target >= 90/100, 0 Critical/High/Medium)
**Schedule reviews:** per release checkpoint
**Set:** 2026-12-12

## Objective
> Update GitHub following upgrades at good stopping points. Adhere to the merger rules for PRs going to main. Continue working with the evaluator agent to get this project ready for commercial and enterprise use.

Multi-milestone commercial & enterprise delivery plan gated by independent adversarial reviews (user-approved fresh-context independent Code Critic + Security Auditor + live published-binary/validator harness path following expired Codex CLI refresh token):
1. **`v1.1.8` — Arithmetic Closure (PUBLISHED & PASSED):** Achieved `79/100`, `5/5` P0 PASS + Docs PASS at Checkpoint #2H (immutable Release `v1.1.8`, ID `480404467`, preserved unmodified) -> UNCONDITIONAL GO for `v1.2.0`.
2. **`v1.2.0` → `v1.2.6` — Commercial Release & Acceptance Closure (PUBLISHED & UNANIMOUS GO):**
   - Immutable Releases `v1.2.0` (`480513787`) through `v1.2.6` (`488585174`, PR #40 `1dd84c9f`, all preserved unmodified) closed all P1.1–P1.5 commercial blockers.
   - Checkpoint #3F achieved unanimous Dual-Critic **`GO FOR v2.0.0`** (Code Critic `96/100` GO; Security Auditor `0` Critical/High/Medium findings; live published binary passed).
3. **`v2.0.0` & `v2.0.1` — Enterprise Release & Hardening (PUBLISHED, IDs `488625209` & `488661833`, preserved unmodified):** Implemented E1–E3 + P2.1–P2.3 (`v2.0.0`), eliminated all Critical findings and closed 26/34 prior findings in `v2.0.1` (Code Critic `78/100`, Security Auditor `78/100`, `0` Critical, converging on 12 surgical residual/regression items).
4. **`v2.0.2` — Dual-Critic Final Closure:** Closes every remaining High, Medium, and Low finding (`N1`–`N9`, `NEW-H1`, `NEW-M1`–`NEW-M2`, `NEW-L1`–`NEW-L4`) — cross-tenant provenance/dangling-derivation/reconciliation/contradiction guards, safe initial-canary fleet rollback, exact `1x` `/metrics`, composite-PK zero-oracle `migration_jobs` (`404`), signed Ed25519 peer discovery/gossip GETs under `--enterprise-auth`, complete `ingested_by` anti-spoofing + `"unattributed"` fallback, fail-closed `PinnedOnlyResolver` (Rust) & pinned-IP single-lookup `@hive-mind/forager` (TS), pre-limit tenant egress filtering, zero inline `/ui` `onclick`, self-origin antibody verification, overflow-safe timestamp/TTL math, env-var `HIVE_API_TOKEN` in `install-node.sh`, fail-closed compliance audit logging, and live WS `1008` + 2-node enterprise federation integration tests → immutable Release `v2.0.2` → **Final Dual-Critic Sign-Off (target ≥90/100, 0 C/H/M)**.

## Versions
### v1.0.0 – v1.1.8 — Core Platform & Independent P0 Trust Closure (published immutable `v1.1.5`–`v1.1.8` preserved unmodified)
- [x] Shipped `v1.0.0` (`32/100`) through immutable `v1.1.8` (`79/100` CP2H, ID `480404467`, `5/5` P0 PASS -> UNCONDITIONAL GO for `v1.2.0`).

### v1.2.0 – v1.2.6 — Commercial Release & Acceptance Closure (published immutable `v1.2.0`–`v1.2.6` preserved unmodified)
- [x] `v1.2.0` (`480513787`) through `v1.2.6` (`488585174`, PR #40 `1dd84c9f`): Checkpoint #3F unanimous Dual-Critic **`GO FOR v2.0.0`** (`96/100` Code Critic + `0` Security Auditor findings).

### v2.0.0 – v2.0.1 — Enterprise Release & Hardening (published immutable IDs `488625209`, `488661833`, preserved unmodified)
- [x] Published immutable `v2.0.0` (PR #41) and `v2.0.1` (PR #42, `0` Critical findings; both critics `78/100`).

### v2.0.2 — Dual-Critic Final Closure (Published & Merged in PR #43)
- [x] Closed all `N1`–`N9` (Code Critic) and `NEW-H1`, `NEW-M1`–`NEW-M2`, `NEW-L1`–`NEW-L4` (Security Auditor) with permanent positive & negative regression tests (`72/72` Rust, `12/12` TS).
- [x] Generated `benchmarks/evidence-v2.0.2.json` (`37/37` canonical thresholds passed) and merged PR #43 (`25f0b4a`).

### Branch `feat/hive-cortex-rust-blood` — HIVE MIND Cortex (Rust + Blood + Obsidian Vault + Canvas Graph + PSI/RSI Doctrine)
**Branch Status:** active (Wave 1–3 complete; Wave 4 PSI/RSI doctrine + Preflight evaluation + hardening in progress; pre-doctrine undo archive saved at `docs/archive/pre-psi-rsi-20261229/GOAL.md`)
- [x] **Wave 1 (RE & Contracts):** Cloned reference targets, ran REA `7.2.0` (`analyze-javascript-application`) on `~/MapMe/dist`, `~/MapMe/web`, and `targets/force-graph/src`, wrote `mapme-dossier.md`, `obsidian-force-graph-dossier.md`, `integration-architecture.md`, `rea-evidence-summary.json`, and `anvil-audit-guide.md`.
- [x] **Wave 2A (`rust-core`):** Implemented `turbo_index`, `blood_bridge`, `graph_layout`, `vault`, `credential_guard`, `inbox`, `serendipity`, SQLite `v2.1.0_cortex` migration, all 10 Cortex routes + fail-closed `route_required_permission()` RBAC mappings, and 6-arm `benchmarks/cortex-head-to-head.json` (`83/83` Rust tests, `37/37` canonical thresholds).
- [x] **Wave 2B (`blood-eng`):** Implemented and verified `blood/hive-blood-engine/` (`538 KiB` native arm64 binary compiled with `blood 0.0.26`, `15/15` Blood tests + `0` lint findings, `ndjson-v1` persistent `--daemon` protocol: `ping`, `batch_hamming`, `batch_cosine_i8`, `rerank`, `layout`, `stats`, `quit`; `0.155 ms` RPC round-trip).
- [x] **Wave 2C (`ui-graphics`):** Implemented HIVE MIND Cortex high-DPI HTML5 Canvas graph + Vault/Inbox/Serendipity/Blood panels in `crates/hive-node/ui_assets/` & `crates/hive-node/src/ui.rs` with zero inline `onclick=`.
- [x] **Wave 2D (`mcp-sdk`):** Wired typed Zod SDK methods (`packages/hive-sdk`), new MCP tools (`packages/hive-mcp`), and CLI subcommands (`packages/hive-cli`) with integration tests.
- [x] **Wave 4A (`re-analyst` — `goal-bill`, Preflight Eval & PSI/RSI Doctrine):** Installed & SHA-256-verified `goal-bill` skill, completed evidence-backed `docs/reverse-engineering/preflight-evaluation.md` (verdict: native Rust + Blood integration, NOT Python vendoring), archived pre-edit `GOAL.md`/`WORKFLOW.md` under `docs/archive/pre-psi-rsi-20261229/`, and codified Bill's PSI-first / Governed RSI doctrine below.
- [ ] **Wave 4B (PSI/RSI Engine, Anvil Security=0 & Quality Modularization):** Implement `crates/hive-core/src/self_improve.rs` (`/v1/self-improve/status`, `/v1/self-improve/cycle`), achieve `anvil security` `PASS` (`0` critical/high/medium), eliminate `anvil quality` mediums across Cortex Rust/UI/TS modules, add `scripts/build-blood.sh`, and pass final independent Critic sign-off.

## Self-Improvement Doctrine (PSI-First + Governed RSI)

> **Core Principle:** **PSI comes first, RSI still runs.** Non-destructive undo snapshots are archived before replacing conflicting or duplicate doctrine (`docs/archive/pre-psi-rsi-20261229/`).

### 1. Proactive Self-Improvement (PSI) — 4-Phase Cycle
Every improvement cycle executes the four canonical PSI phases **before** RSI review:
1. **Guided Exploration** *(formerly "iterate")* — targeted, evidence-driven refinement within the current design basin to eliminate observed bottlenecks, defects, or user friction.
2. **Out-of-Basin Utility** *(formerly "novel")* — deliberate search beyond incremental local optima for high-leverage capabilities, tools, models, or architectures not yet present in the stack.
3. **Compositional Synthesis** *(formerly "chaining")* — combining verified primitives across modules/tools into higher-order workflows or unified engines (e.g., Rust `TurboIndex` + Blood `ndjson-v1` + Obsidian Vault + Preflight Gate).
4. **Quality-Gated Adoption** — every candidate must pass automated quality/security/benchmark gates AND preserve a non-destructive undo archive of any superseded or conflicting wording/config before adoption. **All PSI proposals remain in sandbox or draft PR; host installs and production activations stay exclusively with Bill.**

### 2. Governed Recursive Self-Improvement (RSI, L1–L2 Only)
- **Permitted Scope (L1–L2):** Bounded sandbox experimentation and measured updates to retrieval heuristics, skills, prompts, and memory hygiene — always tested and measured in sandbox before proposing adoption.
- **Fail-Closed Hard Blocks (NEVER executed without Bill's explicit GO + finite `cost_cap_usd > 0`):**
  - `level >= 3` autonomous self-modification
  - `weight_rewrite` (model weight edits / fine-tuning runs)
  - `aide_squared` (AIDE² — self-modifying improvement loops that alter the improvement loop itself)
  - `live_production` (first-time production deploys / host hook installs)
  - `wallet` (live financial / payment / on-chain spend)
  - `credentials` (minting, rotating, or widening access to live secrets/keys)

### 3. Reuse Escalation Rule
- **3× recurring task** → extract into a reusable **skill or script**.
- **3+ similar skills** → consolidate into a cohesive **plugin**.
- **Regular-use plugin** → promote into a first-class **project harness** capability (gated by Bill's GO).

## Work log
- 2026-12-12 — Completed v1.0.0 (`32/100`) through v1.1.3 (`70/100`).
- 2026-12-13 — Shipped v1.1.4–v1.1.8 (`79/100` CP2H GO) and immutable v1.2.0–v1.2.3 (`480513787`–`480843222`).
- 2026-12-18 — Published immutable `v1.2.4`–`v1.2.6` (`488585174`, CP3F unanimous GO for `v2.0.0`), immutable `v2.0.0` (`488625209`, PR #41), immutable `v2.0.1` (`488661833`, PR #42, `0` Critical), and implemented complete `v2.0.2` Dual-Critic final closure (`72/72` Rust, `12/12` TS, `37/37` gates).
- 2026-12-29 — Started `feat/hive-cortex-rust-blood` branch; completed Wave 1 REA static analysis (`ev_1e10017d...`, `ev_45bfb2a0...`, `ev_ca166771...`), dossiers, frozen HTTP/RBAC/WS/Blood integration contracts, and Anvil audit guide.
- 2026-12-29 — Installed `goal-bill` skill (SHA-256 verified), authored `docs/reverse-engineering/preflight-evaluation.md` (recommending native Rust+Blood integration over Python vendoring), archived pre-edit `GOAL.md`/`WORKFLOW.md` under `docs/archive/pre-psi-rsi-20261229/`, and codified Bill's PSI-first + Governed RSI (L1–L2) + 3× Reuse Escalation doctrine.
