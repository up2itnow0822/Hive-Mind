# Workflow: HIVE MIND Commercial & Enterprise Readiness
**Status:** active
**Objective:** Iterate with the independent critical evaluator agent (`gpt-6.3-astra`, High) through clean GitHub Release stopping points (`v1.1.4` → `v1.2.0` → `v2.0.0`), adhering strictly to PR branch protection rules on `main`.

## Phases

### Phase 1: v1.1.1 – v1.1.4 — Trust Closure (Independent P0 Gate Closure) — in_progress
- [x] **1A v1.1.1 Shipped & Audited (Checkpoint #2):** Merged PR #24 (`b1cdd88`), published Release `v1.1.1`; Checkpoint #2 scored `59/100` (`+15`) and authorized `v1.1.2`.
- [x] **1B v1.1.2 Shipped & Audited (Checkpoint #2B):** Merged PRs #25–#26 (`1fba224`), published Release `v1.1.2`; Checkpoint #2B scored `66/100` (`+7`) and authorized `v1.1.3`.
- [x] **1C v1.1.3 Shipped & Audited (Checkpoint #2C):** Merged PRs #27–#28 (`4c9d817`), published Release `v1.1.3`; Checkpoint #2C scored `70/100` (`+4`, **P0.5 PASS `9/10`**) and authorized narrowly scoped 9-item `v1.1.4 — Trust Closure`.
- [x] **1D v1.1.4 Local Trust Remediation Implemented (awaiting independent Checkpoint #2D):**
  - P0.3: Pending audit retention protection, missing-row / exact-affected-row error propagation, startup/in-process audit error handling, zero-sleep deterministic `watch` epoch consent revocation ack, and true cold-restart (`Weak::strong_count == 0`) persistence verification.
  - P0.4: Verification temp-cleanup failure reporting, strict pre-swap staging residue cleanup, and root-proof `ENOTDIR` metadata fault test.
  - P0.1: Authentic SHA-256-verified `v1.1.0` executable upgrade + SQLite schema/audit backfill proof in `scripts/test-install.sh`, plus exact `.github/workflows/ci.yml` main-push binding, immutable verified SHA propagation, and draft-before-publish in `.github/workflows/release.yml`.
  - P0.2: Observation-recomputed `scripts/validate-evidence.py` (exact ints, `[0,1]` bounds, distinct corpus roles, ordered CI bounds, arm-vs-lift consistency, 20/20 recomputed thresholds), 14-check `scripts/test-evidence-validator.py` (`1` valid + `13` malformed), reusable read-only `scripts/verify-checkpoint.py`, and `.expect(...)` on remaining `hive-bench` feedback calls.
  - Docs: Reconciled `README.md`, `PRIVACY.md`, `CHANGELOG.md`, `GOAL.md`, `WORKFLOW.md`, and `benchmarks/PROTOCOL.md`.
- [ ] **1E Ship `v1.1.4` & Obtain Independent Evaluator Checkpoint #2D GO:** Upgrade live daemon & Docker mesh to `1.1.4`, merge PR #29 via `pr-automerge`, wait for exact-commit `main` `CI/build` `SUCCESS` BEFORE tagging `v1.1.4`, let `release.yml` verify exact CI + build immutable SHA + validate evidence + publish draft->final Release `v1.1.4`, verify `scripts/verify-checkpoint.py 1.1.4 --check-github-release` + live release installer smoke test, and obtain **Independent Evaluator Checkpoint #2D GO (`5/5` P0 PASS + Docs PASS + `≥75/100`)** before opening `v1.2.0`.

### Phase 2: v1.2.0 — Commercial Release (All 5 P1s, ON HOLD pending Checkpoint #2D GO) — pending
- [ ] **2A** P1.1 Memory Inspection Dashboard (server-side 100k pagination/search `<500ms`, explainability, index-clean edit/pin/quarantine/forget/delete + audit).
- [ ] **2B** P1.2 Durable Contradiction Resolution workflow + held-out conflict benchmark (`≥90%` P / `≥85%` R).
- [ ] **2C** P1.3 Structured Source Citations & Provenance + revocation propagation across derived memories/caches/exports.
- [ ] **2D** P1.4 Real Matched-Task A/B Token & Cost Savings ROI Harness (no memory vs flat RAG vs HIVE MIND, target `≥20%` net cost reduction).
- [ ] **2E** P1.5 Lossless Cross-Agent Migration (`hive-portable-v1`, 3 ecosystems, 10k lossless round-trip).
- [ ] **2F** Ship `v1.2.0` PR + GitHub Release → **Evaluator Checkpoint #3 (target ≥75/100 + zero failed mandatory gates)**.

### Phase 3: v2.0.0 — Enterprise Release (P2 + Enterprise Controls, ON HOLD pending Checkpoint #3 GO) — pending
- [ ] **3A** Deny-by-default Enterprise Identity & RBAC (scoped keys/OIDC, instant revocation, zero query-string tokens).
- [ ] **3B** True Multi-Tenant Workspace Isolation across SQLite/HNSW/indexes/caches/WS/FL/backups/exports (negative + concurrency tests).
- [ ] **3C** Append-Only Tamper-Evident Hash-Chained Audit Log + checkpoint verification.
- [ ] **3D** Managed Fleet Administration (1,000-node scale test, policy drift, staged rollout/rollback, revocation).
- [ ] **3E** Privacy-Preserving Organizational Learning Analytics (k-anonymity) + Commercial Integration Marketplace + `/metrics`.
- [ ] **3F** Ship `v2.0.0` PR + GitHub Release → **Final Evaluator Sign-Off (target ≥90/100)**.

## Local Verification Record (v1.1.4, pre-Checkpoint #2D — awaiting independent evaluation)
- `43/43` Rust tests (`35` `hive-core`, `7` `hive-node`, `1` `hive-bench`), `9/9` TS tests (`hive-sdk`, `hive-forager`, `hive-cli` negative fixtures, `hive-mcp`), `14/14` evidence-validator fixture checks (`1` valid + `13` malformed), `4/4` independent malformed mutations rejected against real `benchmarks/evidence-v1.1.4.json` via `scripts/verify-checkpoint.py 1.1.4`, `11/11` installer matrix cases including authentic `v1.1.0 -> 1.1.4` binary upgrade & SQLite schema backfill (`scripts/test-install.sh`), `pnpm hive demo`, `pnpm hive tour --auto`, and `20/20` independently recomputed 100k release gates (`benchmarks/evidence-v1.1.4.json`).
