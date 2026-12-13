# Workflow: HIVE MIND Commercial & Enterprise Readiness
**Status:** active
**Objective:** Iterate with the independent critical evaluator agent (`gpt-6.3-astra`, High) through clean GitHub Release stopping points (`v1.1.3` → `v1.2.0` → `v2.0.0`), adhering strictly to PR branch protection rules on `main`.

## Phases

### Phase 1: v1.1.1 – v1.1.3 — Trust Enforcement (Independent P0 Gate Closure) — in_progress
- [x] **1A v1.1.1 Shipped & Audited (Checkpoint #2):** Merged PR #24 (`b1cdd88`), published Release `v1.1.1`; Checkpoint #2 scored `59/100` (`+15`) and authorized `v1.1.2`.
- [x] **1B v1.1.2 Shipped & Audited (Checkpoint #2B):** Merged PRs #25–#26 (`1fba224`), published Release `v1.1.2`; Checkpoint #2B scored `66/100` (`+7`) and authorized narrowly scoped `v1.1.3 — Trust Enforcement` across 10 specific enforcement gaps.
- [x] **1C P0.3 File-Backed Durability, Atomic Consent Barrier & Zero Silent Audit Discards:** Enforced `PRAGMA database_list` + `journal_mode` + `symlink_metadata().is_file()` (rejecting `:memory:`/`""`/transient stores with 0 wire hits), atomic `dispatch_gate` + `consent_epoch` revocation barrier (verified concurrently with 0 wire hits), strict HTTP 503 propagation on blocked/post-send/ledger-read audit failures, and close-and-reopen ledger verification.
- [x] **1D P0.4 Complete Recovery I/O, Closed Verification Handle & WAL-Inclusive Rollback:** Replaced `.is_file()` & unchecked sidecar `let _ =` with `regular_file_exists_strict` / `remove_file_if_exists_strict`, captured WAL-inclusive rollback snapshots via SQLite Online Backup API + `compute_sqlite_logical_digest`, scoped verification DB handles strictly before rollback, and verified full fault matrix.
- [x] **1E P0.1/P0.2/P0.5 Exact Enforcement & Shared Fail-Closed Validators:** Exact `hived <semver>` token matching & strict top-level JSON validation in `install.sh`, 11-case `test-install.sh` (deceptive versions + nested JSON + real `1.1.0 -> 1.1.3` upgrade), full-schema `scripts/validate-evidence.py` + 8 negative fixtures, blocking `verify-ci-green` job in `release.yml`, mandatory `multihop_causal` + live `/v1/status` population + exact daemon version in `hive-bench`, exact `#2 -> #1` + `HiveHttpError(403)` + fresh audit delta correlation + negative fixtures in `tour.test.ts`, and complete doc reconciliation (`benchmarks/PROTOCOL.md`, `README.md`, `PRIVACY.md`, `CHANGELOG.md`, `GOAL.md`, `WORKFLOW.md`).
- [ ] **1F Ship `v1.1.3` & Pass Independent Evaluator Checkpoint #2C:** Rebuild live daemon & Docker mesh, merge PR via `pr-automerge`, wait for exact-commit `main` `CI/build` to complete `SUCCESS` BEFORE tagging `v1.1.3`, let `release.yml` validate CI + 100k evidence and publish Release `v1.1.3`, smoke-test published release install, and obtain Independent Evaluator Checkpoint #2C GO (`5/5` P0 PASS + Docs PASS) before opening `v1.2.0`.

### Phase 2: v1.2.0 — Commercial Release (All 5 P1s, ON HOLD pending Checkpoint #2C GO) — pending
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

## Local Verification Record (v1.1.3, pre-Checkpoint #2C)
- `42/42` Rust tests (`34` `hive-core`, `7` `hive-node`, `1` `hive-bench`), `9/9` TS tests (`hive-sdk`, `hive-forager`, `hive-cli` negative fixtures, `hive-mcp`), `8/8` evidence-validator negative fixture tests, `11/11` installer matrix cases (`scripts/test-install.sh`), `pnpm hive demo`, `pnpm hive tour --auto`, and `20/20` release-validated 100k benchmark gates (`benchmarks/evidence-v1.1.3.json`).
