# Workflow: HIVE MIND Commercial & Enterprise Readiness
**Status:** active
**Objective:** Iterate with the independent critical evaluator agent (`gpt-6.3-astra`, High) through clean GitHub Release stopping points (`v1.1.2` → `v1.2.0` → `v2.0.0`), adhering strictly to PR branch protection rules on `main`.

## Phases

### Phase 1: v1.1.1 & v1.1.2 — Trust Closure (Independent P0 Gate Closure) — in_progress
- [x] **1A v1.1.1 Shipped & Audited (Checkpoint #2):** Merged PR #24 (`b1cdd88`), published Release `v1.1.1`; Checkpoint #2 scored `59/100` (`+15`) and authorized focused `v1.1.2 — Trust Closure` on 6 concrete blockers.
- [x] **1B Centralized Governed Egress (`egress.rs`):** Private `reqwest::Client` inside `GovernedHttpClient`, startup `--peers` routed through `OutboundGate::PeerDiscovery`, mandatory durable SQLite pre-send audit (`record_egress_durable`), mechanical wire-field derivation (`extract_wire_json_fields`), `confirmed_bytes_sent` migration, and receiver-observed zero-wire-hit negative test suite passing.
- [x] **1C Single-Manifest Verified-Rollback Restore (`backup.rs`):** Consumed exact verified `BackupManifest` in-memory, verified restored original DB/key SHA-256 + `PRAGMA integrity_check` in `execute_verified_rollback`, preserved rollback copies on secondary rollback failure (tested via fault injection).
- [x] **1D Fail-Closed Installer Matrix & Mandatory Release Evidence:** Hard-failed on existing wrong-version daemon, added 7-case CI matrix (`scripts/test-install.sh`), made version-matched `evidence-<TAG>.json` mandatory in `release.yml`.
- [x] **1E Zero-False-Positive Demonstrations & 5-Arm Holdout Benchmark:** Added strict `#2 → #1` reranking & HTTP 403 consent assertions + negative fixtures (`tour.test.ts`), added `flat_equal_doc_signals` parity arm + unseen 60-scenario `holdout_v1.1.2.json` + 75-probe 100k E2E HTTP + 19-gate `--release-gate` (`benchmarks/evidence-v1.1.2.json`).
- [ ] **1F Ship `v1.1.2` & Evaluator Checkpoint #2B:** Rebuild Docker mesh, merge PR via `pr-automerge`, publish GitHub Release `v1.1.2` + binaries + `install.sh` + `evidence-v1.1.2.json`, obtain Independent Evaluator Checkpoint #2B GO before opening `v1.2.0`.

### Phase 2: v1.2.0 — Commercial Release (All 5 P1s, gated on Checkpoint #2B GO) — pending
- [ ] **2A** P1.1 Memory Inspection Dashboard (server-side 100k pagination/search `<500ms`, explainability, index-clean edit/pin/quarantine/forget/delete + audit).
- [ ] **2B** P1.2 Durable Contradiction Resolution workflow + held-out conflict benchmark (`≥90%` P / `≥85%` R).
- [ ] **2C** P1.3 Structured Source Citations & Provenance + revocation propagation across derived memories/caches/exports.
- [ ] **2D** P1.4 Real Matched-Task A/B Token & Cost Savings ROI Harness (no memory vs flat RAG vs HIVE MIND, target `≥20%` net cost reduction).
- [ ] **2E** P1.5 Lossless Cross-Agent Migration (`hive-portable-v1`, 3 ecosystems, 10k lossless round-trip).
- [ ] **2F** Ship `v1.2.0` PR + GitHub Release → **Evaluator Checkpoint #3 (target ≥75/100 + zero failed mandatory gates)**.

### Phase 3: v2.0.0 — Enterprise Release (P2 + Enterprise Controls, gated on Checkpoint #3 GO) — pending
- [ ] **3A** Deny-by-default Enterprise Identity & RBAC (scoped keys/OIDC, instant revocation, zero query-string tokens).
- [ ] **3B** True Multi-Tenant Workspace Isolation across SQLite/HNSW/indexes/caches/WS/FL/backups/exports (negative + concurrency tests).
- [ ] **3C** Append-Only Tamper-Evident Hash-Chained Audit Log + checkpoint verification.
- [ ] **3D** Managed Fleet Administration (1,000-node scale test, policy drift, staged rollout/rollback, revocation).
- [ ] **3E** Privacy-Preserving Organizational Learning Analytics (k-anonymity) + Commercial Integration Marketplace + `/metrics`.
- [ ] **3F** Ship `v2.0.0` PR + GitHub Release → **Final Evaluator Sign-Off (target ≥90/100)**.

## Local Verification Record (v1.1.2, pre-Checkpoint #2B)
- `38/38` Rust tests (`32` `hive-core`, `6` `hive-node`), `9/9` TS tests (`hive-sdk`, `hive-forager`, `hive-cli` negative fixtures, `hive-mcp`), `7/7` installer matrix cases (`scripts/test-install.sh`), `pnpm hive demo`, `pnpm hive tour --auto`, live `bills-mac` upgrade migration + `/ui` browser tour, and `19/19` `--release-gate` benchmark gates (`benchmarks/evidence-v1.1.2.json`).
