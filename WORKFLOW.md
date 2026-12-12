# Workflow: HIVE MIND Commercial & Enterprise Readiness
**Status:** active
**Objective:** Iterate with the independent critical evaluator agent (`gpt-6.3-astra`, High) through clean GitHub Release stopping points (`v1.1.1` → `v1.2.0` → `v2.0.0`), adhering strictly to PR branch protection rules on `main`.

## Phases

### Phase 1: v1.1.1 — Trust & Verification (Closing All Checkpoint #1 P0 Gaps) — in_progress
- [x] **1A Backup Hardening:** Anchored `--expected-pubkey` verification, zero-plaintext `manifest.json`, undeclared-artifact rejection, exclusive `.restore.lock`, equal `--force` key check, staged SHA-256 re-verification, automatic rollback on swap/parity failure (`3/3` backup tests passing).
- [x] **1B Granular Consent & Fail-Closed Egress Audit:** Separated `allow_peer_recall`/`allow_fl_updates`/`allow_gossip`/`allow_peer_discovery`, fail-closed pre-send SQLite audit + outcome/status tracking across all outbound HTTP routes (recall, discovery, FL, gossip, vaccine attest, revocation, TAXII, MISP), monotonic `egress_lifetime_stats`, serialized wire `fields_sent`.
- [x] **1C Zero-False-Positive UI/CLI Tours & Fail-Closed Installer:** Rewrote `/ui` & `hive tour` with balanced disposable notes, identical queries, hard assertions, measured egress delta, honest backup failure/skip states, and cleanup; hardened `scripts/install.sh` (hard-fail on bad SHA-256, pinned tag source builds, `/health` service+version verification) + `release.yml` `install.sh` asset bundling.
- [x] **1D Frozen Equal-Information Benchmark & Relevance-Gated Scoring:** Built external SHA-256 verified corpus (`benchmarks/corpus/blind_v1.1.1.json`, 360 unique distractors), 4 equal-info arms with 95% bootstrap CIs, dual 100k exact+semantic probes, and 100k persisted SQLite E2E HTTP benchmark; fixed query-independent prior dominance bug in `engram.rs`/`node.rs`; generated `benchmarks/evidence-v1.1.1.json` (`8/8` threshold gates green).
- [ ] **1E Ship `v1.1.1` & Evaluator Checkpoint #2:** Rebuild live `bills-mac` & 3-node Docker mesh, merge PR via `pr-automerge`, tag & publish GitHub Release `v1.1.1` + prebuilt binaries + `install.sh`, run Independent Evaluator Checkpoint #2.

### Phase 2: v1.2.0 — Commercial Release (All 5 P1s) — pending
- [ ] **2A** P1.1 Memory Inspection Dashboard (server-side 100k pagination/search `<500ms`, explainability, index-clean edit/pin/quarantine/forget/delete + audit).
- [ ] **2B** P1.2 Durable Contradiction Resolution workflow + labeled conflict benchmark (`≥90%` P / `≥85%` R).
- [ ] **2C** P1.3 Structured Source Citations & Provenance + revocation propagation across derived memories/caches/exports.
- [ ] **2D** P1.4 Real Matched-Task A/B Token & Cost Savings ROI Harness + runtime telemetry.
- [ ] **2E** P1.5 Lossless Cross-Agent Migration (`hive-portable-v1`, 3 ecosystems, 10k lossless round-trip).
- [ ] **2F** Ship `v1.2.0` PR + GitHub Release → **Evaluator Checkpoint #3 (target ≥75/100)**.

### Phase 3: v2.0.0 — Enterprise Release (P2 + Enterprise Controls) — pending
- [ ] **3A** Deny-by-default Enterprise Identity & RBAC (scoped keys/OIDC, instant revocation, zero query-string tokens).
- [ ] **3B** True Multi-Tenant Workspace Isolation across SQLite/HNSW/indexes/caches/WS/FL/backups/exports (negative + concurrency tests).
- [ ] **3C** Append-Only Tamper-Evident Hash-Chained Audit Log + checkpoint verification.
- [ ] **3D** Managed Fleet Administration (1,000-node scale test, policy drift, staged rollout/rollback, revocation).
- [ ] **3E** Privacy-Preserving Organizational Learning Analytics (k-anonymity) + Commercial Integration Marketplace + `/metrics`.
- [ ] **3F** Ship `v2.0.0` PR + GitHub Release → **Final Evaluator Sign-Off (target ≥90/100)**.

## Verified Findings (v1.1.1)
- `36/36` Rust tests (`31` `hive-core`, `5` `hive-node`), `6/6` TS tests (`hive-sdk`, `hive-forager`, `hive-mcp`), `pnpm hive demo`, `pnpm hive tour --auto`, fail-closed `install.sh` checksum rejection test, and live browser UI verification (`0` console errors, all 4 steps + cleanup green) passing.
- `benchmarks/evidence-v1.1.1.json`: `8/8` threshold gates passed — Text-Only Equal-Info MRR@5 `0.4281 → 0.7569` (`+0.3289`, 95% CI `[+0.2664, +0.3900]`), Structured Equal-Info MRR@5 `0.7708 → 0.8593` (`+0.0885`, 95% CI `[+0.0543, +0.1240]`), 100k persisted SQLite E2E HTTP `POST /v1/recall` `p50=3.16ms` / `p95=3.43ms` (`315 QPS`, exact@5=`100%`, pure semantic paraphrase@5=`90%`, `0 B` egress).
