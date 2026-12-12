<!-- ue:goal v1 -->
# Goal: HIVE MIND Commercial & Enterprise Readiness (v1.1.1 → v1.2.0 → v2.0.0)

**Status:** active
**Phase:** iterating
**Current version:** v1.1.1
**Empty review rounds:** 0
**Next review:** Evaluator Checkpoint #2 (on v1.1.1)
**Schedule reviews:** per release checkpoint
**Set:** 2026-12-12

## Objective
> Update GitHub following upgrades at good stopping points. Adhere to the merger rules for PRs going to main. Continue working with the evaluator agent to get this project ready for commercial and enterprise use.

Multi-milestone commercial & enterprise delivery plan gated by independent read-only adversarial reviews from `gpt-6.3-astra` (High):
1. **`v1.1.1` — Trust & Verification (P0 Hardening):** Close every Checkpoint #1 P0 defect (anchored rollback-safe backup/restore, granular consent & fail-closed pre-send egress audit, zero-false-positive UI/CLI tours, fail-closed version-pinned installer, frozen equal-information benchmark + E2E HTTP 100k daemon latency + relevance-gated scoring fix, honest docs & evidence bundle) → GitHub Release `v1.1.1` → **Evaluator Checkpoint #2**.
2. **`v1.2.0` — Commercial Release (All 5 P1s):** Server-side paginated 100k Memory Inspection Dashboard with explainability & guaranteed index-clean mutation, Durable Contradiction Resolution workflow (≥90% precision / ≥85% recall on labeled conflict corpus), Structured Source Citations & Provenance with revocation propagation, Real Matched-Task A/B Token & Cost Savings ROI Harness, and Lossless Cross-Agent Migration (`hive-portable-v1`, 3 agent ecosystems, 10k lossless round-trip) → GitHub Release `v1.2.0` → **Evaluator Checkpoint #3 (target ≥75/100)**.
3. **`v2.0.0` — Enterprise Release (All P2s + Enterprise Controls):** Deny-by-default Enterprise Identity & RBAC (instant revocation, zero query-string tokens), True Multi-Tenant Workspace Isolation across storage/HNSW/indexes/caches/events/FL/backups/exports, Append-Only Tamper-Evident Hash-Chained Audit Log, Managed Fleet Administration (1,000-node scale test + drift/staged-rollout/revocation), Privacy-Preserving Organizational Learning Analytics (k-anonymity), and Signed Commercial Integration Marketplace + `/metrics` Prometheus exporter → GitHub Release `v2.0.0` → **Final Evaluator Sign-Off (target ≥90/100)**.

## Versions
### v1.0.0 — Production Core, Security Audit, `/auto-improve`, Live Integrations & Astra UAT (live: 2026-12-12)
- [x] Full Rust + TS platform, 25/25 security findings resolved, Karpathy `/auto-improve`, live Ollama + 3-node Docker mesh, Claude/Grok/Cursor/Claude Desktop MCP wiring, Astra High UAT 8/8 PASS (PRs #1–#9, `eb03b5a`).

### v1.1.0 — Initial P0 Commercialization Foundation (live: 2026-12-12)
- [x] Local-only consent defaults, SQLite Online Backups, initial 120-scenario blind & 100k HNSW scale benchmark, cross-platform release binaries, `hive tour` & `/ui` tour, buyer-repositioned README (PRs #22–#23, `f5b91da`).
- [x] Independent Evaluator Checkpoint #1 completed (`44/100`, NO-GO for commercial release yet; identified concrete P0 verification gaps leading to `v1.1.1`).

### v1.1.1 — Trust & Verification (ready to PR/release: 2026-12-12)
- [x] **P0.4 Backup Identity Anchoring & Rollback-Safe Restore:** Zero-plaintext `manifest.json`, `--expected-pubkey` verification, undeclared-artifact rejection, exclusive `.restore.lock`, equal `--force` key protection, staged SHA-256 re-check, automatic swap-failure rollback (`3/3` backup unit tests passing).
- [x] **P0.3 Granular Consent & Fail-Closed Pre-Send Egress Audit:** Independent `allow_peer_recall`/`allow_fl_updates`/`allow_gossip`/`allow_peer_discovery` gates (`explicit_opt_in` keeps FL & gossip off), fail-closed pre-send SQLite audit + delivery `outcome`/`http_status` across ALL outbound HTTP routes (recall, peer discovery, FL, gossip, vaccine attestation, revocation, TAXII, MISP), monotonic `egress_lifetime_stats`, exact wire-derived `fields_sent`.
- [x] **P0.5 Zero-False-Positive UI & CLI Tours:** Balanced disposable notes, identical before/after queries with hard assertions, measured egress delta, genuine Rank #1 Q-flip, honest error/skip backup states, 1-click UI cleanup (`Archive Tour Notes`), live browser-verified on `http://127.0.0.1:7701/ui` (`0` console errors).
- [x] **P0.1 Fail-Closed Deterministic Installer:** `scripts/install.sh` hard-fails on SHA-256 mismatch (verified via live tampered-checksum test), pins source builds to exact `refs/tags/<tag>`, verifies `/health` `service=="hived"` + matching `version`; `release.yml` bundles `install.sh` + digest in `SHA256SUMS.txt`.
- [x] **P0.2 Frozen Equal-Information Benchmark & Relevance-Gated Scoring Fix:** External SHA-256 corpus (`benchmarks/corpus/blind_v1.1.1.json`, 360 unique distractors), 4 equal-info arms with 95% bootstrap CIs (`Text-Only MRR +0.3289 [+0.2664, +0.3900]`, `Structured MRR +0.0885 [+0.0543, +0.1240]`), 100k exact-ID (`100%`) + pure semantic-paraphrase (`90%`), live 100k persisted SQLite E2E HTTP `POST /v1/recall` (`p50=3.16ms`, `p95=3.43ms`, `315 QPS`, `0 B` egress), `8/8` threshold gates green, archived in `benchmarks/evidence-v1.1.1.json`.
- [ ] Merge `v1.1.1` PR via `pr-automerge`, publish GitHub Release `v1.1.1` + binaries + `install.sh`, and run **Evaluator Checkpoint #2**.

### v1.2.0 — Commercial Release (P1.1–P1.5) (next)
- [ ] P1.1 Server-side 100k Memory Inspection Dashboard + explainability + guaranteed index-clean mutation.
- [ ] P1.2 Durable Contradiction Resolution workflow + labeled conflict corpus (`≥90%` P / `≥85%` R).
- [ ] P1.3 Structured Source Citations & Provenance + revocation propagation.
- [ ] P1.4 Matched-Task A/B Token & Cost Savings ROI Harness + runtime telemetry.
- [ ] P1.5 Lossless Cross-Agent Migration (`hive-portable-v1`, 3 agent ecosystems, 10k lossless round-trip).
- [ ] Merge `v1.2.0` PR + GitHub Release `v1.2.0` → **Evaluator Checkpoint #3 (target ≥75/100)**.

### v2.0.0 — Enterprise Release (P2 + Enterprise Controls) (upcoming)
- [ ] Enterprise Identity & Deny-by-Default RBAC + Multi-Tenant Isolation + Tamper-Evident Hash-Chained Audit Log + Managed Fleet Administration (1k nodes) + Privacy-Preserving Organizational Learning Analytics + Signed Integration Marketplace + `/metrics` → GitHub Release `v2.0.0` → **Final Evaluator Sign-Off (target ≥90/100)**.

## Work log
- 2026-12-12 — Completed v1.0.0 (PRs #1–#9) and v1.1.0 (PRs #22–#23).
- 2026-12-12 — Ran Independent Evaluator Checkpoint #1 on v1.1.0 (`44/100`, NO-GO; 0 PASS / 2 PARTIAL / 3 FAIL on P0s).
- 2026-12-12 — Built & verified complete `v1.1.1` Trust & Verification hardening (`36/36` Rust tests, `6/6` TS tests, fail-closed `install.sh` test, live browser UI tour verification, `8/8` `hive-bench --check-thresholds` gates passing on 100k E2E HTTP + equal-info frozen blind corpus).
