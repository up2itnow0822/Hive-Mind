<!-- ue:goal v1 -->
# Goal: HIVE MIND Commercial & Enterprise Readiness (v1.1.2 → v1.2.0 → v2.0.0)

**Status:** active
**Phase:** iterating
**Current version:** v1.1.2
**Empty review rounds:** 0
**Next review:** Evaluator Checkpoint #2B (P0 closure verification on v1.1.2)
**Schedule reviews:** per release checkpoint
**Set:** 2026-12-12

## Objective
> Update GitHub following upgrades at good stopping points. Adhere to the merger rules for PRs going to main. Continue working with the evaluator agent to get this project ready for commercial and enterprise use.

Multi-milestone commercial & enterprise delivery plan gated by independent read-only adversarial reviews from `gpt-6.3-astra` (High):
1. **`v1.1.2` — Trust Closure (P0 Remediation):** Address every Checkpoint #2 finding (centralized `GovernedHttpClient` closing startup `--peers` bypass + mandatory durable SQLite audit + mechanical wire-field extraction, single-manifest verified-rollback backup restore preserving recovery copies on rollback failure, fail-closed wrong-version installer + 7-case CI matrix + mandatory release evidence, strict `#2 → #1` reranking demonstrations + negative fixtures, 5-arm equal-doc-signals ablation + unseen 60-scenario holdout + 75-probe 100k E2E HTTP + 19-gate `--release-gate`, honest claim reconciliation) → GitHub Release `v1.1.2` → **Evaluator Checkpoint #2B (target: 5/5 P0 PASS + Docs PASS)**.
2. **`v1.2.0` — Commercial Release (All 5 P1s, gated on Checkpoint #2B GO):** Server-side paginated 100k Memory Inspection Dashboard (`<500ms`), Durable Contradiction Resolution (`≥90%` P / `≥85%` R), Structured Source Citations & Provenance + revocation propagation, Matched-Task A/B Token & Cost Savings ROI Harness (target `≥20%` net cost reduction), and Lossless Cross-Agent Migration (`hive-portable-v1`, 3 ecosystems, 10k lossless round-trip) → GitHub Release `v1.2.0` → **Evaluator Checkpoint #3 (target ≥75/100 + zero failed mandatory gates)**.
3. **`v2.0.0` — Enterprise Release (All P2s + Enterprise Controls, gated on Checkpoint #3 GO):** Deny-by-default Enterprise Identity & RBAC (instant revocation, zero query-string tokens), True Multi-Tenant Workspace Isolation across storage/HNSW/indexes/caches/events/FL/backups/exports, Append-Only Tamper-Evident Hash-Chained Audit Log, Managed Fleet Administration (1,000-node scale test + drift/staged-rollout/revocation), Privacy-Preserving Organizational Learning Analytics (k-anonymity), and Signed Commercial Integration Marketplace + `/metrics` → GitHub Release `v2.0.0` → **Final Evaluator Sign-Off (target ≥90/100)**.

## Versions
### v1.0.0 — Production Core, Security Audit, `/auto-improve`, Live Integrations & Astra UAT (live: 2026-12-12)
- [x] Full Rust + TS platform, 25/25 security findings resolved, Karpathy `/auto-improve`, live Ollama + 3-node Docker mesh, Claude/Grok/Cursor/Claude Desktop MCP wiring, Astra High UAT 8/8 PASS (PRs #1–#9, `eb03b5a`). Evaluator reconstructed baseline: `32/100`.

### v1.1.0 — Initial P0 Commercialization Foundation (live: 2026-12-12)
- [x] Initial implementations of local-only defaults, online backups, 120-scenario blind & 100k HNSW benchmark, release binaries, tours, buyer README (PRs #22–#23, `f5b91da`).
- [x] **Evaluator Checkpoint #1:** `44/100` (NO-GO; 0 PASS / 2 PARTIAL / 3 FAIL on P0s; directed `v1.1.1`).

### v1.1.1 — Trust & Verification (live: 2026-12-12)
- [x] Anchored backup manifests, granular consent separation, relevance-gated scoring fix, frozen blind corpus, 100k E2E HTTP benchmark, release evidence asset bundling (PR #24, `b1cdd88`).
- [x] **Evaluator Checkpoint #2:** `59/100` (`+15`, NO-GO for v1.2.0 yet; 0 PASS / 4 PARTIAL / 1 FAIL on P0s; Docs FAIL; identified startup `--peers` bypass, unverified rollback error handling, wrong-version installer warning, non-strict rerank demo assertions, document-side baseline parity, and overbroad absolute wording; authorized focused `v1.1.2`).

### v1.1.2 — Trust Closure (implemented locally, awaiting PR/Release + independent Checkpoint #2B verification)
- [x] Engineering implementation & local acceptance suite verified (`38/38` Rust tests including zero-wire-hit egress negative tests and secondary rollback fault injection, `9/9` TS tests including negative demo assertion fixtures, `7/7` installer matrix cases, `19/19` `--release-gate` benchmark gates across 100k E2E HTTP + `blind_v1.1.1` + unseen `holdout_v1.1.2`).
- [ ] Merge `v1.1.2` PR via `pr-automerge`, publish GitHub Release `v1.1.2` + binaries + `install.sh` + mandatory `evidence-v1.1.2.json`, and pass **Independent Evaluator Checkpoint #2B** (independent PASS across all 5 P0 gates + Docs honesty before opening `v1.2.0`).

### v1.2.0 — Commercial Release (P1.1–P1.5) (gated on Checkpoint #2B GO)
- [ ] P1.1 Server-side 100k Memory Inspection Dashboard + explainability + guaranteed index-clean mutation.
- [ ] P1.2 Durable Contradiction Resolution workflow + labeled conflict corpus (`≥90%` P / `≥85%` R).
- [ ] P1.3 Structured Source Citations & Provenance + revocation propagation.
- [ ] P1.4 Matched-Task A/B Token & Cost Savings ROI Harness + runtime telemetry.
- [ ] P1.5 Lossless Cross-Agent Migration (`hive-portable-v1`, 3 ecosystems, 10k lossless round-trip).

### v2.0.0 — Enterprise Release (P2 + Enterprise Controls) (gated on Checkpoint #3 GO)
- [ ] Enterprise Identity & Deny-by-Default RBAC + Multi-Tenant Isolation + Tamper-Evident Hash-Chained Audit Log + Managed Fleet Administration (1k nodes) + Privacy-Preserving Organizational Learning Analytics + Signed Integration Marketplace + `/metrics`.

## Work log
- 2026-12-12 — Completed v1.0.0 (`32/100`), v1.1.0 (`44/100` CP1), and v1.1.1 (`59/100` CP2).
- 2026-12-12 — Implemented focused `v1.1.2 — Trust Closure` addressing all 6 Checkpoint #2 blockers; preparing PR #25, GitHub Release `v1.1.2`, and Independent Evaluator Checkpoint #2B.
