<!-- ue:goal v1 -->
# Goal: HIVE MIND Commercial & Enterprise Readiness (v1.1.8 → v1.2.0–v1.2.6 → v2.0.0 → v2.0.1)

**Status:** active
**Phase:** iterating
**Current version:** v2.0.1 (Enterprise Security & Quality Hardening implemented & locally verified across 37/37 canonical thresholds, 70/70 Rust tests, 12/12 TS tests, 191 fixture + 193 property validator checks, 32/32 verbatim README checks; closing all 13 Code Critic and 14 Security Auditor findings from v2.0.0 audit)
**Empty review rounds:** 0
**Next review:** Independent Dual-Critic Final Sign-Off (Code Critic + Security Auditor + Live Published-Binary Enterprise Adversarial Harness) on published immutable Release v2.0.1 (target >= 90/100, 0 Critical/High/Medium)
**Schedule reviews:** per release checkpoint
**Set:** 2026-12-12

## Objective
> Update GitHub following upgrades at good stopping points. Adhere to the merger rules for PRs going to main. Continue working with the evaluator agent to get this project ready for commercial and enterprise use.

Multi-milestone commercial & enterprise delivery plan gated by independent adversarial reviews (user-approved fresh-context independent Code Critic + Security Auditor + live published-binary/validator harness path following expired Codex CLI refresh token):
1. **`v1.1.8` — Arithmetic Closure (PUBLISHED & PASSED):** Achieved `79/100`, `5/5` P0 PASS + Docs PASS at Checkpoint #2H (immutable Release `v1.1.8`, ID `480404467`, preserved unmodified) -> UNCONDITIONAL GO for `v1.2.0`.
2. **`v1.2.0` → `v1.2.6` — Commercial Release & Acceptance Closure (PUBLISHED & UNANIMOUS GO):**
   - Immutable Releases `v1.2.0` (`480513787`) through `v1.2.6` (`488585174`, PR #40 `1dd84c9f`, all preserved unmodified) closed all P1.1–P1.5 commercial blockers.
   - Checkpoint #3F achieved unanimous Dual-Critic **`GO FOR v2.0.0`** (Code Critic `96/100` GO; Security Auditor `0` Critical/High/Medium findings; live published binary passed).
3. **`v2.0.0` — Enterprise Release (PUBLISHED, ID `488625209`, preserved unmodified):** Implemented E1–E3 + P2.1–P2.3; independent Dual-Critic audit (`eval_v2_0_0.md`) returned Code Critic `65/100` & Security Auditor `35/100` (`NO-GO`, requiring `v2.0.1` security & quality hardening patch).
4. **`v2.0.1` — Enterprise Security & Quality Hardening Closure:** Closes every Critical, High, Medium, and Low finding from the `v2.0.0` Dual-Critic audit (mandatory peer-auth + restricted exempt routes under `--enterprise-auth`, complete multi-tenant isolation across feedback/mitosis/sleep/forage/contradictions/import/metrics/egress, tightened `tenant_admin` scope, fail-closed OIDC with `iss`/`aud` + live WS revocation, trusted-pubkey checkpoint verification + checkpoint triggers, atomic SQLite migration + composite PKs + injective revocation keys, signed fleet heartbeats + persisted policy versions, canonical marketplace scope allowlist + strict SemVer 2.0, `ingested_by` `k >= 5` attribution, IPv6 IMDS/DNS-pinning SSRF + `hive_ent_*`/JWT scrubbing, CLI/SDK/MCP/UI/workflow fixes) → immutable Release `v2.0.1` → **Final Dual-Critic Sign-Off (target ≥90/100, 0 C/H/M)**.

## Versions
### v1.0.0 – v1.1.8 — Core Platform & Independent P0 Trust Closure (published immutable `v1.1.5`–`v1.1.8` preserved unmodified)
- [x] Shipped `v1.0.0` (`32/100`) through immutable `v1.1.8` (`79/100` CP2H, ID `480404467`, `5/5` P0 PASS -> UNCONDITIONAL GO for `v1.2.0`).

### v1.2.0 – v1.2.6 — Commercial Release & Acceptance Closure (published immutable `v1.2.0`–`v1.2.6` preserved unmodified)
- [x] `v1.2.0` (`480513787`) through `v1.2.6` (`488585174`, PR #40 `1dd84c9f`): Checkpoint #3F unanimous Dual-Critic **`GO FOR v2.0.0`** (`96/100` Code Critic + `0` Security Auditor findings).

### v2.0.0 — Enterprise Release (published immutable ID `488625209`, preserved unmodified)
- [x] Implemented & published E1–E3 + P2.1–P2.3 via PR #41 (`a900e8b6`).
- [x] Audited by independent fresh-context Dual Critics (`eval_v2_0_0.md`): 13 Code Critic + 14 Security Auditor findings queued into `v2.0.1`.

### v2.0.1 — Enterprise Security & Quality Hardening Closure (Ready for PR #42, Immutable Release & Final Sign-Off)
- [x] Closed all `C1`–`C3`, `H1`–`H6`, `M1`–`M4`, `L1`–`L3` (Code Critic) and `C-01`–`C-03`, `H-01`–`H-05`, `M-01`–`M-06`, `L-01`–`L-04` (Security Auditor) with permanent positive & negative regression tests (`70/70` Rust, `12/12` TS).
- [x] Generated `benchmarks/evidence-v2.0.1.json` (`37/37` canonical thresholds passed).
- [ ] Merge PR #42, publish immutable Release `v2.0.1`, and obtain **Final Dual-Critic Sign-Off (≥90/100, 0 Critical/High/Medium)**.

## Work log
- 2026-12-12 — Completed v1.0.0 (`32/100`) through v1.1.3 (`70/100`).
- 2026-12-13 — Shipped v1.1.4–v1.1.8 (`79/100` CP2H GO) and immutable v1.2.0–v1.2.3 (`480513787`–`480843222`).
- 2026-12-18 — Published immutable `v1.2.4`–`v1.2.6` (`488585174`, CP3F unanimous GO for `v2.0.0`), published immutable `v2.0.0` (`488625209`, PR #41), audited `v2.0.0` with independent fresh-context Dual Critics, and implemented full `v2.0.1` enterprise security & quality hardening closure.
