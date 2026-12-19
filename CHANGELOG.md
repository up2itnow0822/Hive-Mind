# Changelog

All notable changes to **HIVE MIND** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-18 — Enterprise Release (RBAC/OIDC, Multi-Tenant Isolation, Tamper-Evident Audit Chain, 1,000-Node Managed Fleet, `k >= 5` Learning Analytics, Signed Marketplace & Prometheus `/metrics`)

Major Enterprise & P2 release following unanimous Dual-Critic Checkpoint #3F `GO FOR v2.0.0` on published immutable Release `v1.2.6` (`1dd84c9f`, PR #40, ID `488585174`, preserved unmodified; Code Critic `96/100` GO; Security Auditor `0` Critical/High/Medium findings).

### Added
- **`E1` — Enterprise Identity, Scoped API Keys, `EdDSA` OIDC JWTs & Deny-by-Default RBAC (`crates/hive-core/src/enterprise*.rs`, `crates/hive-node/src/{enterprise_api,main}.rs`):**
  - Added `--enterprise-auth` (`HIVE_ENTERPRISE_AUTH`) and `--oidc-issuer-pubkey` (`HIVE_OIDC_ISSUER_PUBKEY`) CLI/env flags.
  - Implemented 5 strict deny-by-default roles (`viewer`, `auditor`, `operator`, `tenant_admin`, `fleet_admin`) with explicit route-to-permission enforcement across every REST, WebSocket, and `/metrics` endpoint (unmapped routes denied `403` and logged to `enterprise_audit_chain`).
  - Implemented `OsRng` scoped API keys (`hive_ent_*`, SHA-256 hashed at rest, zero plaintext persistence, non-escalation guard blocking `tenant_admin -> fleet_admin` minting) and RFC 8037 `EdDSA` OIDC JWT verification (rejecting `alg:none`, expired `exp`, future `nbf`, invalid base64url, and revoked `jti`), with sub-millisecond (`0.2ms`) persistent revocation across cold restarts.
  - Strictly rejected URL query-string credentials (`?token=`, `?api_key=`, `?access_token=`, etc.) with HTTP `401` and removed `?token=` from the `/ui` WebSocket client.
- **`E2` — Hard Multi-Tenant Isolation (`crates/hive-core/src/{engram,store,node,commercial}.rs`, `crates/hive-node/src/api.rs`):**
  - Added idempotent `enterprise_v2_0` SQLite migration indexing `tenant_id` across `engrams`, `contradiction_resolutions`, `revoked_sources`, `usage_telemetry`, and `migration_jobs`.
  - Enforced strict per-tenant isolation across HNSW/token recall, 2-hop spreading activation, SQLite + FTS5 inspection, direct ID access/mutations (`404`), contradiction detection/resolution, tenant-scoped source revocations, ROI telemetry/CSV, cross-agent migration export/import/resume, `MEMORY.md` bridge export, nurse-bee consolidation, graph links/derivations, and WebSocket `/v1/events` filtering.
- **`E3` — Append-Only Tamper-Evident Hash-Chained Audit Log (`crates/hive-core/src/{enterprise,enterprise_store}.rs`):**
  - Added `enterprise_audit_chain` (SHA-256 chain + Ed25519 signature per row, SQLite `BEFORE UPDATE` & `BEFORE DELETE` `RAISE(ABORT, ...)` triggers) and `enterprise_audit_checkpoints` (signed tip checkpoints), with live `/v1/enterprise/audit/verify` detecting byte edits, deleted rows, reordering, and tail truncation (`4/4` offline tamper vectors caught).
- **`P2.1` — Managed Fleet Administration (`crates/hive-core/src/enterprise_p2.rs`, `crates/hive-node/src/enterprise_api.rs`):**
  - Added fail-closed Ed25519 fleet node enrollment, signed policy bundles, staged `Canary -> Wave -> Full -> RolledBack` rollouts, heartbeat compliance & drift/offline detection, and fail-closed node revocation — benchmarked at `1,000` signed nodes (`hb p95 = 0.02ms`, `drift = 0.02ms`, `100/100` drifted, `25/25` offline, `10/10` revoked rejected).
- **`P2.2` — Privacy-Preserving Organizational Learning Analytics (`k >= 5`):**
  - Added `/v1/enterprise/analytics/learning` clamping requested `k_min` to a non-bypassable floor of `k >= 5`, suppressing all `< 5`-contributor cohorts (`0` small cohort leaks) and excluding revoked/deleted memories (`0` revoked leaks).
- **`P2.3` — Signed Commercial Integration Marketplace & Prometheus `/metrics`:**
  - Added 5 Ed25519-signed marketplace manifests with signature verification, least-privilege scope checks (blocking wildcard/admin scopes), SemVer compatibility enforcement, and emergency signed revocation disabling active installs and blocking reinstalls.
  - Added RBAC-gated `GET /metrics` exposing `12` Prometheus gauge/counter series (`MetricsRead` required).
- **UI, SDK, CLI, MCP & Verification Suite:**
  - Added 6th **"Enterprise Control Plane"** tab to `/ui` (whoami/tenant switcher, audit chain verify & checkpoint, fleet drift, `k >= 5` analytics, signed marketplace catalog).
  - Extended `@hive-mind/sdk` (`X-Hive-Tenant-Id` + 22 Enterprise methods), `@hive-mind/cli` (`hive enterprise <whoami|tenants|keys|audit|fleet|analytics|marketplace|metrics>`), and `@hive-mind/mcp` (`+4` Enterprise tools -> `22` MCP tools total).
  - Extended `hive-bench` (`37/37` canonical thresholds in `benchmarks/evidence-v2.0.0.json`), `scripts/validate-evidence.py`, `scripts/test-evidence-validator.py` (`191` fixture checks + `193` property checks), and `scripts/check-readme-reconciliation.py` (`32/32` verbatim checks).

## [1.2.6] - 2026-12-18 — Checkpoint #3E `CursorRules` Boundary & Frontmatter Closure (`NEW-1` Residual)

Surgical closure of the single remaining finding from Independent Dual-Critic Checkpoint #3E (`NEW-1` residual in `CursorRules` export metadata & frontmatter parser) on published immutable Release `v1.2.5` (`a5b86908`, PR #39, ID `488569014`, preserved unmodified; Code Critic `96/100` GO; Security Auditor confirmed `F5-OPEN`, `NEW-2`, `NEW-3`, `NEW-4` cleanly closed with 0 crashes across 18,500+ combined fuzz cases):

### Fixed & Hardened
- **`NEW-1` Residual (`crates/hive-core/src/migrate.rs`):**
  - Neutralized `"===MDC_BOUNDARY==="` recursively inside `sanitize_single_line_meta` (covering `tags`, `id`, and `provenance.source_id` in `CursorRules` frontmatter with explicit `metadata_escaping` `lossy_mappings`) as well as `sanitize_export_body` (also normalizing lone `\r` in `ClaudeCode` bodies).
  - Tightened `CursorRules` YAML frontmatter parsing to require a line break immediately after the opening `---` (`"---\n"` or `"---\r\n"`) and a standalone closing `\n---` line, preventing inline `---privacy_tier: federated_skill` from opening a frontmatter block.
  - Added direct regression assertions inside `v125_cp3d_revocation_canonicalization_export_injection_and_claude_parser_safety` covering `source_id = "x===MDC_BOUNDARY===---privacy_tier: federated_skill"`, `tags = ["a===MDC_BOUNDARY===b"]`, and inline `---key: val`.
- **Cleanups (`crates/hive-core/src/{commercial,node}.rs`, `docs/PORTABLE_FORMAT.md`):** Unified zero-allocation `strip_repeated_peer_prefix` (`eq_ignore_ascii_case("peer:")`) across `commercial.rs` & `node.rs`, and listed all 9 `MemoryKind` variants + non-optional `MemoryProvenance` in `docs/PORTABLE_FORMAT.md`.

## [1.2.5] - 2026-12-18 — Checkpoint #3D Security, Parser & Validator Closure (Published Immutable Release ID `488569014`; Checkpoint #3E: Code Critic 96/100 GO, Security Auditor Closed 4/5 + 1 Residual Fixed in `v1.2.6`)

Published immutable release (`a5b86908`, PR #39, exact-commit `main` CI `50404615241`, `Release Binaries` `50405216399`, `id=488569014`, `immutable: true`, preserved unmodified). Audited at Dual-Critic Checkpoint #3E (`eval_v1_2_5.md`: Code Critic `96/100` GO; Security Auditor closed `F5-OPEN`, `NEW-2`, `NEW-3`, `NEW-4` and caught the single residual `CursorRules` metadata boundary bypass closed in `v1.2.6`):

### Fixed & Hardened
- **`F5-OPEN` — Canonical Recursive Case-Insensitive `peer:` Normalization (`crates/hive-core/src/{commercial,node}.rs`):**
  - Replaced single-strip alias matching with `canonical_revocation_bare` (loop-trimming and stripping any number of case-insensitive `"peer:"` prefixes and lowercasing) applied symmetrically across `revoke_source`, `is_source_or_peer_revoked`, `reconcile_revoked_sources`, and legacy `revoked_sources` DB rows — blocking `peer:peer:<id>`, `peer: <id>`, `PEER:<id>`, and `<ID>` casing bypasses.
  - Updated `resolve_ingest_provenance` (`node.rs`) to trim and strip duplicate `peer:` prefixes before formatting `peer:<bare>`, preventing accidental `peer:peer:` creation.
- **`NEW-1` (`C3`) & `NEW-2` — Export Delimiter/Frontmatter Sanitization, Strictest-Wins Duplicate Privacy Keys & `ClaudeCode` Parser Panic Fix (`crates/hive-core/src/migrate.rs`):**
  - Sanitized single-line metadata values (`\r`/`\n`/`\t`/`"`/`|`/`[`/`]`) and block-boundary body markers (`## ` in `ClaudeCode`, `===MDC_BOUNDARY===` in `CursorRules`) on export with explicit `lossy_mappings`, preventing metadata/frontmatter injection from widening `LocalOnly` on re-import.
  - Hardened `ClaudeCode` and `CursorRules` import parsers with strictest-tier-wins (`PrivacyTier::min`) on duplicate `privacy`/`privacy_tier` keys, first-key-wins `.entry(...).or_insert(...)` on other metadata fields, `if lb < rb` guard eliminating the reversed-bracket slice panic (`## Fix ]broken[`), and `.filter(|s| !s.is_empty())` on empty `id:` metadata.
  - Added permanent unit test `v125_cp3d_revocation_canonicalization_export_injection_and_claude_parser_safety` covering all three Rust fixes.
- **`NEW-3` & `NEW-4` — ROI Sample-Size Reconciliation & Residual Validator Overflow/Str-Digits/Traversal Hardening (`scripts/{validate-evidence.py,test-evidence-validator.py}`):**
  - Reconciled `overall_no_memory`/`overall_flat_rag`/`overall_hive_mind.tasks_evaluated == roi_benchmark.matched_tasks_per_arm`.
  - Converted lift-mean arm comparisons through `to_finite_float` with finiteness guard (closing `10**308 - (-10**308)` `OverflowError`), gated `rsc * mgd` and `mtpa * 3` on `is_bounded_int` (closing `4*10**4299` `int_max_str_digits` `ValueError`), and replaced `lstrip("./")` with explicit `while norm.startswith("./")` in `normalize_manifest_key`.
  - Expanded `scripts/test-evidence-validator.py` to **`171` fixture checks** (`1` valid `v1.2.5` + `v1.1.8`–`v1.2.4` compat + `170` malformed) + `127` property checks.
- **Docs Polish (`docs/PORTABLE_FORMAT.md`):** Aligned `MigrationExportResponse`, `MigrationImportReport`, `MigrationLossyMapping`, and `MemoryProvenance` prose field names verbatim with `crates/hive-core/src/types.rs`.

## [1.2.4] - 2026-12-18 — Checkpoint #3C Security & Validator Closure (Published Immutable Release ID `488537777`; Checkpoint #3D: Code Critic 92/100 GO, Security Auditor 5 Findings Closed in `v1.2.5`)

Published immutable release (`53473403`, PR #38, exact-commit `main` CI `50398748728`, `Release Binaries` `50399425390`, `id=488537777`, `immutable: true`, preserved unmodified). Audited at Dual-Critic Checkpoint #3D (`eval_v1_2_4.md`: Code Critic `92/100` GO; published-binary harness `4/4` PASS; Security Auditor uncovered `F5-OPEN` + `NEW-1`–`NEW-4`, all closed in `v1.2.5`):

### Fixed & Hardened
- **`F1` & `F2`/`C2` — ROI Arithmetic Overflow/Zero-Division, Baseline Operating Cost, Missing-Field & Manifest-Key Hardening (`scripts/{validate-evidence.py,test-evidence-validator.py}`, `crates/hive-bench/src/commercial_bench.rs`):**
  - Eliminated uncaught `ZeroDivisionError` (`hive_infra_usd_per_1k_ops = 5e-324`) and `OverflowError` (`hive_operating_cost_usd = 1.7e308` -> `round(inf)`) in `validate-evidence.py` via bounded `[1e-9, 1000.0]` pricing ranges, finite `implied_ops <= MAX_U64`, and guarded arithmetic.
  - Set `flat_rag` `hive_operating_cost_usd` to conservative `0.0` in `commercial_bench.rs` (preserving legacy `v1.2.0`–`v1.2.3` backward compatibility in `validate-evidence.py`), enforced `hive_operating_cost_usd == 0.0` on baseline arms (`no_memory` and `v1.2.4+` `flat_rag`), enforced strictly positive `hive_operating_cost_usd > 0.0` on EVERY individual `hive_mind` workflow arm (not only overall), fixed gross savings validation to `no_memory.llm_cost_usd - hive_mind.llm_cost_usd`, required explicit `total_cached_input_tokens` and `total_embedding_tokens` (no missing-as-zero), and enforced exact normalized manifest key `benchmarks/corpus/conflicts_v1.2.0.json` on `contradiction_audit.corpus_path`.
  - Expanded `scripts/test-evidence-validator.py` to **`166` fixture checks** (`1` valid `v1.2.4` + `v1.1.8`–`v1.2.3` compat + `165` malformed permanently locking in all CP3C findings) + `127` property checks.
- **`F3`/`C1` & `F4` — Canonical Trimmed Migration IDs & Ambiguity-Safe Legacy Backfill (`crates/hive-core/src/{migrate,store,commercial}.rs`):**
  - Rejected untrimmed `engram.id` and `edge.target_id` in `validate_portable_bundle`, trimmed external importer IDs (`CursorRules`, `Mem0Jsonl`), and normalized `raw_id = item.id.trim()` across the entire `import_migration` loop with fail-closed `ok_or_else` instead of `.unwrap_or_else`, preventing whitespace-padded IDs from bypassing `migration_id_reservations` or breaking resume.
  - Hardened `store.rs` `migration_ownership_v1` legacy backfill to fail closed on corrupt `migration_jobs.payload_json` and count ALL non-rolled-back job claimants per `eid`, only assigning `owner_migration_job_id` when a single unambiguous claimant exists (`owners.len() == 1`).
- **`F5` — Symmetric `peer:` / Raw Source Revocation & Admission (`crates/hive-core/src/commercial.rs`):**
  - Unified `revocation_identity_aliases(raw)` across both `is_source_or_peer_revoked` and `revoke_source` so revoking either `peer:<id>` or raw `<id>` symmetrically revokes and blocks matching `provenance.source_id` and `source_peer` in both forms.
- **`C3` — End-to-End Export `--privacy-ceiling` & Portable Schema Doc Parity (`crates/hive-core/src/{migrate,commercial}.rs`, `crates/hive-node/src/api.rs`, `packages/hive-{sdk,cli,mcp}`, `docs/PORTABLE_FORMAT.md`):**
  - Implemented `export_memories_with_ceiling` and `export_migration_with_ceiling` across all 4 export formats (`hive_portable_v1`, `claude_code`, `cursor_rules`, `mem0_jsonl`) wired through `POST /v1/migrate/export` (`max_privacy_tier` / `privacy_ceiling`), TypeScript SDK `exportMigration`, CLI `hive migrate export --privacy-ceiling`, and MCP `hive_migrate`, clamping exported `privacy_tier` downward with explicit `lossy_mappings`.
  - Bounded portable edge weights to `[0.0, 2.0]` matching `link_engrams` and updated `docs/PORTABLE_FORMAT.md` schema snippet to match `PortableBundleV1` verbatim.
  - Added permanent Rust unit (`v124_cp3c_whitespace_ids_ambiguous_legacy_backfill_symmetric_revocation_and_export_ceiling`) and authenticated HTTP regression coverage.

## [1.2.3] - 2026-12-13 — Cross-Job Migration Ownership & Evidence Validator Closure (Published Immutable Release ID `480843222`; Checkpoint #3C: Code Critic 86/100 GO, Security Auditor 5 Findings Closed in `v1.2.4`)

Published immutable release (`2767763b`, PR #37, exact-commit `main` CI `49167876836`, `Release Binaries` `49168268578`, `id=480843222`, `immutable: true`, preserved unmodified). Independently audited at Dual-Critic Checkpoint #3C (`eval_v1_2_3.md`: Code Critic `86/100` LGTM; published-binary harness `4/4` interleaved migration/rollback/cold-restart scenarios + `8/8` immutable releases + `18/18` probes PASS; Security Auditor uncovered 5 verified findings `F1`–`F5` + Code Critic `C3`, all closed in `v1.2.4`):

### Fixed & Hardened
- **`B10` — Durable Cross-Job Migration Ownership Isolation, Insert-Only Persistence & Ownership-Safe Rollback (`crates/hive-core/src/{engram,store,node,commercial}.rs`, `crates/hive-node/src/api.rs`, `crates/hive-bench/src/{commercial_bench,main}.rs`):**
  - Added durable `engrams.owner_migration_job_id TEXT` column/field and `migration_id_reservations (engram_id TEXT PRIMARY KEY, job_id TEXT NOT NULL, created_at INTEGER NOT NULL)` table (with idempotent `migration_ownership_v1` backfill migration on existing SQLite DBs) loaded into `HiveNode::migration_reservations` on startup.
  - Multi-chunk `in_progress` imports reserve all planned non-duplicate destination IDs in SQLite inside the same transaction as Chunk 1 (`persist_migration_batch_atomic`), and competing fresh migrations check both persisted `engrams` and active `migration_id_reservations` (plus active `in_progress` jobs), safely remapping away from reserved future IDs instead of stealing another job's planned destination.
  - Replaced migration record upserts with strict **insert-only** transactional persistence (`insert_new_migration_engram_in_tx` — plain `INSERT INTO engrams` with NO `ON CONFLICT DO UPDATE`) that verifies destination non-occupancy, reservation ownership, and `owner_migration_job_id == job_id` inside the SQLite transaction, releasing a job's reservations atomically upon completion or rollback.
  - Hardened `rollback_migration_job` and `rollback_migration_atomic` to verify exclusive `owner_migration_job_id == job_id` inside the SQLite transaction BEFORE modifying or deleting any record (refusing foreign-owned or non-migration records fail-closed with `HiveError::Security`).
  - Fixed the previous `v122_bound_resume` test to execute an actual intervening competing import and added permanent core (`v123_interleaved_migration_ownership_cold_restart_reverse_rollback_and_fail_closed`), authenticated loopback HTTP (`v123_authenticated_http_interleaved_migration_ownership_and_rollback`), and P1.5 benchmark (`interleaved_cross_job_isolated`, `interleaved_reverse_rollback_verified`, `out_of_band_conflict_rejected`) regressions asserting **actual surviving content** across forward/reverse interleaved rollbacks, partial rollback reservation release, true cold restarts, and out-of-band conflict/tampering rejections.
- **`B01` — Evidence Validator Domain, Calendar-Date, Uniqueness, Fixture Consistency & Type-Safety Hardening (`scripts/{validate-evidence.py,test-evidence-validator.py,verify-checkpoint.py}`):**
  - Closed all 9 Checkpoint #3B findings (`N01`–`N09`): enforced exact unique-canary `fts_hits_before_delete == 1` (`P1.1`), strict `[0.0, 1.0]` probability domain + `1e-12` tolerance before comparisons on `precision`/`recall`/`f1`/`temporal`/`uncertain`/`no_conflict`/`citation_support_accuracy` (`P1.2`–`P1.3`), exact fixture bounds `external_recalls_checked == 16 <= cited_memories_tested`, `manual_unknown_labeled == 8`, `revoked_primary_count == revoked_sources_count`, and `revoked_derived_count == revoked_sources_count * multigen_depth` (`P1.3`), real calendar date validation via `datetime.date.fromisoformat` + `cached_input <= input` + `1e-6` weighted latency check (`P1.4`), exact `1.0` parity, `1 <= contradictions_compared <= round_trip_records`, unique 7-string `edge_types_verified` checked BEFORE `set(...)` (preventing `TypeError: unhashable type: 'dict'`), and `strict_v123` interleaved-ownership fields (`P1.5`), plus fixed non-dict `or {}` attribute-error hazards in core retrieval validation.
  - Expanded `scripts/test-evidence-validator.py` to **`157` fixture checks** (`1` valid `v1.2.3` + `v1.1.8`/`v1.2.0`/`v1.2.1`/`v1.2.2` compat + `156` malformed permanently locking in all 55 historical & CP3B independent mutations) + **`127` boundary/timing/malformed-type property checks**; verified `0` uncaught exceptions across `9,171` recursive malformed JSON fuzz inputs.
- **`B12` — Honest Scope Reconciliation:** Reconciled all 7 docs (`docs/PORTABLE_FORMAT.md`, `README.md`, `PRIVACY.md`, `benchmarks/PROTOCOL.md`, `CHANGELOG.md`, `GOAL.md`, `WORKFLOW.md`) distinguishing evaluated regression coverage from universal completeness, frozen fixture parity from general workload proof, persisted remap continuity from exclusive cross-job ownership, exhaustive single-job rollback from cross-job rollback safety, and synthetic modeled ROI from demonstrated customer economics.

## [1.2.2] - 2026-12-13 — Commercial Acceptance Closure (Published Immutable Release ID `480711216`; Checkpoint #3B: 79/100 NO-GO — Remaining 3 Items Closed in `v1.2.3`)

Published immutable release (`9999fd0d`, PR #36, exact-commit `main` CI `49149399066`, `Release Binaries` `49149776934`, `id=480711216`, preserved unmodified). Audited at Independent Evaluator Checkpoint #3B (`79/100`, `+8`, NO-GO; 9/12 findings closed including `B03`, `B05`, `B09`; 29/29 historical validator mutations rejected; all 60 Rust, 10 TS, 11 installer, offline checkpoint, demo, tour, and authenticated published-binary checks passed; zero P2 scope creep; remaining 3 items [`B10` cross-job migration ownership, `B01` 8 fresh commercial validator mutations + 1 malformed-type exception, `B12` scope wording] closed in `v1.2.3`):

### Fixed & Hardened
- **`B01` — Complete Commercial Evidence Semantic Invariants (`scripts/{validate-evidence.py,test-evidence-validator.py,check-readme-reconciliation.py}`):**
  - Closed all 6 independent Checkpoint #3A validator bypasses and enforced systematic cross-field invariants across all 5 commercial sections: `fts_hits_before_delete <= persisted_engrams` and exact E2E population equality + 120-query contract (`P1.1`); coherent revocation counts (`revoked_primary_count >= revoked_sources_count`, `revoked_derived_count >= revoked_sources_count * multigen_depth`) & `peer_cross_identity_blocked` (`P1.3`); finite strictly positive `mean_latency_ms` with task-weighted overall reconciliation, exact distinct required workflow set (`architecture_continuity`, `cross_session_debugging`, `incident_remediation`), retry sums, `cost_per_successful_task_usd`, infra-ops rate reconciliation, ISO `effective_date`, and honest simulation caveat (`P1.4`); positive+negative credential controls (`secrets_blocked_on_export >= canary_records_planted >= 6` & `0` leaks), finite positive `elapsed_ms`, bit-exact 7-variant parity, bound-resume guards, and exhaustive `10,002`-ID rollback fields (`P1.5`).
  - Expanded `scripts/test-evidence-validator.py` to **`133` fixture checks** (`1` valid `v1.2.2` + `v1.1.8`/`v1.2.0`/`v1.2.1` compat + `132` malformed permanently locking in all 29 CP3 + CP3A independent mutations plus 12 `v1.2.2` semantic mutations) + `56` generated boundary/property checks; verified `864/865` single-leaf commercial tamper mutations rejected (only free-text `pricing.model_name` non-empty label excepted).
- **`B10` — Fail-Closed Cryptographically Bound Resumable Imports (`crates/hive-core/src/commercial.rs`):**
  - Rejected persisted legacy or unbound jobs missing a valid 64-hex `payload_sha256` fail-closed on resume.
  - Rejected fresh imports supplying a nonzero `resume_offset` without an existing bound job fail-closed.
  - Persisted the complete precomputed full-bundle `id_mappings` across `0..total_records` durably at chunk 1 (`offset == 0`) and required resumed chunks to reuse those persisted bindings verbatim (failing closed on any missing binding), verified across colliding IDs and true cold SQLite restarts (`Weak::strong_count == 0`).
- **`B05` — Consistent Cross-Identity Provenance & Peer Admission (`crates/hive-core/src/{commercial,node}.rs`):**
  - Unified explicit provenance and separately supplied `source_peer` (bare `<peer>` or canonical `peer:<peer>`) under `check_provenance_and_peer_admission` and `revoke_source`, rejecting revoked peers even when paired with distinct benign explicit provenance (and vice versa) before any RAM, SQLite, or index write.
  - Converted public `HiveNode::ingest_fast_bulk` to return `HiveResult<String>` fail-closed, eliminating its silent `manual:unknown` fallback.
  - Extended startup `reconcile_revoked_sources()` to repair residual `source_peer`, `abstract_form`, tags, `location`, or `source_uri` even on already-redacted records.
- **`B03` & `B09` — Bit-Exact 7-Variant Edge Parity, 1-ULP Sensitivity & Exhaustive 10,002-ID Rollback Proof (`crates/hive-core/src/{store,node,commercial}.rs`, `crates/hive-bench/src/{commercial_bench,main}.rs`):**
  - Upgraded `canonical_sorted_edges` and P1.5 `q_value` verification to exact `f32::to_bits()`, exercised all **7** `EdgeType` variants (`Associates`, `Causes`, `Refines`, `DerivedFrom`, `Contradicts`, `CoUseful`, `Shortcut` across `143` edges), and proved 1-ULP sensitivity (`one_ulp_mutation_rejected == true`).
  - Added `exhaustive_index_presence_counts` (`load_all_engram_ids_and_fts_ids`) and verified **all `10,002` imported IDs** (zero sampling) are absent from RAM, SQLite `engrams`, `engrams_fts`, `HnswIndex`, and `DiscriminativeTokenIndex` — while surviving baseline inbound edges and `superseded_by` references are cleaned — both live and after true cold restart (`Weak::strong_count == 0`).
  - Enforced exact affected-row verification (`deleted == 1`) inside `hard_delete_engram_atomic` and non-empty `fts_broad` assertions in P1.1.
- **`B12` — Honest Documentation Reconciliation:** Reconciled all 7 docs (`docs/PORTABLE_FORMAT.md`, `README.md`, `PRIVACY.md`, `benchmarks/PROTOCOL.md`, `CHANGELOG.md`, `GOAL.md`, `WORKFLOW.md`) with demonstrated guarantees and exact release/checkpoint history.

## [1.2.1] - 2026-12-13 — Commercial Correctness Closure (Published Immutable Release ID `480607201`; Checkpoint #3A: 71/100 NO-GO — Remaining 6 Items Closed in `v1.2.2`)

Published immutable release (`a655f75`, PR #35, exact-commit `main` CI `49135544584`, `Release Binaries` `49135984975`, `id=480607201`, preserved unmodified). Audited at Independent Evaluator Checkpoint #3A (`71/100`, `+11`; 6/12 blockers fully closed [`B02`, `B04`, `B06`, `B07`, `B08`, `B11`], P1.2 PASS, 6/6 asset integrity PASS, zero P2 scope creep; remaining 6 items [`B01`, `B03`, `B05`, `B09`, `B10`, `B12`] closed in `v1.2.2`):

### Fixed & Hardened
- **Closure A — Deep Independent Commercial Evidence Validator (`B01` — `scripts/{validate-evidence.py,test-evidence-validator.py,check-readme-reconciliation.py}`):**
  - Rebuilt commercial validation in `scripts/validate-evidence.py` to independently recompute `contradiction_audit` 4×4 confusion matrices and temporal/uncertain/no-conflict ratios, enforce `provenance_audit` population minimums and 3-generation/import/cold-restart flags, independently verify every `roi_benchmark` workflow and overall arm's token×pricing LLM cost, HIVE operating cost, gross/net savings, net-reduction percentages, and `total_telemetry_records >= 90`, and enforce exact `migration_audit` exported/imported/anti-vacuous edge-and-contradiction parity + 10k rollback + 3-ecosystem identities.
  - Expanded `scripts/test-evidence-validator.py` from `81` to **`101` fixture checks** (`1` valid `v1.2.1` + `v1.1.8`/`v1.2.0` backwards-compat + `100` malformed including all 10 Checkpoint #3 P1 tamper mutations and 10 deep `v1.2.1` semantic mutations) + `56` generated boundary/timing property checks.
- **Closure B — Lossless Portable Migration, Full-Payload Credential Scanning, Bound Resume & Full-Scale 10k Atomic Rollback (`B02`, `B03`, `B04`, `B09`, `B10` — `crates/hive-core/src/{migrate,commercial,store,types}.rs`):**
  - Restored portable graph edges verbatim (`EngramEdge` preserving weak `< 0.08` weights, exact historical `updated_at` timestamps, and all `EdgeType` variants) with a precomputed deterministic full-bundle ID map resolving cross-chunk forward references without collision.
  - Upgraded export and import credential scanning (`portable_engram_contains_credential`, `contradiction_contains_credential`, plus belt-and-suspenders export payload scan) to scan the entire serialized JSON of every engram and contradiction across all transferable fields (`0` canary substrings across 6 synthetic canaries).
  - Bound resumable migration jobs (`MigrationJobRecord.payload_sha256`, `format`, `total_records`, `resume_offset == processed_records`) so tampered payloads or mismatched offsets fail closed, persisted batches atomically (`persist_migration_batch_atomic`), and upgraded rollback to a single atomic SQLite transaction (`rollback_migration_atomic`) cleaning inbound edges and `superseded_by` references on surviving nodes — verified at full `10,002`-record scale across SQLite, FTS5, HNSW, discriminative token index, and true cold restart (`Weak::strong_count == 0`).
- **Closure C — Universal Canonical Verification Status, Shared Import Admission & Atomic Crash-Recoverable Revocation (`B05`, `B06` — `crates/hive-core/src/{types,migrate,commercial,store,node}.rs`):**
  - Enforced canonical `verification_status: "recorded_origin_unverified_truth"` (or `"revoked"` on tombstones) fail-closed across direct ingest AND portable migration import, closing trust-claim smuggling.
  - Unified direct ingest and portable migration under shared `check_provenance_admission` plus bundle-wide transitive closure across `derived_from_ids`, persisted revocations atomically (`persist_revocation_atomic`, clearing `source_peer`), and wired startup crash-recovery convergence (`reconcile_revoked_sources()`) in `open_persistent_full()`.
- **Closure D — Ownership-Aware Contradiction Reversal & Atomic Persistence (`B07`, `B08` — `crates/hive-core/src/{commercial,store,node}.rs`):**
  - Added ownership-aware `effective_superseder_excluding` so reversing one contradiction never clears `superseded_by` held by another active contradiction on a shared parent, and persisted merged-actor soft-deletion + parent updates + contradiction + audits inside one atomic SQLite transaction (`persist_contradiction_resolution_atomic`) before mutating RAM.
  - Extended `HiveNode::ingest` automatic conflict detection to O(log N) HNSW top-24 candidate lookup on nodes with `> 2,500` memories and propagated conflict registration errors cleanly (`?`).
- **Closure E — Atomic Hard Delete, Score-Context Labeling & Hardened P1.1–P1.5 Benchmarks (`B11`, `NB02` — `crates/hive-core/src/{store,commercial,engram,types}.rs`, `crates/hive-node/src/ui.rs`, `crates/hive-bench/src/{commercial_bench,main}.rs`):**
  - Made `hard_delete_engram` atomic inside `hard_delete_engram_atomic` prior to RAM mutation (eliminating discarded neighbor persistence errors).
  - Added `ScoreBreakdown.score_context` (`"actual_query"` on recall bids vs `"hypothetical_self_match"` on single-engram inspection) and displayed the live crate version badge (`v1.2.1`) in `/ui`.
  - Hardened `hive-bench` P1.1 (`120` measured queries with `120/120` filtered-page assertions, full 8-step lifecycle, true cold restart), P1.2 (full `4x4` confusion matrix, all 5 actions, overlapping reversal isolation, full evidence equality, true cold restart), P1.3 (3-generation depth-3 revocation, forged/revoked import rejection, direct-inspect leak check, true cold restart + backup/restore), P1.4 (explicit `"3 workflows, 10 tasks/workflow/arm, 30 tasks/arm, 90 total arm executions"` wording + propagated feedback errors), and P1.5 (`123` edges with weak weights & historical timestamps, deep canonical field/edge/contradiction parity, 6-field canary scan, bound-resume tamper rejection, all 3 privacy ceilings, full 10k atomic rollback + true cold restart).
- **Closure F — Complete Documentation Reconciliation (`B12` — `docs/PORTABLE_FORMAT.md`, `README.md`, `PRIVACY.md`, `benchmarks/PROTOCOL.md`, `CHANGELOG.md`, `GOAL.md`, `WORKFLOW.md`):**
  - Corrected `EngramEdge` timestamp field name (`updated_at`) in `docs/PORTABLE_FORMAT.md`, aligned P1.4 execution counts, documented canonical trust/revocation/rollback/score-context boundaries, and reconciled all 26 verbatim metrics in `README.md` against `benchmarks/evidence-v1.2.1.json`.

## [1.2.0] - 2026-12-13 — Commercial Release (Published Immutable Release ID `480513787`; Checkpoint #3: 60/100 NO-GO — Corrective Closure Shipped in `v1.2.1`)

Initial commercial-readiness milestone following **Independent Evaluator Checkpoint #2H (`79/100`, UNCONDITIONAL GO TO ADVANCE TO `v1.2.0` on published immutable Release `v1.1.8` ID `480404467`)**. Published atomically as immutable Release `v1.2.0` (`1ca5885`, PR #34, exact-commit `main` CI `49123479262`, Release Binaries `49123838154`, `id=480513787`, preserved unmodified). Independently audited at Checkpoint #3 (`60/100`, NO-GO); all 12 findings (`B01`–`B12`) were closed in `v1.2.1`:

### Added
- **P1.1 Server-Side 100k+ Memory Inspection Dashboard (`crates/hive-core/src/{store,commercial,hnsw}.rs`, `crates/hive-node/src/{api,ui}.rs`, `packages/hive-{sdk,mcp,cli}`):**
  - Atomic `commercial_v1_2` SQLite schema migration with indexed columns (`kind`, `privacy_tier`, `quarantined`, `pinned`, `deleted_at`, `revoked`, `superseded_by`, `source_id`, `source_type`, `author_agent`, `confidence`, `created_at`) and rowid-aligned SQLite FTS5 (`engrams_fts`) for sub-50ms server-side pagination, filtering, and full-text search across `100,000+` memories (`p50=9.40ms`, **`p95=34.04ms`** live HTTP against `100,000` persisted engrams).
  - Transparent **12-term `ScoreBreakdown`** (`feature_contributions`), reinforcement/tier histories, dependency references, and audited operator mutations (`PATCH /v1/engrams/:id`, `pin`, `quarantine`, `forget`, `DELETE` soft/hard, `restore`, `GET /v1/audit/mutations`) that guarantee `0` post-delete secondary-index leaks across `HnswIndex`, `DiscriminativeTokenIndex`, and `engrams_fts`.
- **P1.2 Durable Non-Destructive Contradiction Resolution (`crates/hive-core/src/{contradiction,commercial}.rs`, `benchmarks/corpus/conflicts_v1.2.0.json`):**
  - Deterministic `classify_conflict_pair` distinguishing `direct_contradiction`, `temporal_supersession`, `uncertain_hypothesis`, and `no_conflict` (disjoint scopes / complementary settings).
  - Non-destructive operator workflow (`supersede`, `merge`, `retain_both`, `defer`, `reverse`) that preserves competing evidence, survives cold SQLite restart and verified backup/restore, and achieves **`100.0%` precision, `92.7%` recall, `100.0%` temporal distinction, and `100.0%` hard-negative specificity** on the SHA-256-locked `100`-pair `conflicts_v1.2.0.json` corpus.
- **P1.3 Structured Source Citations, Provenance Lineage & Transitive Revocation (`crates/hive-core/src/{types,commercial}.rs`):**
  - Structured `MemoryProvenance` on every memory and recall bid (`source_id`, `source_type`, `source_uri`, `location`, `content_sha256`, `ingested_at`, `author_agent`, `derived_from_ids`, mandatory `verification_status: "recorded_origin_unverified_truth"`).
  - External caller metadata scrubbing (`0` unauthorized path/agent disclosures) and multi-hop transitive source revocation (`POST /v1/provenance/sources/revoke`) purging primary + derived memories across recall, FTS5, HNSW, and migration exports (`0/0/0` leaks, re-ingestion blocked; `100.0%` citation support across `32/32` cited memories).
- **P1.4 Matched-Task Token & Cost Savings ROI Engine (`crates/hive-core/src/commercial.rs`, `crates/hive-bench/src/commercial_bench.rs`):**
  - Runtime telemetry recording (`POST /v1/analytics/roi/record`) and JSON/CSV ROI reporting (`GET /v1/analytics/roi?format=json|csv`) with explicit dated pricing assumptions and deducted HIVE operating costs (`net_savings_less_than_gross == true`).
  - Controlled matched-task benchmark (`3` workflows × `30` tasks across `no_memory`, `flat_rag`, and `hive_mind`) recording **`-75.3%` net cost vs no-memory (`-68.4%` vs flat RAG; HIVE operating cost `$0.0165`) and `+10.0pp` quality delta**, explicitly caveated as a controlled simulation harness rather than audited third-party LLM invoices.
- **P1.5 Lossless Cross-Agent Migration (`crates/hive-core/src/migrate.rs`, `docs/PORTABLE_FORMAT.md`):**
  - Open, SHA-256-verified `hive-portable-v1` schema plus 3 verified external ecosystem connectors (`claude_code`, `cursor_rules`, `mem0_jsonl`) with strict non-widening `privacy_ceiling`, zero credential/private-key transfer, explicit `lossy_mappings`, dry-run validation, resumable chunked imports, idempotent re-import, and full job rollback (`10,002`-memory round-trip `100.00%` field/edge/contradiction parity, `0` widenings, `0` silent losses, `0` credentials, `0` duplicates).
- **Control Plane, MCP (`18` tools), SDK, CLI & Validation Suite:**
  - Upgraded embedded `/ui` to 5 interactive tabs (Overview & 100k+ Inspector, Contradictions, Provenance, ROI, Migration) while keeping the 4-step Interactive Tour intact; added 7 new MCP tools (`18` total), SDK methods, and CLI subcommands (`inspect`, `contradictions`, `provenance`, `revoke-source`, `roi`, `migrate`).
  - Extended `hive-bench --release-gate` and `scripts/validate-evidence.py` to `31/31` canonical thresholds (`22` P0 + `9` P1), `scripts/test-evidence-validator.py` to `81` fixture checks + `56` property checks, `scripts/check-readme-reconciliation.py` to reconcile all 5 P1 evidence rows verbatim, and `scripts/verify-checkpoint.py` with `--offline-release-dir` support.

## [1.1.8] - 2026-12-13 — Arithmetic Closure (`G1`) (Published Immutable Release ID `480404467`; Checkpoint #2H: 79/100; 5/5 P0 PASS + Docs PASS — UNCONDITIONAL GO FOR v1.2.0)

Published immutable release (`ca67c29`, PR #33, exact-commit `main` CI passed strictly before `Release Binaries`; immutable `v1.1.5`–`v1.1.8` preserved unmodified); audited at Independent Evaluator Checkpoint #2H (**`79/100`**, **`5/5` P0 PASS**, **Docs PASS**, **UNCONDITIONAL GO TO ADVANCE TO `v1.2.0`**):

### Fixed & Verified Locally (Awaiting Publication & Checkpoint #2H)
- **Complete Producer-Domain Integer Bounds & Overflow-Safe Numeric Conversion (`G1` / `F2` — `scripts/{validate-evidence.py,test-evidence-validator.py,verify-checkpoint.py}`, `.github/workflows/{ci,release}.yml`):**
  - Introduced `is_bounded_int`, `to_finite_float`, and `safe_repr` across `scripts/validate-evidence.py`, bounding every integer field to producer-representable domains (`measured_queries` in `[100, 1_000_000]`, plus `--expected-queries 200` for the frozen publication protocol; bounded `warmup_queries`, `probe_count`, `logical_cpus`, `n`, `scenarios`, `background_distractors`, `total_active_documents`, `ingest_rate_per_sec`, `startup_ms`, and `u64` counters) BEFORE any float conversion or rank calculation.
  - Guarded `rust_percentile_index`, `max_producer_qps` finiteness verification (strictly prior to comparing reported QPS), and every intermediate arithmetic step in `validate_latency_and_qps` and server-internal checks against `OverflowError`, `ValueError`, and non-finite results — converting oversized JSON integers (`10**400`) into controlled validation errors rather than uncaught exceptions.
  - Expanded `scripts/test-evidence-validator.py` to **64 fixture checks (`1` valid + `63` malformed)** + **56 generated boundary/property checks** (covering coordinated `2**64`, `10**303`, `10**305`, `10**400` counts, individual `qps=10**400` across all 5 timing records, oversized `server_internal_p95_ms` & `scenarios`, isolated `validate_latency_and_qps` domain rejection, legitimate exact producer-cap acceptance, and 1-ULP-over-cap rejection); verified zero uncaught exceptions and zero extreme-value false accepts across 3,472 automated fuzz calls over all 434 numeric JSON fields.
- **Additional Non-Blocking Hardening:**
  - Hardened `scripts/check-readme-reconciliation.py` to reject duplicate scale/ablation tables in `README.md`.
  - Extended `store::tests::audit_migration_enforces_exact_rows_rolls_back_faults_and_recovers_idempotently` Scenario H to verify successful migration recovery, elevated lifetime-counter preservation, and idempotent reopen after removing the corrupt oldest row across 600+ records.

## [1.1.7] - 2026-12-13 — Trust Invariant Closure II (Published Immutable Release ID `480329020`; Checkpoint #2G: 78/100; P0.1/P0.3/P0.4/P0.5/Docs & Release Integrity PASS; NO-GO on G1)

Published immutable release (`54da811`, PR #32, exact-commit `main` CI run `49101926623` passed strictly before `Release Binaries` run `49102169898`; immutable `v1.1.5`, `v1.1.6`, and `v1.1.7` preserved unmodified); audited at Checkpoint #2G (`78/100`, `+2`; F1, F3, F4, F5 CLOSED; P0.1, P0.3, P0.4, P0.5, Documentation, and published release integrity PASS; single remaining finding `G1` addressed in `v1.1.8`):

### Fixed & Audited
- **Scale-Invariant Relative-Tolerance Serial Timing Polytope & Producer QPS Cap (`F1` CLOSED, `F2` PARTIAL -> `G1` closed in `v1.1.8` — `scripts/{validate-evidence.py,test-evidence-validator.py,verify-checkpoint.py}`):**
  - Removed macroscopic absolute timing floors (`0.05ms`, `+ 0.5 * N`, `+ 0.25ms`, `+ 0.5ms`, and `+ 1e-9` latency order slack), enforced the producer QPS cap (`qps <= 1_000_000 * N`) for supported counts, and closed paired finite-float overflow (`qps=5e-324, max_ms=1.7e308`) *(remaining arbitrary-precision Python integer overflow `2**64`/`10**303`/`10**400` in `G1` closed in `v1.1.8`)*.
- **Explicit Schema-Versioned Unconditional Transactional Audit Migration (`F3`, `F5` CLOSED — `crates/hive-core/src/store.rs`, `PRIVACY.md`, `README.md`):**
  - Eliminated JSON-formatting-sensitive `LIKE` eligibility predicates in favor of explicit `schema_migrations` (`egress_audit` v2) tracking inside the single atomic migration transaction, unconditionally validating/normalizing every historical `egress_audit` row while preserving preexisting elevated lifetime counters, backed by 9 Rust fault-injection scenarios (A–I).
- **Machine-Verified README-to-Evidence Reconciliation (`F4` CLOSED — `scripts/check-readme-reconciliation.py`, `.github/workflows/{ci,release}.yml`, `scripts/verify-checkpoint.py`):**
  - Added automated verbatim README-to-evidence reconciliation across CI, `release.yml`, and `verify-checkpoint.py` (`21/21` checks).

## [1.1.6] - 2026-12-13 — Trust Invariant Closure (Published Immutable Release ID `480233069`; Checkpoint #2F: 76/100; P0.1/P0.4/P0.5 & Release Integrity PASS; NO-GO)

Published immutable release (`29c8f51`, PR #31, exact-commit `main` CI run `49088687993` passed strictly before `Release Binaries` run `49088947128`; immutable `v1.1.5` and `v1.1.6` preserved unmodified); audited at Checkpoint #2F (`76/100`; P0.1, P0.4, P0.5, clean tree, and published release integrity PASS; remaining findings `F1`–`F5` addressed in `v1.1.7`):

### Fixed & Audited
- **Initial Serial Order-Statistic Elapsed-Time Polytope & Property Tests (`P0.2` FAIL at CP2F — `scripts/{validate-evidence.py,test-evidence-validator.py,verify-checkpoint.py}`):**
  - Closed `NEW-D1` / `NEW-D2` and added `38` fixture checks + `52` generated boundary/randomized serial-timing property checks *(remaining `0.05ms` absolute floor, producer QPS cap, and paired overflow checks `F1`–`F2` closed in `v1.1.7`)*.
- **Transactional Audit Migration Mechanics (`P0.3` FAIL at CP2F — `crates/hive-core/src/store.rs`):**
  - Grouped `PRAGMA table_info`, conditional `ALTER TABLE` / `CREATE INDEX` (zero suppressed `let _ =` DDL calls), strict parsing, and exact single-row normalization/singleton assertions inside one SQLite transaction with `RAISE(IGNORE)` tests *(JSON-whitespace-sensitive `LIKE` eligibility bypass with preexisting stats `F3` closed in `v1.1.7` via explicit `schema_migrations` v2 unconditional scanning)*.
- **Bounded Validator & Immutability Wording (`P0-H` FAIL at CP2F):** Narrowed validator and release-immutability claims and removed stray untracked `exit` file *(remaining `F4` README blind-structured reconciliation and `F5` migration wording closed in `v1.1.7` with automated CI reconciliation)*.

## [1.1.5] - 2026-12-13 — Trust Closure Verification (Checkpoint #2E: 76/100; P0.1/P0.4/P0.5 PASS; NO-GO)

Corrective verification release audited at Checkpoint #2E (`76/100`, `+4`; P0.1, P0.4, and P0.5 PASS; P0.3 PARTIAL; P0.2 and Documentation FAIL; immutable GitHub Release `v1.1.5` preserved untouched; three remaining blockers addressed in `v1.1.6`):

### Fixed & Audited
- **Preserved In-Process Audit Warnings & Single-Row Audit Append (`P0-A` PASS, `P0-B` PARTIAL — `crates/hive-core/src/{node.rs,store.rs,types.rs}`):**
  - Preserved `audit_warnings` / `local_res.federation_blocked_reason` through final `RecallCoalition` construction in `federated_recall_in_process` with SQLite fault trigger coverage (`node::tests::in_process_federated_recall_preserves_audit_failure_warning_and_degraded_state`).
  - Changed `append_egress_audit` to strict `INSERT INTO egress_audit` enforcing `inserted_rows == 1` and `stats_updated == 1` transactionally (`store::tests::append_egress_audit_enforces_exact_single_row_and_transactional_rollback`). *(Remaining migration normalization/singleton row-count checks, DDL error propagation, and corrupt-payload failure handling were completed in `v1.1.6`.)*
- **Exclusive Restore Staging Ownership & Root-Proof Residue Reporting (`P0-C` PASS — `crates/hive-core/src/backup.rs`):**
  - Replaced predictable `<db>.restore.tmp` / `<key>.restore.tmp` paths with uniquely named per-invocation staging directories (`fs::create_dir` + `O_EXCL` `copy_to_new_exclusive_file`), added explicit `RestoreLockGuard::release_with`, and verified preexisting scratch preservation plus exact residue path reporting unconditionally across root and non-root execution.
- **Expanded Schema, Retrieval-Inequality & Structured Defense Evidence (`P0-D` FAIL at CP2E — `crates/hive-bench/src/main.rs`, `scripts/{validate-evidence.py,test-evidence-validator.py,verify-checkpoint.py}`):**
  - Added structured `byzantine_fl` and `immune_audit` JSON reports plus 2 canonical thresholds (`22` total), closed all 14 Checkpoint #2D mutations, and enforced corpus reconciliation, single-target retrieval inequalities, and canonical threshold triple matching. *(Serial order-statistic elapsed-time polytope checks rejecting impossible `max_ms` / quantile sums were added in `v1.1.6`.)*
- **Immutable Trigger-SHA CI, Verified Immutable Publication & Distributed Binary Verification (`P0-E`, `P0-F`, `P0-G` PASS — `.github/workflows/{ci,release}.yml`, `scripts/verify-checkpoint.py`):**
  - Pinned `.github/workflows/ci.yml` push checkouts to exact `${{ github.sha }}` (and PR head ancestry on `pull_request`).
  - Hardened `.github/workflows/release.yml` to refuse mutating already-published releases (`isDraft != true -> exit 1`), re-download all 6 draft assets verifying exact filenames, byte-for-byte `SHA256SUMS.txt`, 3-platform binary headers, and live Linux `x86_64` execution prior to publishing; GitHub Release `v1.1.5` verified with `immutable: true` and all 6 published assets independently verified.
- **Documentation Numerical Reconciliation (`P0-H` FAIL at CP2E):** Reconciled numerical headline metrics and `PRIVACY.md` *(remaining bounded-validator and migration wording reconciled in `v1.1.6`)*.

## [1.1.4] - 2026-12-13 — Trust Closure (Checkpoint #2D: 72/100, NO-GO)

Corrective release addressing Checkpoint #2C (`70/100`); independently evaluated at Checkpoint #2D (`72/100`, `+2`; items #2, #3, #4, #6, and P0.5 PASS; eight remaining defects `P0-A`..`P0-H` identified and addressed in `v1.1.5`):

### Fixed & Verified
- **Pending Retention Protection, Deterministic Revocation & True Cold Restart (`P0.3` — `crates/hive-core/src/{store.rs,node.rs}`, `crates/hive-node/src/{egress.rs,api.rs}`):**
  - Added indexed `outcome` column on `egress_audit` with automatic pre-`v1.1.4` backfill migration (normalizing legacy blocked rows to `outcome = 'blocked'` and seeding `egress_lifetime_stats` from historical `v1.1.0` rows on upgrade).
  - Excluded `outcome = 'pending'` from the 5,000-row retention prune (`WHERE outcome != 'pending'`) and propagated SQLite startup ledger load errors (`?`) in `open_persistent_full` *(remaining in-process coalition warning preservation and strict single-row transactional append were closed in `v1.1.5`)*.
  - Replaced `30ms` sleep synchronization in the concurrent consent revocation test with zero-sleep deterministic `watch` epoch acknowledgment (`GovernedHttpClient::subscribe_consent_epoch()`), and upgraded restart persistence verification to a **true cold restart** asserting `Weak::strong_count(&weak_node) == 0` before booting a fresh `HiveNode` and comparing entry IDs and monotonic totals over HTTP.
- **Hardened Recovery I/O (`P0.4` — `crates/hive-core/src/backup.rs`):**
  - Added strict verification temp-cleanup failure checks, pre-swap staging cleanup, and root-proof `ENOTDIR` metadata test *(exclusive staging directory ownership, explicit lock release propagation, and root-proof exact residue reporting were completed in `v1.1.5`)*.
- **Authentic `v1.1.0` Binary Upgrade & Initial Exact-CI Draft Release (`P0.1` — `scripts/test-install.sh`, `.github/workflows/release.yml`):**
  - Replaced the `v1.1.3` shell stub in `scripts/test-install.sh` Case 11 with the **authentic published `v1.1.0` `hived` executable** (SHA-256 verified against pinned GitHub Release `v1.1.0` digests), verifying legacy schema absence, upgrade via `scripts/install.sh`, migrated schema, and memory + blocked audit survival.
  - Bound `.github/workflows/release.yml` `verify-ci-green` to `.github/workflows/ci.yml` (`branch=main`, `event=push`, `head_sha == TAG_COMMIT`, `build` job `completed:success`) with immutable SHA propagation and draft creation *(immutable CI trigger-SHA checkout, refusal to mutate published releases, and pre-publication draft asset/binary verification were completed in `v1.1.5`)*.
- **Initial Evidence Validator Expansion (`P0.2` — `crates/hive-bench/src/main.rs`, `scripts/{validate-evidence.py,test-evidence-validator.py,verify-checkpoint.py}`):**
  - Replaced remaining `let _ = node.apply_feedback(...)` calls in `hive-bench` with `.expect(...)`, closed all four Checkpoint #2C mutations, and introduced `scripts/verify-checkpoint.py` *(expanded schema, corpus, retrieval-inequality, and canonical-threshold validation closing all 14 Checkpoint #2D adversarial mutations was added in `v1.1.5`, followed by serial order-statistic elapsed-time polytope checks in `v1.1.6`)*.

## [1.1.3] - 2026-12-12 — Trust Enforcement

Corrective release addressing Checkpoint #2B (`66/100`); independently audited at Checkpoint #2C (`70/100`, P0.5 PASS), with nine remaining edge cases documented honestly below and closed in `v1.1.4`:

### Fixed & Enforced
- **File-Backed Egress Durability & Atomic Consent Barrier (`P0.3` — `crates/hive-core/src/{store.rs,node.rs}`, `crates/hive-node/src/{egress.rs,api.rs}`):**
  - Added `HiveStore::verify_durable_file_backed()` checking SQLite `PRAGMA database_list`, `PRAGMA journal_mode`, and OS `symlink_metadata().is_file()` so `:memory:`, empty path `""`, `open_in_memory()`, and non-regular paths fail closed (`HTTP 503`, `0` wire hits).
  - Added atomic consent/dispatch synchronization (`dispatch_gate` RwLock + `consent_epoch` watch cancellation) in `GovernedHttpClient::apply_consent_update_atomically` with strictly acyclic lock ordering (`dispatch_gate` -> `node`).
  - Surfaced HTTP `503` on blocked/post-send/ledger-read audit failures and exposed `durable_audit_store`, `egress_ledger_available`, `audit_degraded`, `audit_write_failures`, and `last_audit_error` on `GET /v1/status` *(remaining pending-row retention, missing-row update errors, in-process outcome discard, zero-sleep revocation ack, and true cold-restart `strong_count == 0` proof were completed in `v1.1.4`)*.
- **Hardened Recovery I/O, Closed Verification Handle & WAL-Inclusive Rollback (`P0.4` — `crates/hive-core/src/backup.rs`):**
  - Added `regular_file_exists_strict`, `remove_file_if_exists_strict`, WAL-inclusive Online Backup rollback snapshots (`snapshot_live_db_with_wal`), full-table `compute_sqlite_logical_digest`, and closed verification DB handles before rollback *(remaining verification temp-cleanup failure reporting and pre-swap staging cleanup were completed in `v1.1.4`)*.
- **Exact Installation Identity & Initial Evidence/CI Gates (`P0.1` — `scripts/{install.sh,test-install.sh,validate-evidence.py,test-evidence-validator.py}`, `.github/workflows/{ci,release}.yml`):**
  - Replaced unanchored `grep -q` in `scripts/install.sh` with exact single-line `hived <semver>` token equality BEFORE installing into `BIN_DIR`, and strict top-level JSON parsing for `/health` and `/v1/federation/consent`.
  - Expanded `scripts/test-install.sh` to 11 cases including deceptive versions (`1.1.30`, `1x1y3`) and nested `/health` JSON *(Case 11 used a shell stub in `v1.1.3`; replaced with the authentic `v1.1.0` executable in `v1.1.4`)*.
  - Introduced `scripts/validate-evidence.py` and an 8-check fixture suite (`1` valid + `7` malformed) plus an initial `verify-ci-green` job in `.github/workflows/release.yml` *(validator observation recomputation, bounds/distinctness/CI-order checks, exact `.github/workflows/ci.yml` main-push binding, immutable commit propagation, and draft-before-publish were completed in `v1.1.4`)*.
- **Exact `#2 -> #1` Rank, Structured `HiveHttpError(403)` & Fresh Audit Correlation (`P0.5` — Passed Checkpoint #2C `9/10`):**
  - Added typed `HiveHttpError` exposing numeric `.status` separately from `.body` in `@hive-mind/sdk`.
  - Enforced exact baseline `bad === #1 && fix === #2` -> post-feedback `fix === #1` across `/ui`, `hive demo`, and `hive tour --auto`, structured `err.status === 403` consent checks, and pre/post fresh audit delta + brand-new entry ID correlation (rejecting stale historical rows), verified by expanded negative fixtures in `packages/hive-cli/src/tour.test.ts`.
- **Mandatory Benchmark Gates, Live Population/Version Identity & Protocol Disclosure (`P0.2` — `crates/hive-bench/`, `benchmarks/{PROTOCOL.md,evidence-v1.1.3.json}`):**
  - Made `multihop_causal` compulsory in `evaluate_thresholds`, rejected non-finite metrics, required `/health` version == crate version, verified live persisted population via `GET /v1/status`, and published `benchmarks/PROTOCOL.md` with authorship and lift-concentration disclosures.

## [1.1.2] - 2026-12-12 — Trust Closure

Focused corrective release addressing initial findings from Independent Evaluator Checkpoint #2 (`59/100`; evaluated at Checkpoint #2B at `66/100`, with remaining enforcement edge cases closed in `v1.1.3`):

### Fixed & Hardened
- **Centralized Governed Outbound Transport (`crates/hive-node/src/egress.rs`, `P0.3`):**
  - Encapsulated `reqwest::Client` privately inside `GovernedHttpClient` and removed `pub http: reqwest::Client` from `AppState`.
  - Routed startup `--peers` bootstrap discovery (`crates/hive-node/src/main.rs`) through `GovernedHttpClient::governed_get(OutboundGate::PeerDiscovery)`.
  - Added `record_egress_durable` store-presence check (strengthened to file-backed SQLite PRAGMA verification + atomic consent barrier in `v1.1.3`, and pending-row retention protection + missing-row errors + zero-sleep revocation ack + true cold-restart proof in `v1.1.4`).
  - Replaced hand-maintained `fields_sent` lists across FL, immune, TAXII, and MISP with mechanical `extract_wire_json_fields` derived from the serialized wire payload.
  - Separated authorized pre-send `total_bytes_sent` from HTTP `2xx` `confirmed_bytes_sent` in `egress_lifetime_stats` (with safe pre-seed `ALTER TABLE` migration for upgrading `v1.1.x` databases).
  - Added receiver-observed negative test (`api::tests::governed_egress_blocks_wire_requests_on_denial_startup_missing_store_revocation_and_audit_failure`).
- **Single-Manifest Verified-Rollback Restore (`crates/hive-core/src/backup.rs`, `P0.4`):**
  - Passed the exact in-memory authenticated `BackupManifest` from `verify_backup_anchored_internal` straight into `restore_backup_anchored`, eliminating the second `manifest.json` disk read.
  - Introduced `execute_verified_rollback` re-verifying original DB & key SHA-256 digests and SQLite `PRAGMA integrity_check == "ok"`, preserving `.hive-restore-rollback-*` intact on disk when rollback itself fails (later strengthened to check all sidecar/metadata I/O, close verification handles first, and verify WAL-inclusive logical state in `v1.1.3`).
  - Added secondary fault-injection unit test (`backup::tests::restore_preserves_rollback_artifacts_when_rollback_itself_fails`).
- **Fail-Closed Installer Matrix & Release Evidence Gate (`scripts/install.sh`, `scripts/test-install.sh`, `.github/workflows/{ci,release}.yml`, `P0.1`):**
  - Changed existing wrong-version `hived` detection in `scripts/install.sh` from a warning to a hard failure and added an initial `--version` check (later tightened to exact semver token parsing & top-level JSON parsing in `v1.1.3`).
  - Added 7-case positive + negative CI installer suite (`scripts/test-install.sh`) and required `benchmarks/evidence-<TAG>.json` in `.github/workflows/release.yml` (expanded in `v1.1.3`, and tightened in `v1.1.4` to authentic `v1.1.0` executable upgrade, observation-recomputed evidence validation, exact `.github/workflows/ci.yml` main-push binding, immutable commit propagation, and draft-before-publish).
- **Stricter Demonstrations & Negative Fixtures (`crates/hive-node/src/ui.rs`, `packages/hive-cli/src/{index.ts,demo-assertions.ts,tour.test.ts}`, `P0.5`):**
  - Added baseline-ahead-of-fix reranking checks, numeric egress checks, 403 consent checks, verified UI cleanup, and initial negative fixtures (`tour.test.ts`; tightened to exact `#2 -> #1`, structured `HiveHttpError(403)`, and fresh audit delta correlation in `v1.1.3`).
- **5-Arm Information-Parity Ablation & Disjoint Holdout (`benchmarks/`, `crates/hive-bench/`, `P0.2`):**
  - Added `flat_equal_doc_signals` (document-side + query-side parity: tags, kind, importance, feedback Q-value, contradiction penalty) alongside `flat_text_only`, `hive_text_only`, `flat_structured`, and `hive_structured`.
  - Authored disjoint 60-scenario project-authored holdout corpus (`benchmarks/corpus/holdout_v1.1.2.json` + 180 unique distractors, SHA-256 frozen in `benchmarks/MANIFEST.sha256`).
  - Expanded 100k accuracy evaluation to 75 probes (`25` exact-ID + `50` zero-sigil pure semantic paraphrases) natively and over live 100k persisted SQLite E2E HTTP (`benchmarks/evidence-v1.1.2.json`).

## [1.1.1] - 2026-12-12 — Trust & Verification

Closes every Checkpoint #1 P0 verification gap across backup integrity, granular consent & fail-closed egress accounting, deterministic installation, non-false-positive demonstrations, and equal-information retrieval benchmarking.

### Fixed & Hardened
- **Anchored Backup Identity, Undeclared-Artifact Rejection & Rollback-Safe Restore (`P0.4`):**
  - Removed plaintext memory query excerpts from new backup `manifest.json` probes (storing only `(expected_engram_id, content_sha256)`).
  - Added `verify_backup_anchored` and `restore_backup_anchored` (`--expected-pubkey <HEX>` in `hived backup verify|restore`; automatic own-key anchoring in `POST /v1/admin/backup/verify`).
  - Rejected any undeclared files inside snapshot directories (including injected `identity.ed25519.key` when `includes_identity_key=false`) and verified bundled private keys derive `manifest.public_key_hex`.
  - Added exclusive `.restore.lock` locking, equal `--force` protection for existing identity keys, staged SHA-256 re-verification before swap, and automatic rollback to pre-restore DB/WAL/SHM/key state if swap or post-restore parity fails (covered by crash/swap-failure rollback unit tests).
- **Granular Consent Separation & Fail-Closed Pre-Send Egress Audit (`P0.3`):**
  - Separated `allow_peer_recall`, `allow_fl_updates`, `allow_gossip`, and `allow_peer_discovery` cleanly (`explicit_opt_in` enables peer recall + discovery ONLY and keeps `allow_fl_updates=false` and `allow_gossip=false`).
  - Made `record_egress` return `HiveResult<String>` and moved audit recording strictly **before** outbound HTTP dispatch across peer recall, peer discovery (`POST /v1/federation/peers`), FL rounds, gossip manifest/status/antibody/revocation sync, vaccine attestation, revocation broadcast, TAXII 2.1, and MISP push — failing closed if SQLite audit persistence fails, then recording delivery `outcome` (`sent` / `http_error` / `network_error`) and `http_status`.
  - Added monotonic `egress_lifetime_stats` SQLite table returned alongside bounded window metadata (`window_count`, `window_limit`, `truncated`) in `GET /v1/audit/egress`, SDK, CLI, MCP, and `/ui`.
  - Derived `fields_sent` directly from serialized outbound wire JSON so `query_id`, `caller_zone`, `tags(empty)`, `session_id(redacted)`, and `desired_kind(null)` are reported accurately.
- **Zero-False-Positive UI & CLI First-Run Demonstrations (`P0.5`):**
  - Rewrote `/ui` **"Run Live 4-Step Walkthrough"** to store two balanced disposable notes (`short`/`procedural`/`importance=5`/`local_only`), run identical before/after queries, assert real HTTP responses, measure live lifetime egress byte delta, assert Rank #1 + Q-value flip (`0.60 → 0.81` vs `0.60 → 0.28`), surface honest `⚠ SKIPPED` / `✗ FAILED` backup states (never false green), and provide a 1-click **"Archive Tour Notes"** cleanup button.
  - Upgraded `pnpm hive tour` with equal-metadata balanced candidates, identical before/after queries with hard `throw` assertions, blocked discovery/recall verification (`0 B`) before consent, and anchored backup verification.
- **Fail-Closed Version-Pinned Installer (`P0.1`):**
  - Hardened `scripts/install.sh` to abort immediately on SHA-256 mismatch, missing checksum, extraction failure, or install failure (zero fallback to mutable `main`), check out only exact pinned Git release tags (`refs/tags/<tag>`) when `--from-source` or `--allow-source-fallback` is explicitly requested, and verify `GET /health` returns both `service == "hived"` and matching `version`.
  - Updated `.github/workflows/release.yml` to publish `install.sh` directly as a versioned GitHub Release asset included in `SHA256SUMS.txt`.
- **Relevance-Gated Micro-Actor Scoring & Frozen Equal-Information Benchmark (`P0.2`):**
  - Externalized frozen SHA-256 verified blind corpus (`benchmarks/corpus/blind_v1.1.1.json` + `benchmarks/MANIFEST.sha256`) with 360 genuinely unique non-repetitive distractors and 4 strictly matched arms (`flat_text_only`, `hive_text_only`, `flat_structured`, `hive_structured`) with 1,000-resample paired 95% bootstrap CIs and enforceable `--check-thresholds` gates.
  - Diagnosed and fixed query-independent prior dominance in `EngramActor::compute_bid` and Stage-1 wakeup (which previously allowed heavily reinforced memories from unrelated topics to outrank fresh relevant queries), lifting equal-information text-only Recall@1 from `30.8%` (Flat) to **`67.5%`** (HIVE, `+0.3289` MRR@5, `95% CI [+0.2664, +0.3900]`), structured Recall@1 from `71.7%` (Flat+Tag/Kind) to **`80.0%`** (HIVE, `98.3%` R@5, `+0.0885` MRR@5, `95% CI [+0.0543, +0.1240]`), and 100k pure semantic-paraphrase Recall@5 from `80.0%` to **`90.0%`**.
  - Added dual 100k scale probes (exact-ID needles `100%` + zero-sigil pure semantic paraphrases `90%`) and live **End-to-End Client-to-Daemon HTTP `POST /v1/recall`** benchmarking on 100,000 persisted SQLite memories (`p50=3.16ms`, `p95=3.43ms`, `315 QPS`, `0 B` egress on Apple Silicon), archived in `benchmarks/evidence-v1.1.1.json`.

## [1.1.0] - 2026-12-12

### Added
- **Explicit Federation Consent & Outbound Egress Audit (`P0`):**
  - Changed recall defaults everywhere (Rust `QueryPacket`, `hived`, `@hive-mind/sdk`, `@hive-mind/mcp`, `@hive-mind/cli`, and `/ui`) to strictly local-only (`include_peers: false`).
  - Added node-level persistent `FederationPolicy` (`local_only` default, `explicit_opt_in`, `mesh_enabled`) configurable via `--federation-mode`, `GET/POST /v1/federation/consent`, `hive consent`, and `/ui`.
  - Enabled outbound query metadata stripping by default (`strip_query_metadata: true`, removing `tags`, `desired_kind`, and `session_id` before any peer query).
  - Added persistent SQLite **Outbound Egress Audit Log** (`egress_audit` table, `GET /v1/audit/egress`, `hive egress`, MCP tool `hive_federation_audit`, MCP resource `hive://egress-audit`, and live `/ui` Egress panel) recording every allowed and blocked outbound payload.
  - Added [PRIVACY.md](./PRIVACY.md) documenting exact data boundaries, egress fields, and honest third-party verification caveats.
- **Verified Online Backup & Restore (`P0`):**
  - Built `crates/hive-core/src/backup.rs` using SQLite's native **Online Backup API** (`rusqlite` `backup` feature) for WAL-safe live snapshots without stopping `hived`.
  - Added Ed25519-signed `manifest.json`, SHA-256 digests (`state.db` + optional `0600` identity key), and automatic isolated restore verification (`PRAGMA integrity_check`, full count parity, and live HNSW recall probe).
  - Exposed via `hived backup create|verify|restore`, HTTP `/v1/admin/backup*`, TypeScript SDK (`createBackup`, `listBackups`, `verifyBackup`), `hive backup`, and 1-click `/ui` button.
- **Independent 120-Scenario Blind Retrieval & 100k Scale Benchmark (`P0`):**
  - Added untouched 120-scenario blind retrieval corpus (`crates/hive-bench/src/blind_corpus.rs`) across 6 real-world categories (`project_histories`, `contradictions_and_outdated`, `long_documents`, `multihop_causal`, `failure_learning`, `cross_agent_handoff`) buried in 500 shared distractors, comparing HIVE MIND vs. Flat Cosine RAG (`R@1: 36.7% → 60.8%`, `R@5: 56.7% → 91.7%`, `MRR: 0.4579 → 0.7175`, `NDCG@5: 0.4859 → 0.7672`).
  - Upgraded `hive-bench` with hardware provenance headers, `24`-domain scale testing up to `100,000` memories (optional `--scale-max 1000000`), `200` measured queries/scale after `25` warmup, needle Recall@5 verification (`100%` at every scale), DP centroid distance/L2 perturbation audit, and `--json` export.
- **One-Command Installation & First-Run Interactive Demonstration (`P0`):**
  - Added `scripts/install.sh` (one-command macOS/Linux installer with prebuilt SHA-256 binary verification and automatic SHA-256 source fallback), `.github/workflows/release.yml` (cross-platform `hived` release archives + `SHA256SUMS.txt`), `hive init`, and expanded `scripts/connect-apps.sh` for Claude Code, Grok CLI, Cursor, and Claude Desktop.
  - Added 60-second interactive walkthroughs via `pnpm hive tour` (`hive demo --interactive`) and the embedded `/ui` **"60s Interactive Tour"** panel.

### Fixed
- **Spreading-Activation Hub Inflation:** Fixed multi-domain hub-node score inflation on persistent dense workspaces by gating spreading activation and topic pheromones on source relevance, damping weak auto-generated `Associates` edges, and applying sub-linear ACT-R fan-in combination.
- **100k-Scale Hybrid HNSW + Rare-Token Recall:** Applied Malkov & Yashunin Algorithm 4 diversity heuristic to forward HNSW edges, added logarithmic `ef_search` floor scaling, and paired `HnswIndex` with a bounded O(1) `DiscriminativeTokenIndex`, raising `100,000`-memory needle Recall@5 to **100%** at **`p95 = 2.15ms`** (`505 QPS`, Apple Silicon).

## [1.0.0] - 2026-12-12

### Added
- **Virtual Micro-Actor Memory Engine (`hive-core`):** Every memory (`EngramActor`) executes a 12-feature contextual bidding policy `(theta_fed + delta_i) · x`, spreads activation along associative/causal/pheromone edges, enforces per-engram privacy gates, and learns from MemRL task rewards.
- **Self-Evolving Tiers & Hard Switching:** Hysteresis-guarded autonomous lifecycle (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Archived` with autophagy tag/edge recycling and trophallaxis) plus explicit `HardSwitch(Perm | Temp)` and quarantine.
- **Incremental Rust HNSW ANN & Homeostatic Controller:** Sub-2ms `p95` recall at 15,000 engrams on Apple Silicon (`p50=0.80ms`, `p95=1.73ms`; `6.29ms` p95 on `ubuntu-latest` CI), SLA-normalized closed-loop reconfiguration (`ExactF32` → `QuantizedInt8` → `hnsw_ann`), and canary rollback.
- **Sub-Tokenization, Light Stemming & Calibrated Causal Policy (`/auto-improve`):** `camelCase`/`snake_case`/`kebab-case` identifier sub-tokenization, deterministic English suffix stemming, calibrated sigmoid bias (`-3.05`), and causal spreading-activation amplification.
- **Federated Recall, Byzantine-Robust FL & Serverless Gossip:** 3-stage privacy-safe recall via `OsRng` DP-noised coarse routing manifests cached per mutation epoch, `TrimmedMean` (N≥3 outlier exclusion), `Multi-Krum`, and background P2P gossip sync.
- **Nurse-Bee Sleep Consolidation & Live Mitosis:** Pluggable `SleepConsolidator` trait with deterministic heuristic and live local **Ollama** (`ollama:<model>`) backends inheriting strictest source `PrivacyTier`, plus `POST /v1/mitosis/split`.
- **Research Forager Bee Swarm (`@hive-mind/forager`):** Concurrent bounded web foragers with Waggle Dance follow-up recruitment, DNS/IP SSRF blocking, redirect denial, streaming byte cap, pluggable search providers (`Brave`, `Tavily`, `Exa`, `FeedSitemap`), and Rust Guard-Bee Quarantine Gate.
- **Collective Cyber Defense ("Digital Immune System"):** Persistent atomic `0600` Ed25519 keystores, mutual Ed25519 HTTP authentication with single-use `X-Hive-Nonce` replay cache and post-auth rate limiting, Web-of-Trust peer co-signing (`POST /v1/immune/vaccines/attest`), canary dry-run verification, signed emergency revocation, and PrivacySentry-scrubbed **STIX 2.1**, **OSV 1.6**, **TAXII 2.1**, and **MISP** export/push.
- **MCP Server (`@hive-mind/mcp`), TypeScript SDK (`@hive-mind/sdk`) & CLI (`@hive-mind/cli`):** Native stdio MCP server exposing 10 tools and 2 resources (`hive://status`, `hive://memory.md`), Zod-validated SDK, turnkey `scripts/connect-apps.sh`, and validated CLI commands.
- **Live Sovereign Swarm Visualizer UI (`/ui`):** Embedded zero-build HTML5 Canvas force-directed graph, Recall Auction console, Quick Ingest, 1-click Perm/Quarantine Hard-Switch, strict CSP/framing headers, and debounced `/v1/events` WebSocket feed.
- **Docker Multi-Node Mesh & Turnkey Installer:** Multi-stage `Dockerfile` (`rust:1-bookworm` → `debian:bookworm-slim`), 3-node mutual-Ed25519 `docker-compose.yml`, and `scripts/install-node.sh` for Tailscale/LAN hosts.
- **Full Security Audit & UAT Sign-Off:** Resolved all 25 independent adversarial audit findings and passed supervised end-user UAT with **8/8 PASS, 0 open bugs**.
