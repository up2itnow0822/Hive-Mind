# HIVE MIND Portable Memory Format (`hive-portable-v1`)

This specification defines the open, documented, deterministic JSON interchange format (`hive-portable-v1`) and cross-ecosystem migration protocol implemented in `crates/hive-core/src/migrate.rs` and `crates/hive-core/src/commercial.rs` (available via REST `POST /v1/migrate/{export,import}`, `GET /v1/migrate/jobs`, `POST /v1/migrate/jobs/:job_id/rollback`, CLI `hive migrate`, MCP `hive_migrate`, and the `/ui` Migration tab).

## 1. Design Guarantees

1. **Zero Silent Data Loss:** Every field that cannot be represented in an external format or is excluded/sanitized during export/import (e.g., revoked sources, soft-deleted records, credential-bearing memories, privacy-ceiling downgrades, metadata/delimiter sanitization in Markdown/MDC exports, or external formats lacking graph edges) is explicitly reported in `lossy_mappings` (`source_ref`, `field`, `reason`).
2. **Strict Non-Widening Privacy Ceiling:** Export and import accept a `privacy_ceiling` (`local_only` | `abstract_only` | `federated_skill`). Records are **never** promoted to a broader privacy tier than their source tier or the active ceiling; any stricter ceiling clamps downward and records an explicit `lossy_mappings` entry.
3. **Defined-Pattern Serialized Credential & Private-Key Filtering:** Export and import deterministically scan the **entire serialized JSON representation** of every engram and contradiction (`portable_engram_contains_credential`, `contradiction_contains_credential` — covering `content`, `abstract_form`, `tags`, `provenance.source_id`/`source_uri`/`location`/`author_agent`, `edges`, `reinforcement_history`, `tier_history`, and contradiction text/notes) plus a final fail-closed scan on the assembled export payload against the defined pattern filter for PEM private keys (`-----BEGIN ... PRIVATE KEY-----`), API tokens (`sk-*`, `ghp_*`, `AKIA*`, `Bearer ...`), and Ed25519/node secret markers (`ed25519_secret_key`, `private_key_hex`, `api_secret=...`). Node Ed25519 signing keys are never exported into portable bundles, and any bundle must assert `credentials_excluded: true` or validation fails closed. *(Honest boundary: enforces the defined pattern scanner and 6-canary synthetic test contract as defense-in-depth; cannot guarantee detection of arbitrary unknown secret formats.)*
4. **Deterministic Cryptographic Integrity & Canonical Trust Admission:** Every `hive-portable-v1` bundle computes `bundle_sha256 = SHA256("hive-portable-v1" || canonical_json(engrams) || canonical_json(contradictions))`. Tampered records, modified counts, duplicate IDs, untrimmed IDs/targets, non-canonical/forged `provenance.verification_status` (anything other than `"recorded_origin_unverified_truth"`), invalid edges (`weight` outside `[0.0, 2.0]` or empty/untrimmed `target_id`), or out-of-bounds `q_value`/`importance` fail validation closed before any state mutation. Import enforces the same symmetric revoked-source/peer lineage admission check (`check_provenance_and_peer_admission`, canonicalizing both `peer:<id>` and raw `<id>` aliases across `source_id` and `source_peer`) as direct `ingest()` and fail-closed `ingest_fast_bulk()`, plus full-bundle transitive revocation closure across `derived_from_ids`.
5. **Bit-Exact Fixture Graph Restoration, Durable Cross-Job Ownership Isolation, Fail-Closed Bound Resumable Chunking & Ownership-Safe Atomic Rollback:**
   - `dry_run: true` parses, validates, previews collision remapping (respecting both persisted engrams and active `in_progress` reservations), and reports exact `total_records`, `imported_count`, `skipped_duplicates`, `privacy_widening_blocked`, `rejected_secrets_or_revoked`, and `lossy_mappings` without mutating SQLite or HNSW.
   - Re-importing the exact same payload (`idempotent`) skips already-present identical-content records (`0` duplicates).
   - Portable graph edges (`EngramEdge`) across all **7** `EdgeType` variants (`Associates`, `Causes`, `Refines`, `DerivedFrom`, `Contradicts`, `CoUseful`, `Shortcut`) are restored directly without invoking `upsert_edge`, preserving weak `< 0.08` weights, exact `f32::to_bits()` bit patterns (verified sensitive to 1-ULP mutations on the frozen fixture), and exact historical `updated_at` timestamps.
   - **Persisted remap continuity vs. exclusive cross-job destination ownership (distinct properties):**
     - *Persisted remap continuity:* Fresh imports (with or without a caller-chosen `resume_job_id`) fail closed if a nonzero `resume_offset` is supplied, compute the complete full-bundle `id_mappings` across `0..total_records` ONCE at offset `0`, and persist that mapping plus the 64-hex `payload_sha256` inside SQLite `migration_jobs`. Resuming an `in_progress` job reuses persisted `id_mappings` verbatim (never silently recomputing) and fails closed on legacy/empty/invalid `payload_sha256`, payload digest mismatch, format mismatch, `total_records` mismatch, `resume_offset != processed_records`, or any unbound payload ID.
     - *Exclusive destination-ID ownership & cross-job isolation:* Multi-chunk `in_progress` jobs durably reserve all planned non-duplicate destination IDs in SQLite `migration_id_reservations (engram_id TEXT PRIMARY KEY, job_id TEXT NOT NULL, created_at INTEGER NOT NULL)` in the same transaction as Chunk 1 (`persist_migration_batch_atomic`). Competing fresh migrations check both persisted `engrams` and active `migration_id_reservations` and safely remap away from active reservations instead of stealing another job's planned future ID. Every newly migrated record carries `owner_migration_job_id = Some(job_id)` and is persisted via **strict insert-only SQL** (`insert_new_migration_engram_in_tx` — plain `INSERT INTO engrams` with NO `ON CONFLICT DO UPDATE`), verifying inside the same SQLite transaction that the destination ID is unoccupied and not reserved by another job — so out-of-band or legacy occupants cause resume to fail closed rather than silently overwriting existing data. Active reservations are released atomically when a job completes or rolls back.
   - **Exhaustive single-job rollback vs. cross-job ownership-safe rollback (distinct properties):**
     - *Cross-job ownership safety:* Inside the single SQLite transaction (`rollback_migration_atomic`), rollback verifies `engrams.owner_migration_job_id == job_id` for every existing target engram BEFORE modifying or deleting any row (failing closed with `HiveError::Security` if any target belongs to another migration job or non-migration record), deletes only that job's owned records and contradictions, scrubs surviving inbound edges and `superseded_by` references, and releases that job's active reservations.
     - *Exhaustive single-job fixture verification:* Tested both in forward and reverse interleaved-job rollback orders (asserting the surviving job's **actual content**, SQLite row, FTS5 search hit, HNSW, and token index remain intact across true cold restarts) and across all `10,002` imported IDs (zero sampling) on RAM, SQLite `engrams`, `engrams_fts`, `HnswIndex`, and `DiscriminativeTokenIndex`, plus surviving baseline cross-references, live and after true cold restart (`Weak::strong_count == 0`).

---

## 2. Top-Level `PortableBundleV1` Schema (`hive-portable-v1`)

`POST /v1/migrate/export` accepts `{ "format": "hive_portable_v1" | "claude_code" | "cursor_rules" | "mem0_jsonl", "max_privacy_tier" | "privacy_ceiling": "local_only" | "abstract_only" | "federated_skill" }` and returns a `MigrationExportResponse` envelope containing `format`, `exported_count`, `excluded_revoked_or_deleted`, `credentials_excluded`, `payload_sha256`, `lossy_mappings`, and `payload`. For `hive_portable_v1`, `payload` is a serialized `PortableBundleV1` (which carries its own inner `bundle_sha256`):

```json
{
  "schema_version": "hive-portable-v1",
  "exported_at": 1797120000,
  "source_ecosystem": "hive_mind",
  "source_node_id": "workstation-alpha",
  "record_count": 2,
  "bundle_sha256": "<64-char lowercase hex SHA-256>",
  "credentials_excluded": true,
  "engrams": [ /* PortableEngramV1[] (each privacy_tier clamped <= active ceiling) */ ],
  "contradictions": [ /* ContradictionResolution[] */ ]
}
```

Any excluded revoked/deleted/credential-bearing records or privacy-ceiling downgrades are returned alongside `payload` in `MigrationExportResponse.lossy_mappings` (`{ "source_ref": "...", "field": "...", "reason": "..." }`).

### `PortableEngramV1` Required & Preserved Fields

| Field | Type | Preserved on Round-Trip | Notes |
|---|---|---:|---|
| `id` | `string` | 100% | Unique non-empty identifier (UUID or deterministic external ID) |
| `kind` | `episodic \| semantic \| procedural \| fact \| event \| insight \| preference \| task \| relationship` | 100% | Memory taxonomy |
| `tier` | `temp \| short \| medium \| long \| perm \| archived` | 100% | Lifecycle tier |
| `tier_locked` | `bool` | 100% | Preserves operator `Perm` / `Temp` pin locks |
| `privacy_tier` | `local_only \| abstract_only \| federated_skill` | Clamped <= ceiling | Never widened |
| `content` | `string` | 100% | Must be non-empty and credential-free |
| `abstract_form` | `string?` | 100% | Redacted summary for `abstract_only` |
| `tags` | `string[]` | 100% | Topic / scope tags |
| `importance` | `u8` (`1..=10`) | 100% | Operator / extraction salience |
| `q_value` | `f32` (`0.0..=1.0`) | 100% | Learned MemRL utility value |
| `access_count`, `corroboration_count` | `u32` | 100% | Usage & corroboration counters |
| `quarantined`, `is_active`, `deleted_at`, `superseded_by` | `bool` / `i64?` / `string?` | 100% | Safety, lifecycle & contradiction state |
| `created_at`, `last_activated_at`, `last_tier_change_at` | `i64` | 100% | Unix epoch timestamps (seconds) |
| `provenance` | `MemoryProvenance` | 100% | `source_id`, `source_type`, `source_uri`, `location`, `content_digest`, `acquired_at`, `author_agent`, `derived_from_ids`, `verification_status: "recorded_origin_unverified_truth"` |
| `edges` | `EngramEdge[]` | 100% | Directed typed graph edges (`target_id`, `edge_type`, `weight` in `[0.0, 2.0]`, `updated_at`), restored verbatim including weak `< 0.08` weights and historical timestamps |
| `reinforcement_history` | `ReinforcementRecord[]` | 100% | Reward/Q trajectory |
| `tier_history` | `TierHistoryEntry[]` | 100% | Autonomous & operator tier transitions |

---

## 3. Supported External Ecosystem Connectors (3 Verified Importers + Exporters)

| Format Identifier | Ecosystem | Input Structure | Explicit Lossy-Mapping Disclosure |
|---|---|---|---|
| `hive_portable_v1` | **HIVE MIND** (node-to-node / backup-independent migration) | Full `PortableBundleV1` JSON with SHA-256 verification | Lossless (`100.00%` field, edge & contradiction parity); reports any excluded revoked/deleted/secret records or privacy-clamped tiers |
| `claude_code` | **Claude Code (`CLAUDE.md` / `MEMORY.md`)** | Markdown sections (`## ...`) and bullet entries (`- ...`) | External Markdown lacks `edges`, `q_value`, `contradictions`, and `tier_history`; importer records explicit `lossy_mappings`, derives deterministic IDs, sets `source_type = "migration"`, and defaults `privacy_tier = "local_only"` |
| `cursor_rules` | **Cursor (`.cursor/rules/*.mdc` / `.cursorrules`)** | Optional YAML frontmatter (`description`, `globs`, `alwaysApply`) + rule bullets | External MDC rules lack graph edges and MemRL history; importer maps `alwaysApply: true` to `tier = "long"` + `kind = "procedural"`, maps `globs` to scope tags, and discloses unmapped fields in `lossy_mappings` |
| `mem0_jsonl` | **Mem0 / OpenAI-style Memory JSONL** | One JSON object per line (`id`, `memory` / `content`, `categories` / `tags`, `metadata`, `created_at`) | External JSONL lacks HIVE graph edges and contradiction history; importer preserves IDs, tags, and provenance (`source_id`, `author_agent`) while disclosing missing fields in `lossy_mappings` and rejecting any credential-bearing records |

---

## 4. Verification & Benchmark Evidence

The release benchmark suite (`crates/hive-bench/src/commercial_bench.rs` -> `migration_audit` in `benchmarks/evidence-v1.2.6.json`) verifies the defined fixture contract (establishing bit-exact parity and rollback isolation on the evaluated fixtures, not exhaustive proof across every possible user workload):
- **`10,002`-memory bit-exact canonical fixture round-trip** across `hive-portable-v1` comparing EVERY portable field (`f32::to_bits()` for `q_value` and edge weights, proven sensitive to 1-ULP mutations), all `143` directed edges covering all **7** `EdgeType` variants (`Associates`, `Causes`, `Refines`, `DerivedFrom`, `Contradicts`, `CoUseful`, `Shortcut` — including weak `< 0.08` weights, historical `updated_at` timestamps, and 70 cross-chunk forward references), and full contradiction records (`100.00%` bit-exact canonical parity on the evaluated fixture).
- **Positive and negative credential controls:** `6/6` synthetic credential canaries planted across all transferable fields blocked on export (`secrets_blocked_on_export == 6`) with `0` canary substrings in serialized JSON (`canary_serialized_scan_leaks == 0`), plus `0` privacy widenings across all 3 privacy ceilings (`local_only`, `abstract_only`, `federated_skill`), `0` silent losses, and `0` duplicate records on idempotent re-import.
- **Cross-job ownership isolation, bound resume & ownership-safe rollback:** Rejects fresh nonzero offsets, rejects legacy jobs lacking a valid 64-hex `payload_sha256`, rejects tampered resume payloads, preserves complete persisted `id_mappings` AND durable `migration_id_reservations` across true cold restarts (`Weak::strong_count == 0`), isolates interleaved competing migrations (forward rollback of Job A preserves Job B's actual content & indexes across cold restart; reverse-order rollback of Job B preserves Job A's actual content & indexes; partial `in_progress` rollback releases reservations; out-of-band occupancy on resume and foreign-owned rollback attempts both fail closed), and exhaustively verifies **all `10,002` imported IDs** (zero sampling) are absent across RAM, SQLite `engrams`, `engrams_fts`, `HnswIndex`, and `DiscriminativeTokenIndex` — while surviving baseline inbound edges and `superseded_by` references are cleaned — live and after cold restart.
- **3 external ecosystem imports** (`claude_code`, `cursor_rules`, `mem0_jsonl`) with explicit lossy-mapping disclosures.
