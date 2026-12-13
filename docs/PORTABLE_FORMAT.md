# HIVE MIND Portable Memory Format (`hive-portable-v1`)

This specification defines the open, documented, deterministic JSON interchange format (`hive-portable-v1`) and cross-ecosystem migration protocol implemented in `crates/hive-core/src/migrate.rs` and `crates/hive-core/src/commercial.rs` (available via REST `POST /v1/migrate/{export,import}`, `GET /v1/migrate/jobs`, `POST /v1/migrate/jobs/:job_id/rollback`, CLI `hive migrate`, MCP `hive_migrate`, and the `/ui` Migration tab).

## 1. Design Guarantees

1. **Zero Silent Data Loss:** Every field that cannot be represented in an external format or is excluded during export/import (e.g., revoked sources, soft-deleted records, credential-bearing memories, privacy-ceiling downgrades, or external formats lacking graph edges) is explicitly reported in `lossy_mappings` (`record_id`, `field`, `reason`).
2. **Strict Non-Widening Privacy Ceiling:** Export and import accept a `privacy_ceiling` (`local_only` | `abstract_only` | `federated_skill`). Records are **never** promoted to a broader privacy tier than their source tier or the active ceiling; any stricter ceiling clamps downward and records an explicit `lossy_mappings` entry.
3. **Defined-Pattern Serialized Credential & Private-Key Filtering:** Export and import deterministically scan the **entire serialized JSON representation** of every engram and contradiction (`portable_engram_contains_credential`, `contradiction_contains_credential` — covering `content`, `abstract_form`, `tags`, `provenance.source_id`/`source_uri`/`location`/`author_agent`, `edges`, `reinforcement_history`, `tier_history`, and contradiction text/notes) plus a final fail-closed scan on the assembled export payload against the defined pattern filter for PEM private keys (`-----BEGIN ... PRIVATE KEY-----`), API tokens (`sk-*`, `ghp_*`, `AKIA*`, `Bearer ...`), and Ed25519/node secret markers (`ed25519_secret_key`, `private_key_hex`, `api_secret=...`). Node Ed25519 signing keys are never exported into portable bundles, and any bundle must assert `credentials_excluded: true` or validation fails closed. *(Honest boundary: enforces the defined pattern scanner and 6-canary synthetic test contract as defense-in-depth; cannot guarantee detection of arbitrary unknown secret formats.)*
4. **Deterministic Cryptographic Integrity & Canonical Trust Admission:** Every `hive-portable-v1` bundle computes `bundle_sha256 = SHA256("hive-portable-v1" || canonical_json(engrams) || canonical_json(contradictions))`. Tampered records, modified counts, duplicate IDs, non-canonical/forged `provenance.verification_status` (anything other than `"recorded_origin_unverified_truth"`), invalid edges (`weight` outside `[0.0, 1.0]` or empty `target_id`), or out-of-bounds `q_value`/`importance` fail validation closed before any state mutation. Import enforces the same revoked-source/peer lineage admission check (`check_provenance_and_peer_admission`) as direct `ingest()` and fail-closed `ingest_fast_bulk()`, plus full-bundle transitive revocation closure across `derived_from_ids`.
5. **Bit-Exact Graph Restoration, Fail-Closed Bound Resumable Chunking & Exhaustive Atomic Rollback:**
   - `dry_run: true` parses, validates, reports exact `total_records`, `imported_count`, `skipped_duplicates`, `privacy_clamped`, `credentials_blocked`, and `lossy_mappings` without mutating SQLite or HNSW.
   - Re-importing the exact same payload (`idempotent`) skips already-present IDs (`0` duplicates).
   - Portable graph edges (`EngramEdge`) across all **7** `EdgeType` variants (`Associates`, `Causes`, `Refines`, `DerivedFrom`, `Contradicts`, `CoUseful`, `Shortcut`) are restored directly without invoking `upsert_edge`, preserving weak `< 0.08` weights, exact `f32::to_bits()` bit patterns (verified sensitive to 1-ULP mutations), and exact historical `updated_at` timestamps.
   - Fresh imports (with or without a caller-chosen `resume_job_id`) fail closed if a nonzero `resume_offset` is supplied, precompute the complete full-bundle `id_mappings` across `0..total_records` ONCE at offset `0`, and persist that complete mapping plus the 64-hex `payload_sha256` inside SQLite `migration_jobs`. Resuming an `in_progress` job fails closed on legacy/empty/invalid `payload_sha256`, payload digest mismatch, format mismatch, `total_records` mismatch, `resume_offset != processed_records`, or any payload ID missing from the persisted `id_mappings` — preserving cross-chunk and cross-collision target continuity across true cold SQLite restarts (`Weak::strong_count == 0`).
   - Each batch commits atomically inside a single SQLite transaction (`persist_migration_batch_atomic`) before RAM indexes update, and `POST /v1/migrate/jobs/:job_id/rollback` atomically deletes every imported engram and contradiction while scrubbing inbound edges and `superseded_by` references on surviving nodes (`rollback_migration_atomic`), exhaustively verified across all `10,002` imported IDs (zero sampling) on RAM, SQLite `engrams`, `engrams_fts`, `HnswIndex`, and `DiscriminativeTokenIndex`, plus surviving baseline cross-references, both live and after a true cold restart (`Weak::strong_count == 0`).

---

## 2. Top-Level `PortableBundleV1` Schema (`hive-portable-v1`)

```json
{
  "schema_version": "hive-portable-v1",
  "exported_at": 1797120000,
  "source_node_id": "workstation-alpha",
  "privacy_ceiling": "local_only",
  "credentials_excluded": true,
  "record_count": 2,
  "bundle_sha256": "<64-char lowercase hex SHA-256>",
  "engrams": [ /* PortableEngramV1[] */ ],
  "contradictions": [ /* ContradictionResolution[] */ ],
  "lossy_mappings": [
    { "record_id": "...", "field": "credentials", "reason": "excluded raw credential/private key material" }
  ]
}
```

### `PortableEngramV1` Required & Preserved Fields

| Field | Type | Preserved on Round-Trip | Notes |
|---|---|---:|---|
| `id` | `string` | 100% | Unique non-empty identifier (UUID or deterministic external ID) |
| `kind` | `episodic \| semantic \| procedural \| fact \| event \| insight` | 100% | Memory taxonomy |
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
| `provenance` | `MemoryProvenance?` | 100% | `source_id`, `source_type`, `source_uri`, `location`, `content_sha256`, `ingested_at`, `author_agent`, `derived_from_ids`, `verification_status: "recorded_origin_unverified_truth"` |
| `edges` | `EngramEdge[]` | 100% | Directed typed graph edges (`target_id`, `edge_type`, `weight`, `updated_at`), restored verbatim including weak `< 0.08` weights and historical timestamps |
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

The release benchmark suite (`crates/hive-bench/src/commercial_bench.rs` -> `migration_audit` in `benchmarks/evidence-v1.2.2.json`) verifies:
- **`10,002`-memory bit-exact canonical round-trip** across `hive-portable-v1` comparing EVERY portable field (`f32::to_bits()` for `q_value` and edge weights, proven sensitive to 1-ULP mutations), all `143` directed edges covering all **7** `EdgeType` variants (`Associates`, `Causes`, `Refines`, `DerivedFrom`, `Contradicts`, `CoUseful`, `Shortcut` — including weak `< 0.08` weights, historical `updated_at` timestamps, and 70 cross-chunk forward references), and full contradiction records (`100.00%` bit-exact canonical parity on the evaluated fixture).
- **Positive and negative credential controls:** `6/6` synthetic credential canaries planted across all transferable fields blocked on export (`secrets_blocked_on_export == 6`) with `0` canary substrings in serialized JSON (`canary_serialized_scan_leaks == 0`), plus `0` privacy widenings across all 3 privacy ceilings (`local_only`, `abstract_only`, `federated_skill`), `0` silent losses, and `0` duplicate records on idempotent re-import.
- **Fail-closed bound resumable chunking & exhaustive `10,002`-ID atomic rollback:** Rejects fresh nonzero offsets, rejects legacy jobs lacking a valid 64-hex `payload_sha256`, rejects tampered resume payloads, preserves complete persisted `id_mappings` across a true cold restart (`Weak::strong_count == 0`) between chunks, and verifies **all `10,002` imported IDs** (zero sampling) are absent from RAM, SQLite `engrams`, `engrams_fts`, `HnswIndex`, and `DiscriminativeTokenIndex` — while surviving baseline inbound edges and `superseded_by` references are cleaned — both live and after a true cold restart.
- **3 external ecosystem round-trips/imports** (`claude_code`, `cursor_rules`, `mem0_jsonl`) with explicit lossy-mapping disclosures.
