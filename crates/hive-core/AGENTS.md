# `crates/hive-core/` — Micro-Actor Memory & Cortex Engine Contract

## Purpose
Owns the core Rust library for HIVE MIND: virtual micro-actor memories (`EngramActor`), self-evolving hysteresis tiers, hybrid HNSW + rare-token indexing, stigmergy, defensive immune/vaccine subsystems, SQLite WAL storage and verified online backups, commercial P1 governance, Enterprise v2.0.x RBAC/multi-tenant/audit/fleet/analytics/marketplace, and Cortex hybrid retrieval/vault/inbox/serendipity/Blood bridge modules.

## Ownership
- Core memory engine: `engram.rs`, `tiers.rs`, `reconfig.rs`, `hnsw.rs`, `stigmergy.rs`, `embeddings.rs`, `types.rs`, `node.rs`, `lib.rs`.
- Storage & backups: `store.rs`, `backup.rs`.
- Security, immune & federation: `security.rs`, `vaccine.rs`, `taxii.rs`, `federation.rs`.
- Commercial P1 governance: `commercial.rs`, `contradiction.rs`, `migrate.rs`.
- Enterprise v2.0.x: `enterprise_types.rs`, `enterprise_store.rs`, `enterprise.rs`, `enterprise_p2.rs`.
- Cortex, Self-Improve & Phase 2 SOTA extensions: `turbo_index/`, `blood_bridge/` (zero-copy `libhive_blood_engine.a` FFI + `ndjson-v1`/Rust fallback), `graph_layout/`, `vault/` (sync `[[wikilinks]]`, lossless `vault_rel_path` round-trip, `notify` watcher), `inbox/`, `serendipity/`, `self_improve/` (archive + restore), `extractor/`, `context_compiler/`, `preflight/` (`PF-1..PF-10`), `credential_guard.rs`, `neural_embed.rs`, `neural_cache.rs`.
- **PSI-first + L1–L2 RSI:** `self_improve/` runs PSI 4 phases before RSI L1–L2 sandbox review, persists `self_improve_cycles` / `reuse_tracker` / `self_improve_undo_archives`, and fails closed (`403`) on `rsi_level >= 3`, `weight_rewrite`, `aide_squared`, `live_production`, `wallet`, or `credentials` without `explicit_go == true` and finite `cost_cap_usd > 0`.
- **Bi-temporal & Preflight invariants:** Preserve `valid_from`/`valid_to`/`recorded_at`/`invalidated_at` across `as_of` queries; keep Preflight fail-closed on critical rules, `credential_guard`-validated (`key_ref` vault pointers only), and scoped to `(session_id, turn_sha256, action_kind, target_service, max_cost_usd)`.

## Local Contracts
- **Privacy & federation defaults:** `PrivacyTier::LocalOnly`, `QueryPacket.include_peers = false`, `FederationMode::LocalOnly`, `strip_query_metadata = true`. Raw per-memory embeddings never leave the node.
- **Quarantine gate:** External/foraged content lands only in `Temp` or corroborated `Short` — never directly in `Medium`, `Long`, or `Perm`.
- **Multi-tenant boundaries:** Enforce tenant scoping across storage, secondary indexes, provenance chains (reject dangling/cross-tenant `derived_from_ids`), composite-PK `migration_jobs`, and Cortex tables (`cortex_inbox_items`, `cortex_vault_links`, `cortex_serendipity_bridges`).
- **Append-only audit:** `enterprise_audit_chain` and `enterprise_audit_checkpoints` remain protected by SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers + SHA-256 chain + Ed25519 signatures.
- **Analytics privacy:** Clamp `k_min >= 5` fail-closed and exclude revoked/deleted memories.
- **Blood fallback:** Accelerator calls (`ndjson-v1`) must fail back seamlessly to deterministic Rust implementations when the Blood binary is absent, fails `--health`, or hits timeout/size ceilings. Cross-crate callers must query `hive_core::is_blood_ffi_linked()` rather than `cfg!(hive_blood_ffi)` (which is emitted only inside `hive-core/build.rs`).
- **Branding:** Export zero `MapMe`/`mapme` strings in generated vault notes, schemas, or API payloads.

## Work Guidance
- Keep engine logic inward of `hive-node` HTTP/Axum transport; preserve `Result` error semantics and provenance metadata across every transformation.
- Make SQLite schema migrations additive and idempotent, preserving existing `schema_migrations` and `egress_audit` invariants.
- Run credential redaction before serving snapshots, inbox items, serendipity excerpts, or vault exports without corrupting stored originals.

## Verification
```bash
cargo test -p hive-core
cargo build -p hive-core
```

## Child DOX Index
- None.
- Parent retains: repository-wide invariants, SHA-256 Git format, and release workflows.
