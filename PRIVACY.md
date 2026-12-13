# Privacy & Data Boundary Specification

This document describes **precisely what HIVE MIND enforces today**, which automated tests back each claim, what data can cross a node boundary under each granular consent permission, and what **remains outside current formal verification**.

> **Honest Assurance Standard:** Automated unit tests (including receiver-observed negative egress tests, transient-store refusal tests, and deterministic concurrent-revocation tests) and the `hive-bench` privacy audit validate these properties under controlled test conditions. They do **not** replace an independent third-party cryptographic or compliance audit (e.g., SOC 2, ISO 27001, HIPAA). Organizations with regulated workloads should commission independent verification before making compliance claims.

---

## 1. Centralized Outbound Transport & Local-First Defaults

Every governed outbound HTTP request in `hived` — including startup `--peers` bootstrap discovery, API peer registration (`POST /v1/federation/peers`), peer recall auctions, FL rounds, background gossip, immune attestation/revocation, TAXII 2.1 push, and MISP push — routes exclusively through **`GovernedHttpClient`** (`crates/hive-node/src/egress.rs`), whose inner `reqwest::Client` is private to that module.

Out of the box, every `hived` node starts in **strict `local_only` mode** using the built-in local hash embedder:

| Control | Default Value | Enforced Behavior & Test Coverage |
|---|---|---|
| Node federation mode (`--federation-mode`) | `local_only` | Governed peer recall, startup `--peers` bootstrap, API peer discovery, FL updates, immune attestation/revocation, and background gossip are blocked with `0` wire requests (`api::tests::governed_egress_blocks_wire_requests_on_denial_startup_missing_store_revocation_and_audit_failure`). |
| Verified file-backed SQLite audit store (`--db`) | Required for governed egress | `HiveStore::verify_durable_file_backed()` inspects SQLite `PRAGMA database_list`, `PRAGMA journal_mode`, and OS `symlink_metadata().is_file()`. `record_egress_durable` refuses governed outbound HTTP on nodes lacking `--db` **and** on transient/non-file-backed SQLite stores (`:memory:`, empty path `""`, `open_in_memory()`, `mode=memory`, or `journal_mode=memory/off`), returning HTTP `503` with `0` wire hits (`api::tests::v113_transient_store_concurrent_revocation_degraded_audit_and_restart_persistence`). |
| Recall peer flag (`include_peers` in REST, SDK, CLI, MCP, `/ui`) | `false` | Every query stays local unless the caller explicitly sets `include_peers: true` **and** `allow_peer_recall` is enabled. |
| Outbound query metadata (`strip_query_metadata`) | `true` | Even when peer recall is enabled, `tags` are cleared (`[]`), `desired_kind` is cleared (`null`), and `session_id` is replaced with `"redacted-session"`. |
| Per-memory privacy tier (`privacy_tier`) | `local_only` | Newly ingested memories never leave the owning node. Ephemeral tiers (`temp`, `short`) are hard-capped to `local_only` with an explicit API warning if a broader tier is requested. |
| Nurse-Bee sleep consolidation | Strictest inheritance | Consolidated procedural rules inherit the strictest `PrivacyTier` of all source episodes (`LocalOnly` if any source was `LocalOnly`). |
| Online backup manifests (`manifest.json`) | Zero plaintext excerpts | Backup manifests store only cryptographic hashes, counts, and probe `(engram_id, content_sha256)` — never plaintext memory content. Note: `state.db` itself contains stored memories; encrypt backup volumes at rest for sensitive data. |

---

## 2. Granular Explicit Federation Consent & Atomic Revocation Boundary

Operators control outbound behavior explicitly via CLI (`--federation-mode`), REST (`GET/POST /v1/federation/consent`), CLI (`hive consent`), or the `/ui` granular consent checkboxes. Consent is persisted in SQLite (`federation_consent` table) and synchronized with outbound dispatch through `GovernedHttpClient::apply_consent_update_atomically`:

- **Exact revocation admission boundary:** Every governed outbound call holds a shared read guard on `dispatch_gate` across `[consent check + durable pre-send audit + socket dispatch]` and monitors an atomic `consent_epoch` / `watch` revocation signal. Calling `POST /v1/federation/consent` increments `consent_epoch`, broadcasts the watch cancellation signal, acquires the exclusive `dispatch_gate.write()` barrier (draining/cancelling any pending pre-send or in-flight select tasks), and persists the updated policy before returning HTTP `200`.
- **Tested scope vs network physics:** In the deterministic barrier- and `watch`-epoch-synchronized concurrent revocation test (`api::tests::v113_transient_store_concurrent_revocation_degraded_audit_and_restart_persistence`), an admitted request paused before socket `send()` aborts with `outcome = "revoked_before_dispatch"` and `0` receiver-observed hits. This verifies the pre-dispatch admission boundary in that tested scenario; it does not constitute packet-capture proof across all possible OS/network scheduling interleavings, and bytes already written to a kernel TCP socket prior to revocation cannot be recalled from the wire.

| Preset Mode | `allow_peer_recall` | `allow_peer_discovery` | `allow_fl_updates` | `allow_gossip` *(+ immune co-sign/revocation)* |
|---|---:|---:|---:|---:|
| `local_only` *(default)* | `false` | `false` | `false` | `false` |
| `explicit_opt_in` | `true` *(only when `include_peers=true`)* | `true` | **`false`** *(opt in separately)* | **`false`** *(opt in separately)* |
| `mesh_enabled` | `true` | `true` | `true` | `true` |

Every individual boolean gate (`allow_peer_recall`, `allow_fl_updates`, `allow_gossip`, `allow_peer_discovery`, `strip_query_metadata`) can be toggled independently via `POST /v1/federation/consent` or `/ui`.

When a governed outbound request is blocked by policy:
1. `GovernedHttpClient` sends `0` bytes over the network.
2. `hived` persists a blocked audit row (`allowed: false`, `bytes_sent: 0`, `outcome: "blocked"`) via `record_egress_blocked`. If blocked-row persistence succeeds, discovery returns `403 Forbidden` and recall returns `peers_queried: 0` with `federation_blocked_reason`. If blocked-row persistence fails (e.g., damaged SQLite table), `hived` marks `audit_degraded = true`, increments `audit_write_failures`, and surfaces HTTP `503 Service Unavailable` rather than silently discarding the audit failure.

---

## 3. Fail-Closed Pre-Send Egress Audit & Explicit Failure Classes

Every allowed governed outbound HTTP transmission executes a 6-step sequence inside `GovernedHttpClient`:
1. **SSRF Validation:** `validate_outbound_url` rejects forbidden schemes, loopback/private/link-local/metadata IPs (unless explicitly configured for private mesh/test), and disables HTTP redirects (`Policy::none()`).
2. **Single Wire Serialization:** JSON payloads are serialized once into exact wire bytes (`body_bytes`); `bytes_sent = body_bytes.len()` and `fields_sent = extract_wire_json_fields(&wire_val, ...)` are derived mechanically from the serialized JSON object (for GET requests, `fields_sent = ["http_get_url"]` and `bytes_sent = url.len()`).
3. **Atomic Admission & File-Backed Pre-Send Audit:** Under `dispatch_gate.read()` and `state.node.write()`, `GovernedHttpClient` verifies the active `OutboundGate` and calls `record_egress_durable` (`outcome = "pending"`). If no verified file-backed SQLite store is attached or the SQLite transaction fails, **the outbound HTTP call aborts with HTTP `503` and zero bytes transmitted**.
4. **Pre-Socket Revocation Re-Check & Guarded Send:** Immediately before `send()`, `GovernedHttpClient` re-verifies `consent_epoch` and races the HTTP future against the `watch` revocation signal.
5. **Transactional Append, Fail-Closed Migration, Pending Retention Protection & Caller-Visible Reconciliation:** `append_egress_audit` executes strict `INSERT INTO egress_audit` (rejecting duplicates and enforcing `inserted_rows == 1` and `stats_updated == 1` inside a single SQLite transaction so abnormal/zero-row inserts roll back without distorting lifetime counters; `store::tests::append_egress_audit_enforces_exact_single_row_and_transactional_rollback`). Legacy database migration (`init_schema`) inspects `PRAGMA table_info`, executes conditional DDL + strict JSON parsing + exact 1-row normalization `UPDATE` and singleton `egress_lifetime_stats` `INSERT` inside one atomic SQLite transaction while preserving preexisting historical counters (`store::tests::audit_migration_enforces_exact_rows_rolls_back_faults_and_recovers_idempotently`). Retention pruning (`LIMIT 5000`) excludes `outcome = 'pending'` rows (`WHERE outcome != 'pending'`) so unfinished audit entries survive retention pressure (`store::tests::pending_egress_audit_survives_retention_pressure_and_missing_rows_fail_loudly`). After HTTP or in-process completion, `update_egress_outcome` persists final `outcome` and `http_status`, returning an error on missing IDs or non-1 affected-row counts. Because a post-send audit failure cannot undo an already-sent request, tested HTTP paths mark `audit_degraded = true`, increment `audit_write_failures`, record `last_audit_error`, and return HTTP `503`, while in-process `federated_recall_in_process` marks `audit_degraded = true` and preserves the explicit failure warning in the final returned `RecallCoalition.federation_blocked_reason` (`node::tests::in_process_federated_recall_preserves_audit_failure_warning_and_degraded_state`).
6. **Strict Ledger Reads, Startup Propagation & Cold-Restart Verification:** `open_persistent_full` propagates SQLite ledger load errors (`?`) rather than swallowing them, and `egress_lifetime_stats` persists both `total_bytes_sent` (authorized pre-send payload bytes) and `confirmed_bytes_sent` (bytes confirmed delivered with HTTP `2xx`). Persistence is verified across a **true cold restart** (gracefully shutting down the HTTP server, dropping all handles and verifying `Arc::strong_count == 0` via `Weak<RwLock<HiveNode>>`, then cold-booting a brand-new `HiveNode` + HTTP server and comparing exact entry IDs and monotonic totals over HTTP). `GET /v1/audit/egress` NEVER silently falls back to RAM counters when an attached SQLite ledger cannot be read — it returns HTTP `503` (`egress_audit_ledger_unavailable`, `audit_degraded: true`), and `GET /v1/status` exposes `durable_audit_store`, `egress_ledger_available`, `audit_degraded`, `audit_write_failures`, and `last_audit_error`.

| Operation | `OutboundGate` | Wire Fields (`fields_sent`) | What Never Leaves |
|---|---|---|---|
| **Peer Recall Auction** (`POST /v1/federation/auction`) | `PeerRecall` | Mechanically extracted from `QueryPacket` JSON: `caller_zone`, `desired_kind(null)`, `include_peers`, `query_id`, `query_text(scrubbed)`, `session_id(redacted)`, `sla`, `tags(empty)`, `top_k` *(unmasked only if `strip_query_metadata=false`)* | Unredacted query secrets/PII, local `LocalOnly` memories, raw per-memory embeddings |
| **Bootstrap / API / Gossip Manifest** (`GET /v1/federation/manifest`) | `PeerDiscovery` / `Gossip` | `http_get_url` *(response returns `node_id`, `public_key_hex`, coarse DP-noised centroids `<= 4`, shareable `topic_tags`)* | `LocalOnly` memory contents, `LocalOnly` tags, raw per-memory embeddings |
| **Federated Learning** (`POST /v1/federation/fl-update`, `/apply-policy`, gossip `/v1/status`) | `FlUpdates` / `GossipFl` | Mechanically extracted JSON keys (`clip_norm`, `dp_sigma`, `round` / `blend`, `round`, `theta_fed`; or `http_get_url` for status pull) | Memory text, embeddings, query text, user IDs |
| **Immune Gossip / Attestation / Revocation** (`POST /v1/immune/*`) | `Gossip` | Mechanically extracted JSON keys from `DefensiveAntibody`, `VaccinePackage`, or `VaccineRevocation` | Local benign memories, raw user prompts |
| **TAXII 2.1 / MISP Export** (`POST /v1/immune/vaccines/:id/push/*`) | `PublicThreatIntel` *(requires `dry_run_passed` + `human_approved_for_public_export`)* | Mechanically extracted JSON keys from serialized TAXII envelope or MISP event | Unapproved drafts, raw PII/emails/keys/paths |

---

## 4. Known Limitations & Honest Boundaries

1. **SQLite Durability Mode (`PRAGMA synchronous=NORMAL`):** SQLite WAL with `synchronous=NORMAL` is crash-safe against process crashes and OS-level exits while maintaining low write latency, but is not an unconditional sudden power-loss fsync guarantee (`synchronous=FULL` or verified off-host snapshots should be used where sudden host power loss is in threat scope).
2. **Regex-Based Redaction (`PrivacySentry`):** `PrivacySentry` strips common secrets (`sk-*`, bearer/API keys, AWS prefixes), emails, phone numbers, IPv4 addresses, and home paths before abstract sharing or outbound query forwarding. Regex redaction is **defense-in-depth**, not a complete natural-language DLP classifier — sensitive domain text placed in `abstract_only` or `federated_skill` memories or typed into opted-in peer queries can still convey semantic meaning. Keep sensitive knowledge in `local_only`.
3. **Differential Privacy Accounting:** Routing centroids and 12-float FL deltas apply `OsRng` Gaussian perturbation and L2 clipping, and `hive-bench` measures empirical centroid distance (`max_cos_to_LocalOnly`, `mean_DP_L2`) plus `0` leaks across 300 cross-node recalls (2,400 bids). Formal end-to-end `(epsilon, delta)` Rényi DP composition tracking across unlimited rounds is planned for a future release and should not be assumed yet.
4. **Optional External Providers (Embedders, Consolidators & Web Foragers):** `GovernedHttpClient` governs all `hived` federation, gossip, immune, and threat-intel traffic. Explicitly configuring external providers (`--embedder openai`, `--embedder ollama` pointing at a non-loopback host, or running `@hive-mind/forager` in `live_search` mode against Brave/Tavily/Exa) transmits the corresponding text to those operator-configured endpoints. Use the default local hash embedder and loopback Ollama (`http://127.0.0.1:11434`) for strictly air-gapped operation.
5. **Backup Encryption at Rest:** Snapshots verify cryptographic integrity and signer identity (`manifest.json` contains zero plaintext memory excerpts), while `state.db` is standard SQLite. Store backups on encrypted volumes (e.g., APFS FileVault, LUKS, encrypted ZFS/NAS datasets, or KMS-encrypted buckets) when backing up sensitive memories; built-in application-layer snapshot encryption is planned for a future release.
