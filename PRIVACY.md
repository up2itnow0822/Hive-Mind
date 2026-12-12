# Privacy & Data Boundary Specification

This document describes **precisely what HIVE MIND enforces today**, which automated tests back each claim, what data can cross a node boundary under each granular consent permission, and what **remains outside current formal verification**.

> **Honest Assurance Standard:** Automated unit tests (including receiver-observed negative egress tests) and the `hive-bench` privacy audit validate these properties under controlled test conditions. They do **not** replace an independent third-party cryptographic or compliance audit (e.g., SOC 2, ISO 27001, HIPAA). Organizations with regulated workloads should commission independent verification before making compliance claims.

---

## 1. Centralized Outbound Transport & Local-First Defaults

Every governed outbound HTTP request in `hived` — including startup `--peers` bootstrap discovery, API peer registration (`POST /v1/federation/peers`), peer recall auctions, FL rounds, background gossip, immune attestation/revocation, TAXII 2.1 push, and MISP push — routes exclusively through **`GovernedHttpClient`** (`crates/hive-node/src/egress.rs`), whose inner `reqwest::Client` is private to that module.

Out of the box, every `hived` node starts in **strict `local_only` mode** using the built-in local hash embedder:

| Control | Default Value | Enforced Behavior & Test Coverage |
|---|---|---|
| Node federation mode (`--federation-mode`) | `local_only` | Governed peer recall, startup `--peers` bootstrap, API peer discovery, FL updates, immune attestation/revocation, and background gossip are blocked with `0` wire requests (`api::tests::governed_egress_blocks_wire_requests_on_denial_startup_missing_store_revocation_and_audit_failure`). |
| Mandatory durable SQLite audit store (`--db`) | Required for governed egress | `record_egress_durable` refuses governed outbound HTTP calls on in-memory nodes lacking `--db` or when SQLite audit persistence fails, aborting before TCP transmission (`0` wire hits verified). |
| Recall peer flag (`include_peers` in REST, SDK, CLI, MCP, `/ui`) | `false` | Every query stays local unless the caller explicitly sets `include_peers: true` **and** `allow_peer_recall` is enabled. |
| Outbound query metadata (`strip_query_metadata`) | `true` | Even when peer recall is enabled, `tags` are cleared (`[]`), `desired_kind` is cleared (`null`), and `session_id` is replaced with `"redacted-session"`. |
| Per-memory privacy tier (`privacy_tier`) | `local_only` | Newly ingested memories never leave the owning node. Ephemeral tiers (`temp`, `short`) are hard-capped to `local_only` with an explicit API warning if a broader tier is requested. |
| Nurse-Bee sleep consolidation | Strictest inheritance | Consolidated procedural rules inherit the strictest `PrivacyTier` of all source episodes (`LocalOnly` if any source was `LocalOnly`). |
| Online backup manifests (`manifest.json`) | Zero plaintext excerpts | Backup manifests store only cryptographic hashes, counts, and probe `(engram_id, content_sha256)` — never plaintext memory content. Note: `state.db` itself contains stored memories; encrypt backup volumes at rest for sensitive data. |

---

## 2. Granular Explicit Federation Consent Modes

Operators control outbound behavior explicitly via CLI (`--federation-mode`), REST (`GET/POST /v1/federation/consent`), CLI (`hive consent`), or the `/ui` granular consent checkboxes. Consent is persisted in SQLite (`federation_consent` table) and re-checked inside `GovernedHttpClient` immediately prior to transmission so revocations take effect immediately:

| Preset Mode | `allow_peer_recall` | `allow_peer_discovery` | `allow_fl_updates` | `allow_gossip` *(+ immune co-sign/revocation)* |
|---|---:|---:|---:|---:|
| `local_only` *(default)* | `false` | `false` | `false` | `false` |
| `explicit_opt_in` | `true` *(only when `include_peers=true`)* | `true` | **`false`** *(opt in separately)* | **`false`** *(opt in separately)* |
| `mesh_enabled` | `true` | `true` | `true` | `true` |

Every individual boolean gate (`allow_peer_recall`, `allow_fl_updates`, `allow_gossip`, `allow_peer_discovery`, `strip_query_metadata`) can be toggled independently via `POST /v1/federation/consent` or `/ui`.

When a governed outbound request is blocked by policy:
1. `GovernedHttpClient` returns an error (`403 Forbidden` on discovery; `peers_queried: 0` + `federation_blocked_reason` on recall) without sending any HTTP request.
2. `hived` attempts to append a blocked record (`allowed: false`, `bytes_sent: 0`, `outcome: "blocked"`) to `egress_audit` (logging an error if blocked-row persistence fails, while still never sending network bytes).

---

## 3. Fail-Closed Pre-Send Egress Audit & Mechanically Derived Wire Inventory

Every allowed governed outbound HTTP transmission executes a 5-step sequence inside `GovernedHttpClient`:
1. **SSRF Validation:** `validate_outbound_url` rejects forbidden schemes, loopback/private/link-local/metadata IPs (unless explicitly configured for private mesh/test), and disables HTTP redirects (`Policy::none()`).
2. **Single Wire Serialization:** JSON payloads are serialized once into exact wire bytes (`body_bytes`); `bytes_sent = body_bytes.len()` and `fields_sent = extract_wire_json_fields(&wire_val, ...)` are derived mechanically from the serialized JSON object (for GET requests, `fields_sent = ["http_get_url"]` and `bytes_sent = url.len()`).
3. **Just-in-Time Consent & Mandatory Durable Pre-Send Audit:** Under the node write lock right before dispatch, `GovernedHttpClient` verifies the active `OutboundGate` and calls `record_egress_durable` (`outcome = "pending"`). If no SQLite store (`--db`) is attached or the SQLite transaction fails, **the outbound HTTP call aborts with zero bytes transmitted**.
4. **Post-Send Reconciliation:** After HTTP completion, `update_egress_outcome` updates the row with final `outcome` (`"sent"`, `"http_error"`, or `"network_error"`) and `http_status`.
5. **Dual Monotonic Lifetime Accounting:** `egress_lifetime_stats` tracks both `total_bytes_sent` (authorized pre-send payload bytes) and `confirmed_bytes_sent` (bytes confirmed delivered with HTTP `2xx` status), returned alongside bounded detail-window metadata (`window_count`, `window_limit`, `truncated`, up to 5,000 recent rows) via `GET /v1/audit/egress`, `hive egress`, MCP `hive_federation_audit`, `hive://egress-audit`, and `/ui`.

| Operation | `OutboundGate` | Wire Fields (`fields_sent`) | What Never Leaves |
|---|---|---|---|
| **Peer Recall Auction** (`POST /v1/federation/auction`) | `PeerRecall` | Mechanically extracted from `QueryPacket` JSON: `caller_zone`, `desired_kind(null)`, `include_peers`, `query_id`, `query_text(scrubbed)`, `session_id(redacted)`, `sla`, `tags(empty)`, `top_k` *(unmasked only if `strip_query_metadata=false`)* | Unredacted query secrets/PII, local `LocalOnly` memories, raw per-memory embeddings |
| **Bootstrap / API / Gossip Manifest** (`GET /v1/federation/manifest`) | `PeerDiscovery` / `Gossip` | `http_get_url` *(response returns `node_id`, `public_key_hex`, coarse DP-noised centroids `<= 4`, shareable `topic_tags`)* | `LocalOnly` memory contents, `LocalOnly` tags, raw per-memory embeddings |
| **Federated Learning** (`POST /v1/federation/fl-update`, `/apply-policy`, gossip `/v1/status`) | `FlUpdates` / `GossipFl` | Mechanically extracted JSON keys (`clip_norm`, `dp_sigma`, `round` / `blend`, `round`, `theta_fed`; or `http_get_url` for status pull) | Memory text, embeddings, query text, user IDs |
| **Immune Gossip / Attestation / Revocation** (`POST /v1/immune/*`) | `Gossip` | Mechanically extracted JSON keys from `DefensiveAntibody`, `VaccinePackage`, or `VaccineRevocation` | Local benign memories, raw user prompts |
| **TAXII 2.1 / MISP Export** (`POST /v1/immune/vaccines/:id/push/*`) | `PublicThreatIntel` *(requires `dry_run_passed` + `human_approved_for_public_export`)* | Mechanically extracted JSON keys from serialized TAXII envelope or MISP event | Unapproved drafts, raw PII/emails/keys/paths |

---

## 4. Known Limitations & Honest Boundaries

1. **SQLite Durability Mode (`PRAGMA synchronous=NORMAL`):** SQLite WAL with `synchronous=NORMAL` is crash-safe against process crashes and OS-level exits while maintaining low write latency, but is not an unconditional power-loss fsync guarantee (`synchronous=FULL` or verified off-host snapshots should be used where sudden host power loss is in threat scope).
2. **Regex-Based Redaction (`PrivacySentry`):** `PrivacySentry` strips common secrets (`sk-*`, bearer/API keys, AWS prefixes), emails, phone numbers, IPv4 addresses, and home paths before abstract sharing or outbound query forwarding. Regex redaction is **defense-in-depth**, not a complete natural-language DLP classifier — sensitive domain text placed in `abstract_only` or `federated_skill` memories or typed into opted-in peer queries can still convey semantic meaning. Keep sensitive knowledge in `local_only`.
3. **Differential Privacy Accounting:** Routing centroids and 12-float FL deltas apply `OsRng` Gaussian perturbation and L2 clipping, and `hive-bench` measures empirical centroid distance (`max_cos_to_LocalOnly`, `mean_DP_L2`) plus `0` leaks across 300 cross-node recalls (2,400 bids). Formal end-to-end `(epsilon, delta)` Rényi DP composition tracking across unlimited rounds is planned for a future release and should not be assumed yet.
4. **Optional External Providers (Embedders, Consolidators & Web Foragers):** `GovernedHttpClient` governs all `hived` federation, gossip, immune, and threat-intel traffic. Explicitly configuring external providers (`--embedder openai`, `--embedder ollama` pointing at a non-loopback host, or running `@hive-mind/forager` in `live_search` mode against Brave/Tavily/Exa) transmits the corresponding text to those operator-configured endpoints. Use the default local hash embedder and loopback Ollama (`http://127.0.0.1:11434`) for strictly air-gapped operation.
5. **Backup Encryption at Rest:** Snapshots verify cryptographic integrity and signer identity (`manifest.json` contains zero plaintext memory excerpts), while `state.db` is standard SQLite. Store backups on encrypted volumes (e.g., APFS FileVault, LUKS, encrypted ZFS/NAS datasets, or KMS-encrypted buckets) when backing up sensitive memories; built-in application-layer snapshot encryption is planned for a future release.
