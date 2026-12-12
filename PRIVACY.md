# Privacy & Data Boundary Specification

This document describes **precisely what HIVE MIND guarantees today**, what data can cross a node boundary under each granular consent permission, and what **remains outside current formal verification**.

> **Honest Assurance Standard:** Automated unit tests and the `hive-bench` privacy audit validate these properties under controlled test conditions. They do **not** replace an independent third-party cryptographic or compliance audit (e.g., SOC 2, ISO 27001, HIPAA). Organizations with regulated workloads should commission independent verification before making compliance claims.

---

## 1. Local-First Defaults (Zero Outbound Federation Bytes)

Out of the box, every `hived` node starts in **strict `local_only` mode** using the built-in local hash embedder:

| Control | Default Value | Effect |
|---|---|---|
| Node federation mode (`--federation-mode`) | `local_only` | **0 bytes** of peer recall, peer discovery, FL updates, immune attestation/revocation, or background gossip leave `hived`. |
| Granular outbound gates (`allow_peer_recall`, `allow_fl_updates`, `allow_gossip`, `allow_peer_discovery`) | all `false` | Every outbound peer operation is independently blocked and logged with `allowed: false`, `bytes_sent: 0`, `outcome: "blocked"`. |
| Recall peer flag (`include_peers` in REST, SDK, CLI, MCP, `/ui`) | `false` | Every query stays strictly local unless the caller explicitly requests peers **and** `allow_peer_recall` is enabled. |
| Outbound query metadata (`strip_query_metadata`) | `true` | Even when peer recall is enabled, `tags` are cleared (`[]`), `desired_kind` is cleared (`null`), and `session_id` is replaced with `"redacted-session"`. |
| Per-memory privacy tier (`privacy_tier`) | `local_only` | Newly ingested memories never leave the owning node. Ephemeral tiers (`temp`, `short`) are hard-capped to `local_only` with an explicit API warning if a broader tier is requested. |
| Nurse-Bee sleep consolidation | Strictest inheritance | Consolidated procedural rules inherit the strictest `PrivacyTier` of all source episodes (`LocalOnly` if any source was `LocalOnly`). |
| Online backup manifests (`manifest.json`) | Zero plaintext excerpts | Backup manifests store only cryptographic hashes, metadata counts, and probe `(engram_id, content_sha256)` — never plaintext memory content. Note: `state.db` itself contains stored memories; encrypt backup volumes at rest (FileVault / LUKS / ZFS / KMS) for sensitive data. |

---

## 2. Granular Explicit Federation Consent Modes

Operators control outbound behavior explicitly via CLI (`--federation-mode`), REST (`GET/POST /v1/federation/consent`), CLI (`hive consent`), or the `/ui` granular consent checkboxes. Consent is persisted in SQLite (`federation_consent` table):

| Preset Mode | `allow_peer_recall` | `allow_peer_discovery` | `allow_fl_updates` | `allow_gossip` *(+ immune co-sign/revocation)* |
|---|---:|---:|---:|---:|
| `local_only` *(default)* | `false` | `false` | `false` | `false` |
| `explicit_opt_in` | `true` *(only when `include_peers=true`)* | `true` | **`false`** *(opt in separately)* | **`false`** *(opt in separately)* |
| `mesh_enabled` | `true` | `true` | `true` | `true` |

Every individual boolean gate (`allow_peer_recall`, `allow_fl_updates`, `allow_gossip`, `allow_peer_discovery`, `strip_query_metadata`) can also be toggled independently via `POST /v1/federation/consent` or the `/ui` checkboxes, and revoking back to `local_only` takes effect immediately.

When a caller sets `include_peers: true` on a `local_only` node (or calls `POST /v1/federation/peers` for remote manifest discovery while `allow_peer_discovery=false`), `hived`:
1. Blocks outbound transmission (`peers_queried: 0` on recall; HTTP `403 Forbidden` on remote peer discovery).
2. Populates `federation_blocked_reason` / error message explaining which policy gate blocked the call.
3. Durably appends a blocked record (`allowed: false`, `bytes_sent: 0`, `outcome: "blocked"`) to the persistent Outbound Egress Audit Log.

---

## 3. Fail-Closed Pre-Send Egress Audit & Exact Wire Inventory

Every allowed outbound HTTP transmission follows a **fail-closed durable pre-send protocol**:
1. **Before** spawning any outbound HTTP request, `hived` durably inserts an `egress_audit` row with `outcome = "pending"` and transactionally increments the monotonic `egress_lifetime_stats` SQLite table.
2. If persisting the audit row to SQLite fails, **`hived` aborts the outbound HTTP call** and returns an error (`federation_blocked_reason` / HTTP 500) rather than transmitting unaudited bytes.
3. After the HTTP request finishes, `hived` updates the audit row with the final `outcome` (`"sent"`, `"http_error"`, or `"network_error"`) and `http_status`.
4. `GET /v1/audit/egress` returns **both** the bounded recent row window (`window_count`, `window_limit`, `truncated`, retained up to 5,000 rows) **and** monotonic lifetime totals (`lifetime.total_events`, `lifetime.allowed_events`, `lifetime.blocked_events`, `lifetime.total_bytes_sent`), exposed identically across REST, CLI (`hive egress`), MCP (`hive_federation_audit`, `hive://egress-audit`), and `/ui`.

| Operation | Consent Gate | Exact Wire Fields Logged (`fields_sent`) | What Never Leaves |
|---|---|---|---|
| **Peer Recall Auction** (`POST /v1/federation/auction`) | `allow_peer_recall` | Derived directly from serialized wire JSON: `caller_zone`, `desired_kind(null)`, `include_peers`, `query_id`, `query_text(scrubbed)`, `session_id(redacted)`, `sla`, `tags(empty)`, `top_k` *(or raw `tags`/`desired_kind`/`session_id` ONLY if `strip_query_metadata=false`)* | Unredacted query secrets/PII, local `LocalOnly` memories, raw per-memory embeddings |
| **Peer Discovery / Gossip Manifest** (`GET /v1/federation/manifest`) | `allow_peer_discovery` / `allow_gossip` | `http_get_manifest` *(response returns `node_id`, `public_key_hex`, coarse DP-noised centroids `<= 4`, shareable `topic_tags`)* | `LocalOnly` memory contents, `LocalOnly` tags, raw per-memory embeddings |
| **Federated Learning** (`POST /v1/federation/fl-update`, `/apply-policy`, gossip `/v1/status`) | `allow_fl_updates` *(+ `allow_gossip` for background pull)* | `round`, `clip_norm`, `dp_sigma`, L2-clipped (`<= 1.0`), `OsRng` Gaussian-noised (`sigma >= 0.02`) 12-float `theta_fed` delta (`< 2 KB`) | Memory text, embeddings, query text, user IDs |
| **Immune Gossip / Attestation / Revocation** (`POST /v1/immune/*`) | `allow_gossip` | Signed `DefensiveAntibody`, `VaccinePackage`, or `VaccineRevocation` fields | Local benign memories, raw user prompts |
| **TAXII 2.1 / MISP Export** (`POST /v1/immune/vaccines/:id/push/*`) | Explicit operator call + `dry_run_passed=true` + `human_approved_for_public_export=true` | PrivacySentry-scrubbed STIX 2.1 bundle or MISP event | Unapproved drafts, raw PII/emails/keys/paths |

---

## 4. Known Limitations & Honest Boundaries

1. **Regex-Based Redaction (`PrivacySentry`):** `PrivacySentry` strips common secrets (`sk-*`, bearer/API keys, AWS prefixes), emails, phone numbers, IPv4 addresses, and home paths before abstract sharing or outbound query forwarding. Regex redaction is **defense-in-depth**, not a complete natural-language DLP classifier — domain-specific proprietary text placed inside an `abstract_only` or `federated_skill` memory or typed into an opted-in peer query can still reveal semantic context. Keep sensitive knowledge in `local_only`.
2. **Differential Privacy Accounting:** Routing centroids and 12-float FL deltas apply `OsRng` Gaussian perturbation and L2 clipping, and `hive-bench` measures empirical centroid distance (`max_cos_to_LocalOnly`, `mean_DP_L2`) plus `0` leaks across 300 cross-node recalls (2,400 bids). Formal end-to-end `(epsilon, delta)` Rényi DP composition tracking across unlimited rounds is planned for a future release and should not be assumed yet.
3. **Optional External Providers (Embedders, Consolidators & Web Foragers):** The zero-egress guarantee in `local_only` mode applies to `hived`'s built-in federation and local hash embedder. Explicitly configuring external providers (`--embedder openai`, `--embedder ollama` pointing at a non-loopback host, or running `@hive-mind/forager` in `live_search` mode against Brave/Tavily/Exa) transmits the corresponding text to those operator-configured external endpoints. Use the default local hash embedder and loopback Ollama (`http://127.0.0.1:11434`) for strictly air-gapped operation.
4. **Backup Encryption at Rest:** Snapshots verify cryptographic integrity and signer identity (`manifest.json` contains zero plaintext memory excerpts), while `state.db` is standard SQLite. Store backups on encrypted volumes (e.g., APFS FileVault, LUKS, encrypted ZFS/NAS datasets, or KMS-encrypted buckets) when backing up sensitive memories; built-in application-layer snapshot encryption is planned for a future release.
