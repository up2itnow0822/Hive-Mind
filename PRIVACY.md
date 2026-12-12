# Privacy & Data Boundary Specification

This document describes **precisely what HIVE MIND guarantees today**, what data can cross a node boundary under each operating mode, and what **remains outside current formal verification**.

> **Honest Assurance Standard:** Automated unit tests and the `hive-bench` privacy audit validate these properties under controlled test conditions. They do **not** replace an independent third-party cryptographic or compliance audit (e.g., SOC 2, ISO 27001, HIPAA). Organizations with regulated workloads should commission independent verification before making compliance claims.

---

## 1. Local-First Defaults (Zero Outbound Bytes)

Out of the box, every `hived` node starts in **strict local-only mode**:

| Control | Default Value | Effect |
|---|---|---|
| Node federation mode (`--federation-mode`) | `local_only` | **0 bytes** of peer recall, FL updates, or background gossip leave the node. |
| Recall peer flag (`include_peers` in REST, SDK, CLI, MCP, `/ui`) | `false` | Every query stays strictly local unless the caller explicitly requests peers **and** the operator has enabled consent. |
| Outbound query metadata (`strip_query_metadata`) | `true` | Even when federation is enabled, `tags`, `desired_kind`, and `session_id` are stripped before forwarding (`session_id` becomes `"redacted-session"`). |
| Per-memory privacy tier (`privacy_tier`) | `local_only` | Newly ingested memories never leave the owning node. Ephemeral tiers (`temp`, `short`) are hard-capped to `local_only` with an explicit API warning if a broader tier is requested. |
| Nurse-Bee sleep consolidation | Strictest inheritance | Consolidated procedural rules inherit the strictest `PrivacyTier` of all source episodes (`LocalOnly` if any source was `LocalOnly`). |
| Online HTTP backup (`POST /v1/admin/backup`) | `include_key: false` | Ed25519 private keys are omitted from HTTP snapshots unless explicitly requested (`0600` file permissions when exported). |

---

## 2. Explicit Federation Consent Modes

Operators control outbound behavior explicitly via CLI (`--federation-mode`), REST (`GET/POST /v1/federation/consent`), CLI (`hive consent`), or the `/ui` header badge. Consent is persisted in SQLite (`federation_consent` table):

| Mode | Outbound Peer Recall | Outbound FL Policy Deltas | Background Peer Gossip |
|---|---|---|---|
| `local_only` *(default)* | Blocked (`0 B`, audited) | Blocked (`0 B`, audited) | Disabled |
| `explicit_opt_in` | Allowed **only** when request sets `include_peers: true` | Allowed when operator calls `/v1/federation/fl-round` | Disabled |
| `mesh_enabled` | Allowed when request sets `include_peers: true` | Allowed | Enabled with registered/pinned peers |

When a caller sets `include_peers: true` on a `local_only` node, `hived`:
1. Returns local results immediately with `peers_queried: 0`.
2. Populates `federation_blocked_reason` explaining why peers were not queried.
3. Appends a blocked record (`allowed: false`, `bytes_sent: 0`) to the persistent Outbound Egress Audit Log.

---

## 3. Exact Outbound Egress Matrix & Audit Log

Every allowed or blocked outbound transmission is persisted in SQLite (`egress_audit`, bounded to latest 5,000 entries) and exposed via `GET /v1/audit/egress`, `hive egress`, MCP tool `hive_federation_audit`, MCP resource `hive://egress-audit`, and the `/ui` dashboard.

| Operation | Exact Fields Transmitted | What Never Leaves |
|---|---|---|
| **Peer Recall Auction** (`POST /v1/federation/auction`) | `scrubbed_query_text`, `sla`, `top_k` *(+ `tags`, `desired_kind`, `session_id` ONLY if operator sets `strip_query_metadata=false`)* | Raw unredacted query secrets/PII, local `LocalOnly` memories, raw per-memory embeddings |
| **Peer Routing Manifest** (`GET /v1/federation/manifest`) | `node_id`, `public_key_hex`, coarse DP-noised centroids (`<= 4` clusters, cached per mutation epoch using `OsRng`), `topic_tags` of shareable cells only | `LocalOnly` memory contents, `LocalOnly` tags, raw per-memory embeddings |
| **Federated Learning** (`POST /v1/federation/fl-update` / `apply-policy`) | L2-clipped (`<= 1.0`), `OsRng` Gaussian-noised (`sigma >= 0.02`) 12-float policy gradient delta (`< 2 KB`) | Memory text, embeddings, query text, user IDs |
| **Immune Gossip / Revocation** (`POST /v1/immune/antibodies`, `/revocations`) | Signed `DefensiveAntibody` or `VaccineRevocation` metadata (`antibody_id`, `threat_category`, `fingerprint`, `tlp`, signature) | Local benign memories, raw user prompts |
| **TAXII 2.1 / MISP Export** (`POST /v1/immune/vaccines/:id/push/*`) | PrivacySentry-scrubbed STIX 2.1 bundle or MISP event; requires `dry_run_passed=true` **and** `human_approved_for_public_export=true` | Unapproved drafts, raw PII/emails/keys/paths |

---

## 4. Known Limitations & Honest Boundaries

1. **Regex-Based Redaction (`PrivacySentry`):** `PrivacySentry` strips common secrets (`sk-*`, bearer/API keys, AWS prefixes), emails, phone numbers, IPv4 addresses, and home paths before abstract sharing or outbound query forwarding. Regex redaction is **defense-in-depth**, not a complete natural-language DLP classifier — domain-specific proprietary text placed inside an `abstract_only` or `federated_skill` memory or typed into an opted-in peer query can still reveal semantic context. Keep sensitive knowledge in `local_only`.
2. **Differential Privacy Accounting:** Routing centroids and 12-float FL deltas apply `OsRng` Gaussian perturbation and L2 clipping, and `hive-bench` measures empirical centroid distance (`max_cos_to_LocalOnly`, `mean_DP_L2`) plus `0` leaks across 300 cross-node recalls (2,400 bids). Formal end-to-end `(epsilon, delta)` Rényi DP composition tracking across unlimited rounds is planned for a future release and should not be assumed yet.
3. **External Search & Embedders:** Using optional external providers (`--embedder openai`, `--embedder ollama` on a remote host, or `hive_forage --mode live_search` with Brave/Tavily/Exa) transmits the corresponding text to those configured endpoints. Use the default local hash embedder and local loopback Ollama (`http://127.0.0.1:11434`) for strictly air-gapped operation.
