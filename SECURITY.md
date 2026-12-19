# Security Policy

## Strictly Defensive Scope

HIVE MIND's **Digital Immune System** is designed and maintained strictly for **defensive security**:

- Detecting indirect prompt-injection attacks and sleeper-memory backdoors via Guard Cells
- Quarantining untrusted inputs and shunning Byzantine peers
- Building and dry-run verifying quorum-signed remediation **Vaccine / Quick-Fix Packages**
- Sharing PrivacySentry-scrubbed, TLP-tagged threat intelligence (**STIX 2.1**, **OSV 1.6**, **TAXII 2.1**, **MISP**) with human export approval

HIVE MIND **never** includes offensive cyber, intrusion, or hack-back capabilities.

## Built-In Security Invariants

- **Privacy-by-Default:** Newly ingested memories default to `PrivacyTier::LocalOnly`. `Temp` and `Short` tiers are hard-capped to `LocalOnly` (explicitly surfaced via `privacy_capped: true` and a warning when a broader tier is requested).
- **Zero Raw Embedding Leakage:** Nodes never export raw per-memory embeddings across the network; federated routing uses `OsRng` differentially private coarse centroids cached per mutation epoch.
- **Cryptographic Identity & Replay Resistance:** Persistent Ed25519 keys are created atomically with `0600` permissions; peer-to-peer endpoints enforce mutual Ed25519 signatures, pinned TOFU/Web-of-Trust keys, single-use `X-Hive-Nonce` replay caches, and post-auth rate limiting when `--require-peer-auth` is enabled.
- **Operator & Enterprise API Hardening (`v2.0.2`):** Enable `--enterprise-auth` (strict deny-by-default 5-role RBAC: `viewer`, `auditor`, `operator`, `tenant_admin`, `fleet_admin`) with SHA-256-hashed scoped API keys (`hive_ent_*`), fail-closed `EdDSA` (RFC 8037) OIDC JWT verification (`--oidc-issuer-pubkey`, optional `--oidc-expected-iss` / `--oidc-expected-aud`, zero fallback to node signing key), sub-millisecond persistent key/JWT revocation (including live WebSocket `1008` termination), and hard multi-tenant isolation across REST, FTS5, provenance chains (blocking dangling/cross-tenant `derived_from_ids`), startup revocation reconciliation, feedback/mitosis/sleep/forage, contradictions, scoped revocations, ROI, composite-PK tenant-isolated migration jobs (uniform `404`), `MEMORY.md`, `/metrics` (exact `1x` per-tenant & FleetAdmin counters), tenant-filtered egress audit, and WebSocket events. `--enterprise-auth` automatically enforces `--require-peer-auth`, defaults `--allow-private-net=false`, disables `--import-dir` unless explicitly provided, authenticates peer discovery/gossip GETs (`/v1/federation/manifest`, `/v1/status`) via mutual Ed25519 signatures while blocking unauthenticated callers (`401`) and `LocalOnly` peer access (`403`), restricts backups/federation/bridge imports/token revocations/global checkpoints to `fleet_admin`, requires Ed25519-signed fresh fleet heartbeats, safely clears initial-canary rollbacks without promoting failed policies, stamps server-authenticated `ingested_by` across every HTTP write/import/merge path (with `unattributed` fallback under `--enterprise-auth`), and enforces strict canonical marketplace scope allowlists + optional `--marketplace-publisher-pubkey` + strict 3-segment SemVer 2.0. URL query-string credentials (`?token=`, `?api_key=`, `?access_token=`, etc.) are strictly forbidden and rejected with HTTP `401`. Both `enterprise_audit_chain` and `enterprise_audit_checkpoints` are SHA-256 hash-chained, Ed25519-signed, verified strictly against the node's trusted public key, and guarded by SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers. Use `--enterprise-auth` or `--api-token` / `HIVE_API_TOKEN` (via environment variable) whenever binding non-loopback interfaces; CORS is restricted to loopback/same-origin; `/ui` enforces strict `Content-Security-Policy` (zero inline `onclick=`) and `X-Frame-Options: DENY`.
- **SSRF, Credential Scrubbing & Bridge Isolation:** Outbound URL validation blocks link-local/cloud metadata (including IPv4 `169.254.0.0/16` and IPv6 AWS IMDS `fd00:ec2::/32`), NAT64 (`64:ff9b::/96`), IPv4-mapped/IPv4-compatible IPv6, decimal/hex IP encodings, redirects, and private networks (with `--allow-private-intel-push=false` by default). Rust `egress.rs` uses a fail-closed custom `PinnedOnlyResolver` (normalizing trailing FQDN dots with zero fallback to system DNS) and TypeScript `@hive-mind/forager` enforces metadata DNS blocking even when `allowPrivateNet=true` and pins the validated IP on a single lookup to eliminate DNS-rebinding TOCTOU. `PrivacySentry` and migration credential filters additionally scrub `hive_ent_*` API keys and raw JWT tokens. SQLite bridge imports open strictly read-only, are confined to canonicalized `--import-dir`, and require `fleet_admin` (`BackupManage`) under `--enterprise-auth`.

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.0.x` | ✅ Yes |
| `1.2.x` | ✅ Security fixes |
| `< 1.2.0` | ❌ No |

## Reporting a Vulnerability

If you discover a security vulnerability, **please do not open a public GitHub issue**.

1. Use GitHub's private vulnerability reporting ("Security" → "Advisories" → "Report a vulnerability") on `up2itnow0822/Hive-Mind`, or contact the repository maintainer directly.
2. Include a clear description, affected component/version, reproduction steps or PoC, and potential impact.
3. We aim to acknowledge reports within **48 hours** and provide a remediation timeline or patch promptly.
