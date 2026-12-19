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
- **Operator & Enterprise API Hardening (`v2.0.0`):** Enable `--enterprise-auth` (strict deny-by-default 5-role RBAC: `viewer`, `auditor`, `operator`, `tenant_admin`, `fleet_admin`) with SHA-256-hashed scoped API keys (`hive_ent_*`), `EdDSA` (RFC 8037) OIDC JWT verification (`--oidc-issuer-pubkey`), sub-millisecond persistent key/JWT revocation, and hard multi-tenant isolation across REST, FTS5, contradictions, scoped revocations, ROI, migration, consolidation, and WebSocket events. URL query-string credentials (`?token=`, `?api_key=`, `?access_token=`, etc.) are strictly forbidden and rejected with HTTP `401`. Append-only enterprise audit logs are SHA-256 hash-chained, Ed25519-signed, and guarded by SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers + signed checkpoints. Use `--enterprise-auth` or `--api-token` / `HIVE_API_TOKEN` whenever binding non-loopback interfaces; CORS is restricted to loopback/same-origin; `/ui` enforces strict `Content-Security-Policy` and `X-Frame-Options: DENY`.
- **SSRF & Bridge Isolation:** Outbound URL validation blocks link-local/cloud metadata, IPv4-mapped IPv6, decimal/hex IP encodings, redirects, and private networks (with `--allow-private-intel-push=false` by default). SQLite bridge imports open strictly read-only and are confined to canonicalized `--import-dir`.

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
