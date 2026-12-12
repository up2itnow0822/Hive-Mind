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
- **Operator API Hardening:** Use `--api-token` / `HIVE_API_TOKEN` whenever binding non-loopback interfaces; CORS is restricted to loopback/same-origin; `/ui` enforces strict `Content-Security-Policy` and `X-Frame-Options: DENY`.
- **SSRF & Bridge Isolation:** Outbound URL validation blocks link-local/cloud metadata, IPv4-mapped IPv6, decimal/hex IP encodings, redirects, and private networks (with `--allow-private-intel-push=false` by default). SQLite bridge imports open strictly read-only and are confined to canonicalized `--import-dir`.

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | ✅ Yes |
| `< 1.0.0` | ❌ No |

## Reporting a Vulnerability

If you discover a security vulnerability, **please do not open a public GitHub issue**.

1. Use GitHub's private vulnerability reporting ("Security" → "Advisories" → "Report a vulnerability") on `up2itnow0822/Hive-Mind`, or contact the repository maintainer directly.
2. Include a clear description, affected component/version, reproduction steps or PoC, and potential impact.
3. We aim to acknowledge reports within **48 hours** and provide a remediation timeline or patch promptly.
