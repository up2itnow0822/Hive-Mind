# Changelog

All notable changes to **HIVE MIND** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-12

### Added
- **Virtual Micro-Actor Memory Engine (`hive-core`):** Every memory (`EngramActor`) executes a 12-feature contextual bidding policy `(theta_fed + delta_i) · x`, spreads activation along associative/causal/pheromone edges, enforces per-engram privacy gates, and learns from MemRL task rewards.
- **Self-Evolving Tiers & Hard Switching:** Hysteresis-guarded autonomous lifecycle (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Archived` with autophagy tag/edge recycling and trophallaxis) plus explicit `HardSwitch(Perm | Temp)` and quarantine.
- **Incremental Rust HNSW ANN & Homeostatic Controller:** Sub-2ms `p95` recall at 15,000 engrams (`p50=0.80ms`, `p95=1.73ms`), Malkov & Yashunin Algorithm 4 diversity heuristic, SLA-normalized closed-loop reconfiguration (`ExactF32` → `QuantizedInt8` → `hnsw_ann`), and canary rollback.
- **Sub-Tokenization, Light Stemming & Calibrated Causal Policy (`/auto-improve`):** `camelCase`/`snake_case`/`kebab-case` identifier sub-tokenization, deterministic English suffix stemming, calibrated sigmoid bias (`-3.05`), and causal spreading-activation amplification (`+0.0670` held-out NDCG@5/MRR composite gain, MRR `1.0000` on 27/27 benchmark scenarios).
- **Federated Recall, Byzantine-Robust FL & Serverless Gossip:** 3-stage privacy-safe recall via `OsRng` DP-noised coarse routing manifests cached per mutation epoch, `TrimmedMean` (N≥3 outlier exclusion), `Multi-Krum`, and background P2P gossip sync.
- **Nurse-Bee Sleep Consolidation & Live Mitosis:** Pluggable `SleepConsolidator` trait with deterministic heuristic and live local **Ollama** (`ollama:<model>`) backends inheriting strictest source `PrivacyTier`, plus `POST /v1/mitosis/split`.
- **Research Forager Bee Swarm (`@hive-mind/forager`):** Concurrent bounded web foragers with Waggle Dance follow-up recruitment, DNS/IP SSRF blocking, redirect denial, streaming byte cap, pluggable search providers (`Brave`, `Tavily`, `Exa`, `FeedSitemap`), and Rust Guard-Bee Quarantine Gate.
- **Collective Cyber Defense ("Digital Immune System"):** Persistent atomic `0600` Ed25519 keystores, mutual Ed25519 HTTP authentication with single-use `X-Hive-Nonce` replay cache and post-auth rate limiting, Web-of-Trust peer co-signing (`POST /v1/immune/vaccines/attest`), canary dry-run verification, signed emergency revocation, and PrivacySentry-scrubbed **STIX 2.1**, **OSV 1.6**, **TAXII 2.1**, and **MISP** export/push.
- **MCP Server (`@hive-mind/mcp`), TypeScript SDK (`@hive-mind/sdk`) & CLI (`@hive-mind/cli`):** Native stdio MCP server exposing 10 tools and 2 resources (`hive://status`, `hive://memory.md`), Zod-validated SDK, turnkey `scripts/connect-apps.sh` for Claude Code & Grok CLI, and validated CLI commands.
- **Live Sovereign Swarm Visualizer UI (`/ui`):** Embedded zero-build HTML5 Canvas force-directed graph, Recall Auction console, Quick Ingest, 1-click Perm/Quarantine Hard-Switch, strict CSP/framing headers, and debounced `/v1/events` WebSocket feed.
- **Docker Multi-Node Mesh & Turnkey Installer:** Multi-stage `Dockerfile` (`rust:1-bookworm` → `debian:bookworm-slim`), 3-node mutual-Ed25519 `docker-compose.yml`, and `scripts/install-node.sh` for Tailscale/LAN hosts.
- **Full Security Audit & UAT Sign-Off:** Resolved all 25 independent adversarial audit findings (5 Critical, 10 High, 8 Medium, 2 Low) and passed supervised end-user UAT with **8/8 PASS, 0 open bugs**, including minimal REST API defaults and transparent privacy-tier capping warnings.
