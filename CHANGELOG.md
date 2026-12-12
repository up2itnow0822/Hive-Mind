# Changelog

All notable changes to **HIVE MIND** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-12

### Added
- **Explicit Federation Consent & Outbound Egress Audit (`P0`):**
  - Changed recall defaults everywhere (Rust `QueryPacket`, `hived`, `@hive-mind/sdk`, `@hive-mind/mcp`, `@hive-mind/cli`, and `/ui`) to strictly local-only (`include_peers: false`).
  - Added node-level persistent `FederationPolicy` (`local_only` default, `explicit_opt_in`, `mesh_enabled`) configurable via `--federation-mode`, `GET/POST /v1/federation/consent`, `hive consent`, and `/ui`.
  - Enabled outbound query metadata stripping by default (`strip_query_metadata: true`, removing `tags`, `desired_kind`, and `session_id` before any peer query).
  - Added persistent SQLite **Outbound Egress Audit Log** (`egress_audit` table, `GET /v1/audit/egress`, `hive egress`, MCP tool `hive_federation_audit`, MCP resource `hive://egress-audit`, and live `/ui` Egress panel) recording every allowed and blocked outbound payload.
  - Added [PRIVACY.md](./PRIVACY.md) documenting exact data boundaries, egress fields, and honest third-party verification caveats.
- **Verified Online Backup & Restore (`P0`):**
  - Built `crates/hive-core/src/backup.rs` using SQLite's native **Online Backup API** (`rusqlite` `backup` feature) for WAL-safe live snapshots without stopping `hived`.
  - Added Ed25519-signed `manifest.json`, SHA-256 digests (`state.db` + optional `0600` identity key), and automatic isolated restore verification (`PRAGMA integrity_check`, full count parity, and live HNSW recall probe).
  - Exposed via `hived backup create|verify|restore`, HTTP `/v1/admin/backup*`, TypeScript SDK (`createBackup`, `listBackups`, `verifyBackup`), `hive backup`, and 1-click `/ui` button.
- **Independent 120-Scenario Blind Retrieval & 100k Scale Benchmark (`P0`):**
  - Added untouched 120-scenario blind retrieval corpus (`crates/hive-bench/src/blind_corpus.rs`) across 6 real-world categories (`project_histories`, `contradictions_and_outdated`, `long_documents`, `multihop_causal`, `failure_learning`, `cross_agent_handoff`) buried in 500 shared distractors, comparing HIVE MIND vs. Flat Cosine RAG (`R@1: 36.7% → 60.8%`, `R@5: 56.7% → 91.7%`, `MRR: 0.4579 → 0.7175`, `NDCG@5: 0.4859 → 0.7672`).
  - Upgraded `hive-bench` with hardware provenance headers, `24`-domain scale testing up to `100,000` memories (optional `--scale-max 1000000`), `200` measured queries/scale after `25` warmup, needle Recall@5 verification (`100%` at every scale), DP centroid distance/L2 perturbation audit, and `--json` export.
- **One-Command Installation & First-Run Interactive Demonstration (`P0`):**
  - Added `scripts/install.sh` (one-command macOS/Linux installer with prebuilt SHA-256 binary verification and automatic SHA-256 source fallback), `.github/workflows/release.yml` (cross-platform `hived` release archives + `SHA256SUMS.txt`), `hive init`, and expanded `scripts/connect-apps.sh` for Claude Code, Grok CLI, Cursor, and Claude Desktop.
  - Added 60-second interactive walkthroughs via `pnpm hive tour` (`hive demo --interactive`) and the embedded `/ui` **"60s Interactive Tour"** panel.

### Fixed
- **Spreading-Activation Hub Inflation:** Fixed multi-domain hub-node score inflation on persistent dense workspaces by gating spreading activation and topic pheromones on source relevance, damping weak auto-generated `Associates` edges, and applying sub-linear ACT-R fan-in combination.
- **100k-Scale Hybrid HNSW + Rare-Token Recall:** Applied Malkov & Yashunin Algorithm 4 diversity heuristic to forward HNSW edges, added logarithmic `ef_search` floor scaling, and paired `HnswIndex` with a bounded O(1) `DiscriminativeTokenIndex`, raising `100,000`-memory needle Recall@5 to **100%** at **`p95 = 2.15ms`** (`505 QPS`, Apple Silicon).

## [1.0.0] - 2026-12-12

### Added
- **Virtual Micro-Actor Memory Engine (`hive-core`):** Every memory (`EngramActor`) executes a 12-feature contextual bidding policy `(theta_fed + delta_i) · x`, spreads activation along associative/causal/pheromone edges, enforces per-engram privacy gates, and learns from MemRL task rewards.
- **Self-Evolving Tiers & Hard Switching:** Hysteresis-guarded autonomous lifecycle (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Archived` with autophagy tag/edge recycling and trophallaxis) plus explicit `HardSwitch(Perm | Temp)` and quarantine.
- **Incremental Rust HNSW ANN & Homeostatic Controller:** Sub-2ms `p95` recall at 15,000 engrams on Apple Silicon (`p50=0.80ms`, `p95=1.73ms`; `6.29ms` p95 on `ubuntu-latest` CI), SLA-normalized closed-loop reconfiguration (`ExactF32` → `QuantizedInt8` → `hnsw_ann`), and canary rollback.
- **Sub-Tokenization, Light Stemming & Calibrated Causal Policy (`/auto-improve`):** `camelCase`/`snake_case`/`kebab-case` identifier sub-tokenization, deterministic English suffix stemming, calibrated sigmoid bias (`-3.05`), and causal spreading-activation amplification.
- **Federated Recall, Byzantine-Robust FL & Serverless Gossip:** 3-stage privacy-safe recall via `OsRng` DP-noised coarse routing manifests cached per mutation epoch, `TrimmedMean` (N≥3 outlier exclusion), `Multi-Krum`, and background P2P gossip sync.
- **Nurse-Bee Sleep Consolidation & Live Mitosis:** Pluggable `SleepConsolidator` trait with deterministic heuristic and live local **Ollama** (`ollama:<model>`) backends inheriting strictest source `PrivacyTier`, plus `POST /v1/mitosis/split`.
- **Research Forager Bee Swarm (`@hive-mind/forager`):** Concurrent bounded web foragers with Waggle Dance follow-up recruitment, DNS/IP SSRF blocking, redirect denial, streaming byte cap, pluggable search providers (`Brave`, `Tavily`, `Exa`, `FeedSitemap`), and Rust Guard-Bee Quarantine Gate.
- **Collective Cyber Defense ("Digital Immune System"):** Persistent atomic `0600` Ed25519 keystores, mutual Ed25519 HTTP authentication with single-use `X-Hive-Nonce` replay cache and post-auth rate limiting, Web-of-Trust peer co-signing (`POST /v1/immune/vaccines/attest`), canary dry-run verification, signed emergency revocation, and PrivacySentry-scrubbed **STIX 2.1**, **OSV 1.6**, **TAXII 2.1**, and **MISP** export/push.
- **MCP Server (`@hive-mind/mcp`), TypeScript SDK (`@hive-mind/sdk`) & CLI (`@hive-mind/cli`):** Native stdio MCP server exposing 10 tools and 2 resources (`hive://status`, `hive://memory.md`), Zod-validated SDK, turnkey `scripts/connect-apps.sh`, and validated CLI commands.
- **Live Sovereign Swarm Visualizer UI (`/ui`):** Embedded zero-build HTML5 Canvas force-directed graph, Recall Auction console, Quick Ingest, 1-click Perm/Quarantine Hard-Switch, strict CSP/framing headers, and debounced `/v1/events` WebSocket feed.
- **Docker Multi-Node Mesh & Turnkey Installer:** Multi-stage `Dockerfile` (`rust:1-bookworm` → `debian:bookworm-slim`), 3-node mutual-Ed25519 `docker-compose.yml`, and `scripts/install-node.sh` for Tailscale/LAN hosts.
- **Full Security Audit & UAT Sign-Off:** Resolved all 25 independent adversarial audit findings and passed supervised end-user UAT with **8/8 PASS, 0 open bugs**.
