# Changelog

All notable changes to **HIVE MIND** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.2] - 2026-12-12 — Trust Closure

Focused corrective release addressing every finding from Independent Evaluator Checkpoint #2 (`59/100`) prior to `v1.2.0` commercial P1 development:

### Fixed & Hardened
- **Centralized Governed Outbound Transport (`crates/hive-node/src/egress.rs`, `P0.3`):**
  - Encapsulated `reqwest::Client` privately inside `GovernedHttpClient` and removed `pub http: reqwest::Client` from `AppState` so no route, startup task, or gossip loop can bypass centralized enforcement.
  - Closed the startup `--peers` bootstrap discovery bypass (`crates/hive-node/src/main.rs`) by routing bootstrap manifest fetches through `GovernedHttpClient::governed_get(OutboundGate::PeerDiscovery)`.
  - Enforced mandatory durable SQLite pre-send audit logging (`record_egress_durable`) for all governed outbound HTTP calls (aborting with zero wire hits on in-memory nodes without `--db` or on SQLite write failure).
  - Replaced all hand-maintained `fields_sent` lists across FL, immune, TAXII, and MISP with mechanical `extract_wire_json_fields` derived directly from the single serialized wire payload.
  - Separated authorized pre-send `total_bytes_sent` from HTTP `2xx` `confirmed_bytes_sent` in `egress_lifetime_stats` (with safe pre-seed `ALTER TABLE` migration for upgrading `v1.1.x` databases).
  - Added receiver-observed negative test (`api::tests::governed_egress_blocks_wire_requests_on_denial_startup_missing_store_revocation_and_audit_failure`) proving `0` wire requests under startup `local_only`, missing SQLite store, API denial, FL disabled, instant consent revocation, and dropped `egress_audit` table.
- **Single-Manifest Verified-Rollback Restore (`crates/hive-core/src/backup.rs`, `P0.4`):**
  - Passed the exact in-memory authenticated `BackupManifest` from `verify_backup_anchored_internal` straight into `restore_backup_anchored`, eliminating the second `manifest.json` disk read.
  - Replaced unchecked `let _ =` rollback calls with `execute_verified_rollback` checking every copy/remove/chmod error, re-verifying original DB & key SHA-256 digests and SQLite `PRAGMA integrity_check == "ok"`, and **preserving `.hive-restore-rollback-*` intact on disk** whenever rollback itself fails.
  - Added secondary fault-injection unit test (`backup::tests::restore_preserves_rollback_artifacts_when_rollback_itself_fails`).
- **Fail-Closed Installer Matrix & Mandatory Release Evidence (`scripts/install.sh`, `scripts/test-install.sh`, `.github/workflows/{ci,release}.yml`, `P0.1`):**
  - Changed existing wrong-version `hived` detection in `scripts/install.sh` from a warning to a hard failure, and verified installed binary `--version` matches the requested tag.
  - Added 7-case positive + negative CI installer suite (`scripts/test-install.sh`) testing corrupted SHA-256, missing checksum, HTTP 404, wrong service, wrong running version, clean install, and matching-version re-run.
  - Made version-matched `benchmarks/evidence-<TAG>.json` with `all_thresholds_passed == true` a mandatory blocking gate in `.github/workflows/release.yml`.
- **Strict Reranking & Negative-Fixture Demonstrations (`crates/hive-node/src/ui.rs`, `packages/hive-cli/src/{index.ts,demo-assertions.ts,tour.test.ts}`, `P0.5`):**
  - Asserted genuine `#2 → #1` baseline-to-post-feedback rank transition on identical queries in both `/ui` and `hive tour`, required numeric egress telemetry (zero `|| 0` fallback), accepted only explicit HTTP 403 consent denials for blocked discovery, verified isolated per-operation audit rows, tracked UI tour IDs immediately upon creation with verified archive cleanup, tightened UI backup `SKIPPED` to explicit unconfigured `--backup-dir` only, and added deliberately failing negative unit fixtures (`tour.test.ts`).
- **5-Arm Information-Parity Ablation, Unseen Holdout & 19-Gate Release Bench (`benchmarks/`, `crates/hive-bench/`, `P0.2`):**
  - Added `flat_equal_doc_signals` (true document-side + query-side parity: tags, kind, importance, feedback Q-value, contradiction penalty) alongside `flat_text_only`, `hive_text_only`, `flat_structured`, and `hive_structured`.
  - Authored brand-new unseen 60-scenario holdout corpus (`benchmarks/corpus/holdout_v1.1.2.json` + 180 unique distractors, SHA-256 frozen in `benchmarks/MANIFEST.sha256`) with zero scoring modifications.
  - Expanded 100k accuracy evaluation to 75 probes (`25` exact-ID + `50` zero-sigil pure semantic paraphrases) natively (`100%` / `88%`) and over live 100k persisted SQLite E2E HTTP (`p50=2.73ms`, `p95=3.06ms`, `362 QPS`, `100%` / `86%`, `0 B` egress).
  - Enforced `--release-gate` failing on any missing section or failed threshold (`19/19` gates green in `benchmarks/evidence-v1.1.2.json`).

## [1.1.1] - 2026-12-12 — Trust & Verification

Closes every Checkpoint #1 P0 verification gap across backup integrity, granular consent & fail-closed egress accounting, deterministic installation, non-false-positive demonstrations, and equal-information retrieval benchmarking.

### Fixed & Hardened
- **Anchored Backup Identity, Undeclared-Artifact Rejection & Rollback-Safe Restore (`P0.4`):**
  - Removed plaintext memory query excerpts from new backup `manifest.json` probes (storing only `(expected_engram_id, content_sha256)`).
  - Added `verify_backup_anchored` and `restore_backup_anchored` (`--expected-pubkey <HEX>` in `hived backup verify|restore`; automatic own-key anchoring in `POST /v1/admin/backup/verify`).
  - Rejected any undeclared files inside snapshot directories (including injected `identity.ed25519.key` when `includes_identity_key=false`) and verified bundled private keys derive `manifest.public_key_hex`.
  - Added exclusive `.restore.lock` locking, equal `--force` protection for existing identity keys, staged SHA-256 re-verification before swap, and automatic rollback to pre-restore DB/WAL/SHM/key state if swap or post-restore parity fails (covered by crash/swap-failure rollback unit tests).
- **Granular Consent Separation & Fail-Closed Pre-Send Egress Audit (`P0.3`):**
  - Separated `allow_peer_recall`, `allow_fl_updates`, `allow_gossip`, and `allow_peer_discovery` cleanly (`explicit_opt_in` enables peer recall + discovery ONLY and keeps `allow_fl_updates=false` and `allow_gossip=false`).
  - Made `record_egress` return `HiveResult<String>` and moved audit recording strictly **before** outbound HTTP dispatch across peer recall, peer discovery (`POST /v1/federation/peers`), FL rounds, gossip manifest/status/antibody/revocation sync, vaccine attestation, revocation broadcast, TAXII 2.1, and MISP push — failing closed if SQLite audit persistence fails, then recording delivery `outcome` (`sent` / `http_error` / `network_error`) and `http_status`.
  - Added monotonic `egress_lifetime_stats` SQLite table returned alongside bounded window metadata (`window_count`, `window_limit`, `truncated`) in `GET /v1/audit/egress`, SDK, CLI, MCP, and `/ui`.
  - Derived `fields_sent` directly from serialized outbound wire JSON so `query_id`, `caller_zone`, `tags(empty)`, `session_id(redacted)`, and `desired_kind(null)` are reported accurately.
- **Zero-False-Positive UI & CLI First-Run Demonstrations (`P0.5`):**
  - Rewrote `/ui` **"Run Live 4-Step Walkthrough"** to store two balanced disposable notes (`short`/`procedural`/`importance=5`/`local_only`), run identical before/after queries, assert real HTTP responses, measure live lifetime egress byte delta, assert Rank #1 + Q-value flip (`0.60 → 0.81` vs `0.60 → 0.28`), surface honest `⚠ SKIPPED` / `✗ FAILED` backup states (never false green), and provide a 1-click **"Archive Tour Notes"** cleanup button.
  - Upgraded `pnpm hive tour` with equal-metadata balanced candidates, identical before/after queries with hard `throw` assertions, blocked discovery/recall verification (`0 B`) before consent, and anchored backup verification.
- **Fail-Closed Version-Pinned Installer (`P0.1`):**
  - Hardened `scripts/install.sh` to abort immediately on SHA-256 mismatch, missing checksum, extraction failure, or install failure (zero fallback to mutable `main`), check out only exact pinned Git release tags (`refs/tags/<tag>`) when `--from-source` or `--allow-source-fallback` is explicitly requested, and verify `GET /health` returns both `service == "hived"` and matching `version`.
  - Updated `.github/workflows/release.yml` to publish `install.sh` directly as a versioned GitHub Release asset included in `SHA256SUMS.txt`.
- **Relevance-Gated Micro-Actor Scoring & Frozen Equal-Information Benchmark (`P0.2`):**
  - Externalized frozen SHA-256 verified blind corpus (`benchmarks/corpus/blind_v1.1.1.json` + `benchmarks/MANIFEST.sha256`) with 360 genuinely unique non-repetitive distractors and 4 strictly matched arms (`flat_text_only`, `hive_text_only`, `flat_structured`, `hive_structured`) with 1,000-resample paired 95% bootstrap CIs and enforceable `--check-thresholds` gates.
  - Diagnosed and fixed query-independent prior dominance in `EngramActor::compute_bid` and Stage-1 wakeup (which previously allowed heavily reinforced memories from unrelated topics to outrank fresh relevant queries), lifting equal-information text-only Recall@1 from `30.8%` (Flat) to **`67.5%`** (HIVE, `+0.3289` MRR@5, `95% CI [+0.2664, +0.3900]`), structured Recall@1 from `71.7%` (Flat+Tag/Kind) to **`80.0%`** (HIVE, `98.3%` R@5, `+0.0885` MRR@5, `95% CI [+0.0543, +0.1240]`), and 100k pure semantic-paraphrase Recall@5 from `80.0%` to **`90.0%`**.
  - Added dual 100k scale probes (exact-ID needles `100%` + zero-sigil pure semantic paraphrases `90%`) and live **End-to-End Client-to-Daemon HTTP `POST /v1/recall`** benchmarking on 100,000 persisted SQLite memories (`p50=3.16ms`, `p95=3.43ms`, `315 QPS`, `0 B` egress on Apple Silicon), archived in `benchmarks/evidence-v1.1.1.json`.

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
