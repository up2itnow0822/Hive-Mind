# HIVE MIND

A federated agent-memory and swarm architecture built in **Rust** (high-performance micro-actor core, peer daemon, security/FL math) and **TypeScript** (Agent SDK, Research Forager Bee swarm, CLI).

## Core Architecture

- **Every Memory is a Virtual Micro-Actor (`crates/hive-core/src/engram.rs`):** Persisted compactly in SQLite + hot Rust arena; woken on demand to run a 12-feature bidding policy (`(theta_fed + delta_i) · x`), spread activation across associative + pheromone edges, enforce its own privacy gate, and learn from MemRL task rewards.
- **Self-Evolving Memory Tiers + Hard Switching (`crates/hive-core/src/tiers.rs`):** Hysteresis-guarded autonomous transitions (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Archived` with autophagy nutrient recycling) plus instant explicit `HardSwitch(Perm | Temp)`.
- **Homeostatic Self-Reconfiguration (`crates/hive-core/src/reconfig.rs`):** Continuously morphs index layout (`ExactF32` → `QuantizedInt8` → `ClusteredPartition`), adjusts wake/hop budgets per latency SLA (`Reflex` / `Standard` / `Deep`), and guards changes with automatic canary rollback.
- **Federated Learning & Federated Recall (`crates/hive-core/src/federation.rs`):** DP + Byzantine-robust (`Multi-Krum`, `TrimmedMean`, `Gossip`) FL over tiny micro-policy deltas (`< 2 KB/round`) + 3-stage privacy-safe recall via DP-noised coarse centroids (never shipping raw per-memory embeddings).
- **Research Forager Bee Swarm (`packages/hive-forager`):** Dispatches bounded concurrent web foragers with **Waggle Dance** recruitment toward high-yield primary sources, piping all returning claims through the Rust **Guard-Bee Quarantine Gate**.
- **Collective Cyber Defense ("Digital Immune System") (`crates/hive-core/src/security.rs`, `vaccine.rs`, `taxii.rs`):** Asymmetric **Ed25519** peer identity & quorum vaccine signatures, Guard-Cell prompt-injection detection, local quarantine, Byzantine peer shunning, quorum-signed **Vaccine / Quick-Fix Packages** with local sandbox dry-run verification, and `PrivacySentry`-scrubbed **STIX 2.1**, **OSV 1.6**, **TAXII 2.1** push, and **MISP** Event export/push.
- **Pluggable Embeddings & Live Search (`crates/hive-node/src/embedders.rs`, `packages/hive-forager/src/search.ts`):** Zero-dep local hash embeddings plus `--embedder openai` (`text-embedding-3-small`) and `--embedder ollama:nomic-embed-text` backends; `BraveSearchProvider`, `TavilySearchProvider`, `ExaSearchProvider`, and zero-key `FeedSitemapSearchProvider`.
- **Native MCP Server & Live Visualizer UI (`packages/hive-mcp`, `crates/hive-node/src/ui.rs`):** Mount HIVE MIND directly in MCP clients via `pnpm hive:mcp` (8 tools + `hive://status` & `hive://memory.md` resources) and inspect live tiers, micro-actors, self-reconfiguration telemetry, and WebSocket events at `http://127.0.0.1:7701/ui`.
- **`memory-system` Interop (`crates/hive-core/src/store.rs`):** Non-destructive import/export for `memory/MEMORY.md` and `data/memory.db` (`memory_entries`).

## Quick Start

```bash
# 1. Build & test Rust core, daemon, and benchmark
cargo test --workspace
cargo build --workspace
cargo run --release -p hive-bench

# 2. Install, build & test TypeScript SDK, Forager swarm, and CLI
pnpm install
pnpm -r build
pnpm -r test

# 3. Run the live end-to-end 2-node Rust + 30-forager TypeScript demo
pnpm hive demo
```
