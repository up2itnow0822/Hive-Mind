<div align="center">

# 🐝 HIVE MIND

**A sovereign, federated agent-memory platform in Rust & TypeScript where every memory is a self-evolving micro-actor.**

[![CI Build](https://github.com/up2itnow0822/Hive-Mind/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/up2itnow0822/Hive-Mind/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/up2itnow0822/Hive-Mind?include_prereleases&sort=semver&color=f59e0b)](https://github.com/up2itnow0822/Hive-Mind/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7%2B-3178C6?logo=typescript)](https://www.typescriptlang.org/)
[![MCP](https://img.shields.io/badge/MCP-2024--11--05-14b8a6)](./packages/hive-mcp)
[![STIX 2.1 / OSV 1.6](https://img.shields.io/badge/Defense-STIX%202.1%20%7C%20OSV%201.6%20%7C%20MISP-22c55e)](./SECURITY.md)

</div>

---

**HIVE MIND** reimagines AI agent memory as a living, decentralized swarm:

- **Every memory is a lightweight virtual micro-actor (`EngramActor`)** that wakes on demand, bids for recall using a learned 12-feature utility policy, spreads activation along associative and pheromone edges, enforces its own privacy boundary, and evolves across memory tiers (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Perm`) with instant explicit hard-switching.
- **Federated Learning & Federated Recall** keep private data strictly sovereign on-device while sharing differentially private policy improvements (`< 2 KB/round`) and scrubbed high-level insights across trusted peers over mutual Ed25519 authentication.
- **Research Forager Bee Swarms** fan out concurrently with **Waggle Dance** recruitment and pipe every external fragment through a **Rust Guard-Bee Quarantine Gate**.
- **Collective Cyber Defense ("Digital Immune System")** turns detected prompt-injection traps and threats into quorum-signed, dry-run-verified **Vaccine / Quick-Fix Packages** shareable as **STIX 2.1**, **OSV 1.6**, **TAXII 2.1**, and **MISP** defensive advisories.

> **Strictly Defensive Security Guarantee:** HIVE MIND's Digital Immune System is strictly defensive (detection, quarantine, Byzantine peer shunning, quorum-signed patches/quick-fixes, and public threat-intel reporting). It contains zero offensive or hack-back capabilities. See [SECURITY.md](./SECURITY.md).

---

## Architecture

```mermaid
flowchart LR
  subgraph Clients["AI Agents & Operator UI"]
    MCP["Claude Code · Grok CLI · Cursor · Claude Desktop (MCP stdio)"]
    CLI["Hive CLI & TypeScript SDK"]
    UI["Live Force-Directed Swarm Visualizer (/ui)"]
  end

  subgraph Node["Sovereign HiveNode (hived — Rust + Tokio + Axum)"]
    API["REST + WebSocket + CSP + Optional Bearer Auth"]
    CORE["Virtual Micro-Actor Engine (MemRL + Stigmergy + HNSW ANN)"]
    TIERS["Self-Evolving Tiers + Hard Switch + Nurse-Bee Consolidation"]
    IMMUNE["Guard-Bee Quarantine & Digital Immune Registry"]
    STORE["SQLite WAL + Atomic 0600 Ed25519 Keystore"]
  end

  subgraph Swarm["External & Peer Ecosystem"]
    FORAGE["Research Forager Bee Swarm (Waggle Dance)"]
    OLLAMA["Local Ollama SLM (e.g. llama3.2:3b)"]
    PEERS["Peer HiveNodes (Mutual Ed25519 + Replay Nonce + DP Gossip)"]
    INTEL["STIX 2.1 / OSV 1.6 / TAXII 2.1 / MISP"]
  end

  MCP & CLI & UI --> API
  API --> CORE
  CORE --> TIERS
  CORE --> STORE
  TIERS --> OLLAMA
  FORAGE -->|"Untrusted Temp/Short Candidates"| IMMUNE
  IMMUNE --> CORE
  CORE <-->|"DP Centroids & TrimmedMean/Multi-Krum FL"| PEERS
  IMMUNE -->|"Human-Approved, Privacy-Scrubbed"| INTEL
```

---

## Key Capabilities

| Pillar | Implementation | Highlights |
|---|---|---|
| **Virtual Micro-Actor Memories** | `crates/hive-core/src/engram.rs` | 12-feature contextual bidding `(theta_fed + delta_i) · x`, sub-tokenized & stemmed local embeddings (`embeddings.rs`), spreading activation, and MemRL Q-value learning |
| **Self-Evolving Tiers & Hard Switch** | `crates/hive-core/src/tiers.rs` | Hysteresis-guarded autonomous evolution (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Archived` with autophagy tag recycling) + 1-click explicit `HardSwitch(Perm \| Temp)` |
| **Homeostatic Self-Reconfiguration** | `crates/hive-core/src/reconfig.rs`, `hnsw.rs` | Live SLA-normalized morphing (`ExactF32` → `QuantizedInt8` → native incremental Rust **HNSW ANN** with Malkov & Yashunin Algorithm 4 diversity heuristic) + automatic canary rollback |
| **Privacy-Safe Federated Recall & FL** | `crates/hive-core/src/federation.rs`, `gossip.rs` | `LocalOnly` default, zero raw per-memory embeddings shared, `OsRng` DP-noised coarse centroids cached per epoch, `TrimmedMean` / `Multi-Krum` / serverless `Gossip` Byzantine defense |
| **Nurse-Bee Sleep & Live Mitosis** | `crates/hive-core/src/node.rs`, `consolidator.rs` | Pluggable `SleepConsolidator` (deterministic heuristic or live local **Ollama** SLM) distilling episodic clusters into `Long` `Procedural` cells while inheriting strictest `PrivacyTier` + live domain mitosis split |
| **Research Forager Bee Swarm** | `packages/hive-forager` | Bounded concurrent foragers (`LiveHttpFetcher` with DNS/IP SSRF blocking, redirect denial & streaming byte cap; `Brave`, `Tavily`, `Exa`, `FeedSitemap` search providers) + **Waggle Dance** citation recruitment |
| **Digital Immune System** | `crates/hive-core/src/security.rs`, `vaccine.rs`, `taxii.rs` | Mutual Ed25519 HTTP auth + single-use replay nonces, Web-of-Trust peer co-signing (`/v1/immune/vaccines/attest`), canary dry-run verification, signed emergency revocation, STIX 2.1 / OSV 1.6 / TAXII 2.1 / MISP exports |
| **Native MCP Server & Live UI** | `packages/hive-mcp`, `crates/hive-node/src/ui.rs` | 10 MCP tools + 2 resources (`hive://status`, `hive://memory.md`) for Claude, Grok, Cursor & Codex; zero-build HTML5 Canvas Force-Directed Swarm Graph & live `/v1/events` WebSocket feed at `/ui` |
| **`memory-system` Bridge** | `crates/hive-core/src/store.rs` | Non-destructive read-only import from `memory_entries` SQLite DBs (confined to `--import-dir`) and bidirectional `MEMORY.md` sync |

---

## Verified Benchmarks (`v1.0.0`)

Measured on Apple Silicon (`cargo run --release -p hive-bench`, 31/31 Rust tests, 6/6 TypeScript tests, and frozen 27-scenario retrieval harness in [`.autoimprove/report.md`](./.autoimprove/report.md)):

| Metric | Result |
|---|---|
| **15,000-engram HNSW ANN Recall Latency** | **`p50 = 0.80ms` · `p95 = 1.73ms`** |
| **Multi-Hop 2-Hop Causal Recall@5** | **100% (3/3)** vs. Flat Cosine RAG 33% (1/3) |
| **Held-Out Retrieval Quality (27-Scenario Suite)** | **NDCG@5/MRR composite `0.9982`** · **MRR `1.0000`** |
| **Byzantine FL Poisoning Defense (Multi-Krum / TrimmedMean)** | **100% (3/3 rounds rejected)** · Cold-start FL bid gap `+59%` |
| **Cross-Node Privacy Audit (300 Federated Recalls / 2,400 Bids)** | **0 `LocalOnly` leaks · 0 PII/secret leaks · 0 raw embeddings shared** |
| **Adversarial Security Audit & Supervised UAT** | **25/25 security findings resolved** · **8/8 UAT PASS (0 open bugs)** |

---

## Quick Start

### Prerequisites
- **Rust** `1.89+` (`rustc`, `cargo`)
- **Node.js** `22+` and **pnpm** `10+`
- *(Optional)* **Docker** for the 3-node mesh, **Ollama** (`ollama pull llama3.2:3b`) for local LLM sleep consolidation

> **SHA-256 Repository Note:** This repository uses Git's modern SHA-256 object format (supported natively by Git `2.42+`). Standard `git clone https://github.com/up2itnow0822/Hive-Mind.git` works out of the box on Git `2.42+`.

### 1. Build, Test & Run the Live 2-Node + 30-Forager Demo

```bash
git clone https://github.com/up2itnow0822/Hive-Mind.git
cd Hive-Mind

# Build & test Rust workspace
cargo test --workspace
cargo build --release -p hive-node
cargo run --release -p hive-bench

# Install, build & test TypeScript packages (SDK, Forager, MCP, CLI)
pnpm install --frozen-lockfile
pnpm -r build
pnpm -r test

# Run the live 2-node Rust federation + 30-forager swarm + Ed25519 quorum immune demo
pnpm hive demo
```

### 2. Run Your Persistent Sovereign Node (`hived`)

```bash
mkdir -p ~/.hive-mind
./target/release/hived \
  --node-id my-workstation \
  --host 127.0.0.1 \
  --port 7701 \
  --db ~/.hive-mind/workstation.db \
  --consolidator ollama:llama3.2:3b \
  --require-peer-auth \
  --import-dir ~/.hive-mind
```

Open the embedded **Live Sovereign Swarm Visualizer** at **`http://127.0.0.1:7701/ui`**.

> When binding a non-loopback interface (e.g., Tailscale / LAN), set `--api-token` or `HIVE_API_TOKEN` to protect operator routes and the `/v1/events` WebSocket stream.

### 3. Launch a 3-Node Authenticated Docker Compose Mesh

```bash
docker compose up -d --build
```

This launches three isolated containers (`hive-alpha` on `127.0.0.1:7711`, `hive-beta` on `127.0.0.1:7712`, `hive-gamma` on `127.0.0.1:7713`) with persistent SQLite volumes, automatic Ed25519 key pinning, mutual peer authentication (`--require-peer-auth`), and 5-second serverless P2P gossip.

### 4. Connect Claude Code, Grok CLI, Cursor & Claude Desktop (MCP)

Run the turnkey wiring script (connects Claude Code & Grok CLI automatically):

```bash
./scripts/connect-apps.sh http://127.0.0.1:7701
```

Or add the stdio MCP entry directly to Cursor (`~/.cursor/mcp.json`) or Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "hive-mind": {
      "command": "node",
      "args": [
        "/ABSOLUTE/PATH/TO/Hive-Mind/packages/hive-mcp/dist/index.js",
        "--url",
        "http://127.0.0.1:7701"
      ]
    }
  }
}
```

**Exposed MCP Tools (10):** `hive_ingest`, `hive_recall`, `hive_feedback`, `hive_hard_switch`, `hive_forage`, `hive_status`, `hive_sleep`, `hive_immune_vaccine`, `hive_revoke_vaccine`, `hive_mitosis_split`.  
**Exposed MCP Resources (2):** `hive://status`, `hive://memory.md`.

### 5. Minimal REST API Examples

```bash
# Store a memory (defaults safely to tier="short", privacy_tier="local_only")
curl -s http://127.0.0.1:7701/v1/ingest \
  -H 'content-type: application/json' \
  -d '{"content":"Enable SQLite WAL mode for concurrent daemon readers"}'

# Recall via micro-actor auction
curl -s http://127.0.0.1:7701/v1/recall \
  -H 'content-type: application/json' \
  -d '{"query_text":"SQLite concurrent readers WAL mode"}'

# Stream MemRL task reward feedback (-1.0 to 1.0)
curl -s http://127.0.0.1:7701/v1/feedback \
  -H 'content-type: application/json' \
  -d '{"engram_id":"<ID>","reward":1.0}'

# Hard-switch to permanent pinned memory (or quarantine to temp)
curl -s http://127.0.0.1:7701/v1/engrams/<ID>/hard-switch \
  -H 'content-type: application/json' \
  -d '{"target":"perm"}'

# Run Nurse-Bee sleep maintenance & consolidation
curl -s -X POST http://127.0.0.1:7701/v1/sleep
```

### 6. Multi-Host Tailscale / LAN Deployment

On any macOS or Linux host in your Tailscale tailnet:

```bash
./scripts/install-node.sh \
  --node-id macbook-pro \
  --port 7701 \
  --peers http://<PRIMARY_TAILSCALE_IP>:7701
```

---

## Repository Layout

```text
Hive-Mind/
├── crates/
│   ├── hive-core/       # Virtual EngramActors, HNSW, tiers, FL, Ed25519, Guard Cells, SQLite WAL
│   ├── hive-node/       # hived daemon (Axum API, WS, Ollama consolidator, gossip, live /ui)
│   └── hive-bench/      # Empirical scale, multi-hop, FL, privacy & immune benchmark suite
├── packages/
│   ├── hive-sdk/        # Zod-validated TypeScript client SDK (@hive-mind/sdk)
│   ├── hive-forager/    # Concurrent Research Forager Bee swarm & search providers
│   ├── hive-mcp/        # Native stdio MCP server (10 tools, 2 resources)
│   └── hive-cli/        # Operator CLI & live multi-node demo
├── scripts/
│   ├── connect-apps.sh  # Auto-wires Claude Code & Grok CLI MCP
│   └── install-node.sh  # Turnkey Tailscale / LAN peer node installer
├── Dockerfile           # Multi-stage Rust 1.x -> Debian bookworm-slim image
├── docker-compose.yml   # 3-node mutual-Ed25519 authenticated mesh
└── .autoimprove/        # Frozen-harness optimization scorecard & audit trail
```

---

## Documentation & Community

- [CHANGELOG.md](./CHANGELOG.md) — Release history (`v1.0.0`)
- [SECURITY.md](./SECURITY.md) — Threat model, security invariants, and vulnerability disclosure
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development setup, testing requirements, and PR guidelines
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — Community standards
- [AGENTS.md](./AGENTS.md) — Engineering contract for AI coding agents & contributors

## License

Licensed under the [Apache License 2.0](./LICENSE).
