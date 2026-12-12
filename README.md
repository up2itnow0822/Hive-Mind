<div align="center">

# 🐝 HIVE MIND

### Give your AI agents a shared memory that learns from experience while keeping your data under your control.

[![CI Build](https://github.com/up2itnow0822/Hive-Mind/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/up2itnow0822/Hive-Mind/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/up2itnow0822/Hive-Mind?include_prereleases&sort=semver&color=f59e0b)](https://github.com/up2itnow0822/Hive-Mind/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7%2B-3178C6?logo=typescript)](https://www.typescriptlang.org/)
[![MCP](https://img.shields.io/badge/MCP-2024--11--05-14b8a6)](./packages/hive-mcp)
[![Privacy: Local-Only Default](https://img.shields.io/badge/Privacy-Local--Only%20Default-22c55e)](./PRIVACY.md)

</div>

---

## Why HIVE MIND?

Every time you switch between **Claude Code**, **Cursor**, **Grok**, **Claude Desktop**, or a local **Ollama** workflow—or start a new session—your AI assistants forget architecture decisions, repeat debugging mistakes, and waste time reconstructing context.

**HIVE MIND** runs a fast, private memory node on your own machine (or across your team's sovereign machines) that:

- **Follows you across every AI assistant** via native MCP (`11` tools, `3` resources), REST, CLI, and TypeScript SDK.
- **Learns from real outcomes** — fixes that worked automatically rise in ranking and memory tier; failed workarounds and superseded decisions drop out of the way.
- **Stays strictly local-only by default** — zero bytes leave your machine unless you grant explicit federation consent, backed by an operator-visible **Outbound Egress Audit Log** ([PRIVACY.md](./PRIVACY.md)).
- **Protects your operational history** with **verified online SQLite backups** (Ed25519-signed manifests, SHA-256 checksums, and automatic isolated restore + recall verification).
- **Scales cleanly from 1,000 to 100,000+ memories** in ~2 ms using a native Rust core with hybrid HNSW + rare-token wakeup, optional peer federation, and strictly defensive prompt-injection protection ([SECURITY.md](./SECURITY.md)).

---

## 5-Minute Quick Start

### Option A: One-Command Install (macOS & Linux)

Installs `hived` (verified prebuilt release binary when available, or automatic source build), starts a persistent **local-only** node on `http://127.0.0.1:7701`, configures your backup folder, and prints the live dashboard URL:

```bash
curl -fsSL https://raw.githubusercontent.com/up2itnow0822/Hive-Mind/main/scripts/install.sh | bash
```

Then open **`http://127.0.0.1:7701/ui`** and click **"60s Interactive Tour"** to see cross-agent recall, outcome learning, local-only privacy enforcement, and verified backup live on your node.

### Option B: Developer Checkout + Interactive 60-Second Tour

> **SHA-256 Git Note:** This repository uses Git's SHA-256 object format (supported natively by Git `2.42+`). Standard `git clone` works out of the box.

```bash
git clone https://github.com/up2itnow0822/Hive-Mind.git
cd Hive-Mind

cargo build --release -p hive-node
pnpm install --frozen-lockfile && pnpm -r build

# 1. Experience the 60-second interactive walkthrough (no configuration needed)
pnpm hive tour

# 2. Start your persistent local-only node & auto-wire Claude Code / Grok / Cursor / Claude Desktop
pnpm hive init
```

### Connect Your AI Assistants (MCP)

`./scripts/connect-apps.sh http://127.0.0.1:7701` automatically wires **Claude Code**, **Grok CLI**, **Cursor** (`~/.cursor/mcp.json`), and **Claude Desktop** (saving `.hive-mind.bak` backups before editing any config).

- **11 MCP Tools:** `hive_ingest`, `hive_recall` *(local-only default)*, `hive_feedback`, `hive_hard_switch`, `hive_forage`, `hive_status`, `hive_sleep`, `hive_immune_vaccine`, `hive_revoke_vaccine`, `hive_mitosis_split`, `hive_federation_audit`.
- **3 MCP Resources:** `hive://status`, `hive://memory.md`, `hive://egress-audit`.

---

## Verified Operational Workflows

### 1. Explicit Federation Consent & Outbound Egress Audit

Federation is **disabled (`local_only`) by default**. Nothing crosses your node boundary until you opt in:

```bash
# Inspect current consent policy (defaults to mode="local_only", strip_query_metadata=true)
pnpm hive consent status

# Opt into explicit per-query peer recall (metadata tags & session_id still stripped by default)
pnpm hive consent explicit-opt-in

# Recall strictly locally (default) vs explicitly including peers
pnpm hive recall "Postgres connection pool exhaustion fix"
pnpm hive recall "staging deploy WAL checkpointing" --include-peers

# Inspect every allowed or blocked byte that crossed your node boundary
pnpm hive egress --limit 25
```

### 2. Verified Backup & Restore (Local Disk or NAS)

Snapshots use SQLite's native **Online Backup API** (WAL-safe while `hived` is running), sign `manifest.json` with your node's Ed25519 key, compute SHA-256 digests, and immediately verify the backup by booting an isolated temp `HiveNode` and executing a live HNSW recall probe:

```bash
# Trigger a verified online backup via the running daemon (writes to ~/.hive-mind/backups)
pnpm hive backup create --include-key

# Or create an offline/WAL-safe backup directly to a mounted NAS volume
./target/release/hived backup create \
  --node-id my-workstation \
  --db ~/.hive-mind/my-workstation.db \
  --out /Volumes/NAS/hive-backups \
  --include-key

# Independently verify any snapshot (Ed25519 sig + SHA-256 + SQLite integrity + counts + live recall)
./target/release/hived backup verify --snapshot /Volumes/NAS/hive-backups/<SNAPSHOT_DIR>

# Atomically restore (refuses unverified or tampered snapshots)
./target/release/hived backup restore \
  --snapshot /Volumes/NAS/hive-backups/<SNAPSHOT_DIR> \
  --db ~/.hive-mind/recovered.db --force
```

---

## Independent Benchmarks & Hardware Qualification (`v1.1.0`)

Reproduce every number locally with `cargo run --release -p hive-bench -- --scale-max 100000 --queries 200` (pass `--json` for machine-readable output or `--scale-max 1000000` for 1M-memory scale testing).

### 1. Scale & Latency (`24` domains · `200` measured queries/scale after `25` warmup)

| Scale (`N`) | Strategy | Apple Silicon (`macos/aarch64`, 18 CPUs) | Needle Recall@5 | Ingest Rate |
|---|---|---|---|---|
| `1,000` | `exact_f32` | `p50 = 1.25ms` · `p95 = 1.36ms` · `p99 = 1.40ms` (`793 QPS`) | **100%** | `8,551/s` |
| `10,000` | `quantized_int8` | `p50 = 1.94ms` · `p95 = 2.09ms` · `p99 = 2.22ms` (`514 QPS`) | **100%** | `9,009/s` |
| `50,000` | `hnsw_ann` | `p50 = 1.75ms` · `p95 = 1.91ms` · `p99 = 2.03ms` (`566 QPS`) | **100%** | `9,113/s` |
| `100,000` | `hnsw_ann` | `p50 = 1.96ms` · `p95 = 2.15ms` · `p99 = 2.22ms` (`505 QPS`) | **100%** | `8,534/s` |

> **Hardware Qualification:** Shared virtualized CI runners (`ubuntu-latest`, 4 vCPUs) typically measure **~3–4× higher latency** than local Apple Silicon hardware (e.g., `~6 ms` p95 at 15k on `ubuntu-latest` vs `~1.7–2.2 ms` locally). Always evaluate `hive-bench` on your target deployment hardware.

### 2. Untouched 120-Scenario Blind Retrieval Corpus (`+ 500` shared distractors)

Freshly authored in [`crates/hive-bench/src/blind_corpus.rs`](./crates/hive-bench/src/blind_corpus.rs) with **zero scoring-weight tuning against the corpus**, using the zero-dependency 64-dim local embedder head-to-head against a Flat Cosine RAG baseline on the exact same corpus:

| Category (`20` scenarios each) | Flat Cosine R@1 | HIVE MIND R@1 | Flat MRR | HIVE MRR |
|---|---:|---:|---:|---:|
| `project_histories` | `60.0%` | `55.0%` | `0.6750` | `0.6625` |
| `contradictions_and_outdated` | `40.0%` | **`100.0%`** | `0.6083` | **`1.0000`** |
| `long_documents` | `45.0%` | **`55.0%`** | `0.4725` | **`0.6658`** |
| `multihop_causal` | `0.0%` | **`25.0%`** | `0.0000` | **`0.4058`** |
| `failure_learning` | `30.0%` | **`80.0%`** | `0.5167` | **`0.8917`** |
| `cross_agent_handoff` | `45.0%` | **`50.0%`** | `0.4750` | **`0.6792`** |
| **OVERALL (`120` blind scenarios)** | **`36.7%`** | **`60.8%`** *(+24.1 pts)* | **`0.4579`** | **`0.7175`** *(+56.7%)* |

- **Overall Recall@5:** Flat Cosine RAG `56.7%` vs. **HIVE MIND `91.7%`** (`+35.0 pts`)
- **Overall NDCG@5:** Flat Cosine RAG `0.4859` vs. **HIVE MIND `0.7672`** (`+57.9%`)

### 3. Controlled Privacy, FL & Immune Audit

- **Cross-Node Privacy Audit (`300` recalls / `2,400` bids):** `0` `LocalOnly` leaks · `0` raw PII/secret leaks · `0` query metadata leaks (`strip_query_metadata=true`) · `4` coarse DP centroids for `50` shareable cells (`max_cos_to_LocalOnly = 0.436`, `mean_DP_L2 = 0.501`). See [PRIVACY.md](./PRIVACY.md) for exact scope and caveats.
- **Byzantine FL Poisoning Defense (`Multi-Krum` / `TrimmedMean`):** `3/3` attacker rounds rejected (`100%`).
- **Digital Immune System:** Canary dry-run `0` benign false positives · `1/1` first-contact peer injection blocked · scrubbed `STIX 2.1` + `OSV 1.6.0` verified.

---

## How It Works Under the Hood

```mermaid
flowchart LR
  subgraph Clients["AI Agents & Operator Control Plane"]
    MCP["Claude Code · Cursor · Grok · Claude Desktop (MCP stdio)"]
    CLI["Hive CLI & TypeScript SDK"]
    UI["Control Plane UI & 60s Tour (/ui)"]
  end

  subgraph Node["Sovereign HiveNode (hived — Rust + Tokio + Axum)"]
    API["REST + WebSocket + Consent Gate + Egress Audit"]
    CORE["Micro-Actor Engine (MemRL + Hybrid HNSW/Rare-Token + Stigmergy)"]
    TIERS["Self-Evolving Tiers + Hard Switch + Nurse-Bee Consolidation"]
    IMMUNE["Guard-Bee Quarantine & Digital Immune Registry"]
    STORE["SQLite WAL + Online Verified Backups + 0600 Ed25519 Key"]
  end

  subgraph Optional["Optional Opt-In Ecosystem (Off by Default)"]
    OLLAMA["Local Ollama SLM (e.g. llama3.2:3b)"]
    FORAGE["Research Forager Swarm (Guard-Bee Gated)"]
    PEERS["Trusted Peer Nodes (Mutual Ed25519 + Replay Nonce + DP Gossip)"]
    INTEL["STIX 2.1 / OSV 1.6 / TAXII 2.1 / MISP"]
  end

  MCP & CLI & UI --> API
  API --> CORE
  CORE --> TIERS
  CORE --> STORE
  TIERS -.-> OLLAMA
  FORAGE -.->|"Untrusted Temp/Short"| IMMUNE
  IMMUNE --> CORE
  API -.->|"Explicit Consent Only (Audited)"| PEERS
  IMMUNE -.->|"Human-Approved & Scrubbed"| INTEL
```

| Core Subsystem | Location | Role |
|---|---|---|
| **Virtual Micro-Actor Memories** | `crates/hive-core/src/engram.rs` | 12-feature utility policy `(theta_fed + delta_i) · x`, MemRL Q-values, relevance-gated spreading activation with ACT-R fan-in damping |
| **Hybrid HNSW + Rare-Token Index** | `crates/hive-core/src/hnsw.rs` | Incremental Rust `int8` HNSW ANN (Malkov & Yashunin Alg. 4) paired with a bounded O(1) discriminative token index for 100% exact-ID wakeup at 100k+ scale |
| **Self-Evolving Tiers & Consolidation** | `crates/hive-core/src/tiers.rs`, `consolidator.rs` | Autonomous hysteresis evolution (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Archived` with autophagy) + 1-click `HardSwitch(Perm \| Temp)` + optional local Ollama Nurse-Bee distillation |
| **Consent, Egress Audit & Backups** | `crates/hive-core/src/backup.rs`, `store.rs`, `api.rs` | Persistent `FederationPolicy`, `egress_audit` SQLite log, and SQLite Online Backup API + Ed25519 manifest + isolated restore-and-recall verification |
| **Strictly Defensive Immune System** | `crates/hive-core/src/security.rs`, `vaccine.rs`, `taxii.rs` | Mutual Ed25519 HTTP auth + replay nonces, Guard-Bee prompt-injection quarantine, Web-of-Trust peer co-signing, signed revocation, STIX 2.1 / OSV / TAXII / MISP |
| **Forager Swarm, SDK, MCP & CLI** | `packages/hive-{sdk,forager,mcp,cli}` | Zod-validated TS SDK, SSRF-hardened concurrent web foragers, native stdio MCP server, and `hive init / tour / consent / egress / backup` CLI |

---

## Additional Deployment Modes

### Minimal REST API Examples

```bash
# Store a memory (defaults to tier="short", privacy_tier="local_only")
curl -s http://127.0.0.1:7701/v1/ingest \
  -H 'content-type: application/json' \
  -d '{"content":"Enable SQLite WAL mode for concurrent daemon readers"}'

# Local-only recall (default: include_peers=false)
curl -s http://127.0.0.1:7701/v1/recall \
  -H 'content-type: application/json' \
  -d '{"query_text":"SQLite concurrent readers WAL mode"}'

# Stream MemRL task reward feedback (-1.0 to 1.0)
curl -s http://127.0.0.1:7701/v1/feedback \
  -H 'content-type: application/json' \
  -d '{"engram_id":"<ID>","reward":1.0}'

# Trigger verified online backup
curl -s -X POST http://127.0.0.1:7701/v1/admin/backup \
  -H 'content-type: application/json' \
  -d '{"include_key":false}'
```

### 3-Node Authenticated Docker Compose Mesh (Explicit `--federation-mode=mesh`)

```bash
docker compose up -d --build
```

Launches `hive-alpha` (`:7711`), `hive-beta` (`:7712`), and `hive-gamma` (`:7713`) with persistent SQLite volumes, mutual Ed25519 auth (`--require-peer-auth`), explicit `--federation-mode=mesh`, and 5-second P2P gossip.

### Multi-Host Tailscale / LAN Peer Node

```bash
./scripts/install-node.sh \
  --node-id macbook-pro \
  --port 7701 \
  --peers http://<PRIMARY_TAILSCALE_IP>:7701
```

> When binding a non-loopback interface, always set `--api-token` or `HIVE_API_TOKEN`.

---

## Documentation & Community

- [PRIVACY.md](./PRIVACY.md) — Explicit federation consent, egress matrix, and formal privacy boundaries
- [SECURITY.md](./SECURITY.md) — Strictly defensive security model and vulnerability disclosure
- [CHANGELOG.md](./CHANGELOG.md) — Release history (`v1.0.0` → `v1.1.0`)
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development setup, testing requirements, and PR guidelines
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — Community standards
- [AGENTS.md](./AGENTS.md) — Engineering contract for AI coding agents & contributors

## License

Licensed under the [Apache License 2.0](./LICENSE).
