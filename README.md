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
- **Learns from real outcomes** — relevance-gated MemRL reinforcement lifts fixes that worked and demotes failed workarounds or superseded decisions without allowing reinforced memories from one topic to hijack unrelated queries.
- **Stays strictly local-only by default** — zero peer-federation bytes leave `hived` unless you grant explicit granular consent (`peer_recall`, `fl_updates`, `gossip`, `peer_discovery`), enforced with fail-closed durable pre-send SQLite logging and monotonic lifetime counters ([PRIVACY.md](./PRIVACY.md)).
- **Protects your operational history** with **verified online SQLite backups** — Ed25519-signed zero-plaintext manifests, anchored `--expected-pubkey` identity checks, undeclared-artifact rejection, exclusive restore locking, staged SHA-256 re-verification, and automatic rollback on swap or parity failure.
- **Scales cleanly to 100,000 persisted memories** — measured end-to-end HTTP `POST /v1/recall` at `p50 = 3.16ms` / `p95 = 3.43ms` (`315 QPS`) on Apple Silicon (`macos/aarch64`, 18 CPUs) with `100%` exact-ID recall@5 and `90%` pure semantic-paraphrase recall@5 (see hardware qualification below).

---

## 5-Minute Quick Start

### Option A: Version-Pinned Fail-Closed Install (macOS & Linux)

Downloads the release-pinned `install.sh` and prebuilt `hived` tarball for `v1.1.1`, verifies SHA-256 against `SHA256SUMS.txt` (hard-failing immediately on mismatch with zero fallback to `main`), verifies `/health` service identity and version, and starts a persistent **local-only** node on `http://127.0.0.1:7701`:

```bash
curl -fsSL https://github.com/up2itnow0822/Hive-Mind/releases/download/v1.1.1/install.sh -o install.sh
curl -fsSL https://github.com/up2itnow0822/Hive-Mind/releases/download/v1.1.1/SHA256SUMS.txt -o SHA256SUMS.txt
# Optional: verify install.sh digest before running (macOS: shasum -a 256 -c; Linux: sha256sum -c)
grep " install.sh$" SHA256SUMS.txt | (command -v sha256sum >/dev/null && sha256sum -c - || shasum -a 256 -c -)
bash install.sh --version v1.1.1
```

> **Distribution Integrity Note:** `SHA256SUMS.txt` published alongside GitHub Release artifacts guarantees transport integrity against corruption or partial downloads; independent Sigstore/cosign publisher attestations are planned for a future release.

Then open **`http://127.0.0.1:7701/ui`** and click **"Run Live 4-Step Walkthrough"** to execute an asserted live demonstration (two balanced disposable notes, identical before/after queries, measured egress byte delta, verified Rank #1 learning shift, anchored backup verification, and 1-click cleanup).

### Option B: Developer Checkout + Interactive 60-Second Tour

> **SHA-256 Git Note:** This repository uses Git's SHA-256 object format (supported natively by Git `2.42+`). Standard `git clone` works out of the box.

```bash
git clone https://github.com/up2itnow0822/Hive-Mind.git
cd Hive-Mind

cargo build --release -p hive-node
pnpm install --frozen-lockfile && pnpm -r build

# 1. Experience the asserted 60-second interactive walkthrough in an isolated temp workspace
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

### 1. Granular Federation Consent & Durable Pre-Send Egress Audit

Federation is **disabled (`local_only`) by default**. Peer recall, federated learning updates, background gossip, and remote peer discovery are independently gated; outbound network calls **fail closed** if durable SQLite pre-send audit logging fails:

```bash
# Inspect current consent policy (defaults to mode="local_only", all 4 outbound gates false, strip_query_metadata=true)
pnpm hive consent status

# Opt into peer recall + discovery ONLY (FL updates and gossip remain false unless explicitly flagged)
pnpm hive consent explicit-opt-in
# Optional granular flags: pnpm hive consent explicit-opt-in --allow-fl --allow-gossip

# Recall strictly locally (default) vs explicitly including peers
pnpm hive recall "Postgres connection pool exhaustion fix"
pnpm hive recall "staging deploy WAL checkpointing" --include-peers

# Inspect monotonic lifetime egress totals + recent audited outbound/blocked records
pnpm hive egress --limit 25
```

### 2. Anchored Verified Backup & Rollback-Safe Restore (Local Disk or NAS)

Snapshots use SQLite's native **Online Backup API** (WAL-safe while `hived` is running), write a **zero-plaintext** `manifest.json` signed with your node's Ed25519 key, reject any undeclared snapshot files, verify SHA-256 digests + SQLite `PRAGMA integrity_check` + isolated restore + live HNSW recall probe, and restore under an exclusive target lock with automatic rollback on swap or post-restore parity failure:

```bash
# Trigger a verified online backup via the running daemon (anchored to node's own Ed25519 key)
pnpm hive backup create --include-key

# Or create an offline/WAL-safe backup directly to a mounted NAS volume
./target/release/hived backup create \
  --node-id my-workstation \
  --db ~/.hive-mind/my-workstation.db \
  --out /Volumes/NAS/hive-backups \
  --include-key

# Verify any snapshot anchored to your expected Ed25519 public key (hex)
./target/release/hived backup verify \
  --snapshot /Volumes/NAS/hive-backups/<SNAPSHOT_DIR> \
  --expected-pubkey <NODE_ED25519_PUBKEY_HEX>

# Restore safely with exclusive locking, staged SHA-256 re-check, and automatic rollback on failure
./target/release/hived backup restore \
  --snapshot /Volumes/NAS/hive-backups/<SNAPSHOT_DIR> \
  --db ~/.hive-mind/recovered.db \
  --expected-pubkey <NODE_ED25519_PUBKEY_HEX> \
  --force
```

---

## Independent Benchmarks & Hardware Qualification (`v1.1.1`)

Full machine-readable evidence for this release is version-pinned in [`benchmarks/evidence-v1.1.1.json`](./benchmarks/evidence-v1.1.1.json) using the SHA-256 verified external corpus [`benchmarks/corpus/blind_v1.1.1.json`](./benchmarks/corpus/blind_v1.1.1.json) (`benchmarks/MANIFEST.sha256`). Reproduce locally—or substitute your own external corpus with `--corpus <path>`:

```bash
cargo build --release -p hive-node -p hive-bench
./target/release/hive-bench --scale-max 100000 --e2e-n 100000 --queries 200 --hived-bin ./target/release/hived --check-thresholds
```

### 1. Scale, Dual-Probe Accuracy & End-to-End HTTP Latency (`200` measured queries after `25` warmup)

Evaluated on `macos/aarch64` (Apple Silicon, 18 logical CPUs, release profile) against combinatorial realistic distractors (`48` subsystems × `20` ops actions × `16` metric patterns × `12` environments), measuring **both** exact-ID needle Recall@5 (`10` needles) **and** pure semantic-paraphrase Recall@5 (`20` facts with **zero** unique sigils or numeric IDs):

| Workload | Population (`N`) | Strategy | Latency (`macos/aarch64`, 18 CPUs) | Exact-ID R@5 | Pure Semantic Paraphrase R@5 |
|---|---:|---|---|---:|---:|
| Internal `local_auction` | `1,000` | `exact_f32` | `p50=1.99ms` · `p95=2.38ms` · `p99=2.51ms` (`500 QPS`) | `100.0%` | `100.0%` |
| Internal `local_auction` | `10,000` | `quantized_int8` | `p50=3.44ms` · `p95=4.38ms` · `p99=4.98ms` (`286 QPS`) | `100.0%` | `100.0%` |
| Internal `local_auction` | `50,000` | `hnsw_ann` | `p50=2.55ms` · `p95=3.07ms` · `p99=3.34ms` (`383 QPS`) | `100.0%` | `95.0%` |
| Internal `local_auction` | `100,000` | `hnsw_ann` | `p50=3.21ms` · `p95=5.43ms` · `p99=5.82ms` (`276 QPS`) | `100.0%` | `90.0%` |
| **End-to-End HTTP `POST /v1/recall`** | **`100,000`** *(persisted SQLite)* | `hnsw_ann` | **`p50=3.16ms` · `p95=3.43ms` · `p99=3.51ms` (`315 QPS`)** | **`100.0%`** | **`90.0%`** |

> **Hardware & Boot Qualification:** Cold startup of `hived` loading `100,000` persisted SQLite memories and rebuilding HNSW measured `17.9s` on Apple Silicon (`0 B` outbound egress in `local_only` mode). Shared virtualized CI runners (`ubuntu-latest`, 4 vCPUs) typically observe **~3–4× higher recall latency** than local Apple Silicon. Always benchmark on your target deployment hardware.

### 2. Frozen Equal-Information Blind Retrieval (`120` scenarios + `360` unique non-repetitive distractors)

Loaded from external SHA-256 verified [`benchmarks/corpus/blind_v1.1.1.json`](./benchmarks/corpus/blind_v1.1.1.json) (`sha256: 9f610b3a5eaba5b8...`), comparing **four strictly equal-information arms** with `1,000`-resample paired 95% bootstrap confidence intervals (zero-dependency 64-dim local embedder, uniform `Deep` SLA):

- **Text-Only Arms (zero tags, zero `desired_kind`):** `Flat Cosine (text-only)` vs. `HIVE MIND (text-only, metadata ablated)`
- **Structured Arms (identical `query_tags` + `desired_kind`):** `Flat Cosine + Tag/Kind` vs. `HIVE MIND (structured)`

| Category (`20` scenarios each) | Flat Text R@1 | **HIVE Text R@1** | Flat Struct R@1 | **HIVE Struct R@1** | HIVE Struct R@5 |
|---|---:|---:|---:|---:|---:|
| `project_histories` | `40.0%` | **`70.0%`** | `90.0%` | `90.0%` | `100.0%` |
| `contradictions_and_outdated` | `40.0%` | **`100.0%`** | `80.0%` | **`100.0%`** | `100.0%` |
| `long_documents` | `50.0%` | **`85.0%`** | **`100.0%`** | `95.0%` | `100.0%` |
| `multihop_causal` *(2-hop disjoint vocab)* | `0.0%` | `0.0%` | `0.0%` | `0.0%` | **`90.0%`** *(vs Flat `5.0%`)* |
| `failure_learning` | `25.0%` | **`95.0%`** | `65.0%` | **`100.0%`** | `100.0%` |
| `cross_agent_handoff` | `30.0%` | **`55.0%`** | `95.0%` | `95.0%` | `100.0%` |
| **OVERALL (`120` blind scenarios)** | **`30.8%`** | **`67.5%`** | **`71.7%`** | **`80.0%`** | **`98.3%`** |

- **Text-Only Equal-Information Lift (`HIVE` vs `Flat`):** Recall@1 `+36.7 pts` (`95% CI [+28.3, +45.0]`), Recall@5 `58.3% → 91.7%`, **MRR@5 `0.4281 → 0.7569`** (`+0.3289`, `95% CI [+0.2664, +0.3900]`).
- **Structured Equal-Information Lift (`HIVE` vs `Flat + Tag/Kind`):** Recall@1 `+8.3 pts` (`95% CI [+2.5, +15.0]`), Recall@5 `82.5% → 98.3%`, **MRR@5 `0.7708 → 0.8593`** (`+0.0885`, `95% CI [+0.0543, +0.1240]`).
- **HIVE Metadata Ablation (`Structured - Text-Only`):** `+0.1024` MRR@5 (`95% CI [+0.0644, +0.1443]`).
- **Published Limitations:** On 2-hop `multihop_causal` queries where the remediation shares zero vocabulary with the symptom, the Symptom ranks #1, Root Cause #2, and Remediation arrives at Rank #3–#5 (`R@1 = 0.0%`, `R@5 = 90.0%` vs Flat `5.0%`). On `long_documents` structured queries, Flat+Tag/Kind edges out HIVE on R@1 (`100.0%` vs `95.0%`, tied at `100.0%` R@5).

### 3. Controlled Privacy, FL & Immune Audit

- **Cross-Node Privacy Audit (`300` recalls / `2,400` bids):** `0` `LocalOnly` leaks · `0` raw PII/secret leaks · `0` query metadata leaks (`strip_query_metadata=true`) · `4` coarse DP centroids for `50` shareable cells (`max_cos_to_LocalOnly = 0.435`, `mean_DP_L2 = 0.495`). Empirical controlled-condition audit; see [PRIVACY.md](./PRIVACY.md) for exact scope and third-party audit caveats.
- **Byzantine FL Poisoning Defense (`Multi-Krum` / `TrimmedMean`):** `3/3` attacker rounds rejected (`100%`).
- **Digital Immune System:** Canary dry-run `0` benign false positives · `1/1` first-contact peer injection blocked · scrubbed `STIX 2.1` + `OSV 1.6.0` verified.

---

## How It Works Under the Hood

```mermaid
flowchart LR
  subgraph Clients["AI Agents & Operator Control Plane"]
    MCP["Claude Code · Cursor · Grok · Claude Desktop (MCP stdio)"]
    CLI["Hive CLI & TypeScript SDK"]
    UI["Control Plane UI & Asserted 60s Tour (/ui)"]
  end

  subgraph Node["Sovereign HiveNode (hived — Rust + Tokio + Axum)"]
    API["REST + WebSocket + Granular Consent Gate + Pre-Send Egress Audit"]
    CORE["Micro-Actor Engine (Relevance-Gated MemRL + Hybrid HNSW/Rare-Token + Stigmergy)"]
    TIERS["Self-Evolving Tiers + Hard Switch + Nurse-Bee Consolidation"]
    IMMUNE["Guard-Bee Quarantine & Digital Immune Registry"]
    STORE["SQLite WAL + Anchored Rollback-Safe Backups + 0600 Ed25519 Key"]
  end

  subgraph Optional["Optional Opt-In Ecosystem (All Off by Default)"]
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
  API -.->|"Fail-Closed Pre-Audited Consent Only"| PEERS
  IMMUNE -.->|"Human-Approved & Scrubbed"| INTEL
```

| Core Subsystem | Location | Role |
|---|---|---|
| **Virtual Micro-Actor Memories** | `crates/hive-core/src/engram.rs` | Relevance-gated 12-feature utility policy `(theta_fed + delta_i) · x`, MemRL Q-values, spreading activation with ACT-R fan-in damping |
| **Hybrid HNSW + Rare-Token Index** | `crates/hive-core/src/hnsw.rs` | Incremental Rust `int8` HNSW ANN (Malkov & Yashunin Alg. 4) paired with a bounded O(1) discriminative token index |
| **Self-Evolving Tiers & Consolidation** | `crates/hive-core/src/tiers.rs`, `consolidator.rs` | Autonomous hysteresis evolution (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Archived` with autophagy) + 1-click `HardSwitch(Perm \| Temp)` + optional local Ollama Nurse-Bee distillation |
| **Consent, Egress Audit & Backups** | `crates/hive-core/src/backup.rs`, `store.rs`, `api.rs` | Granular `FederationPolicy`, fail-closed pre-send `egress_audit` + monotonic `egress_lifetime_stats`, and anchored rollback-safe SQLite Online Backups |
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

- [PRIVACY.md](./PRIVACY.md) — Granular federation consent, fail-closed egress audit matrix, and formal privacy boundaries
- [SECURITY.md](./SECURITY.md) — Strictly defensive security model and vulnerability disclosure
- [CHANGELOG.md](./CHANGELOG.md) — Release history (`v1.0.0` → `v1.1.1`)
- [benchmarks/evidence-v1.1.1.json](./benchmarks/evidence-v1.1.1.json) — Version-pinned benchmark & threshold verification bundle
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development setup, testing requirements, and PR guidelines
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — Community standards
- [AGENTS.md](./AGENTS.md) — Engineering contract for AI coding agents & contributors

## License

Licensed under the [Apache License 2.0](./LICENSE).
