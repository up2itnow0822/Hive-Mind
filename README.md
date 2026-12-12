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

**HIVE MIND** runs a fast, local-first memory daemon (`hived`) on your own machine (or across your team's sovereign machines) that:

- **Follows you across every AI assistant** via native MCP (`11` tools, `3` resources), REST, CLI, and TypeScript SDK.
- **Learns from real outcomes** — relevance-gated MemRL reinforcement lifts proven fixes and demotes failed workarounds or superseded decisions while preventing reinforced memories from hijacking unrelated queries (`engram::tests::reinforced_unrelated_memory_does_not_hijack_fresh_query`).
- **Enforces local-only federation defaults through one centralized outbound HTTP transport (`GovernedHttpClient`)** — all governed outbound HTTP paths (including startup `--peers` bootstrap, API peer discovery, peer recall, FL rounds, gossip, vaccine attestation/revocation, TAXII, and MISP) share one encapsulated client enforcing granular consent, mandatory durable SQLite `--db` pre-send audit logging, and mechanically wire-derived field inventories ([PRIVACY.md](./PRIVACY.md)).
- **Protects your operational history** with **verified online SQLite backups** — Ed25519-signed zero-plaintext manifests, single-manifest restore authentication, anchored `--expected-pubkey` identity checks, undeclared-artifact rejection, exclusive `.restore.lock`, staged SHA-256 re-verification, and independently verified rollback that preserves recovery copies on disk if rollback itself fails.
- **Scales cleanly to 100,000 persisted memories on single-node reference hardware** — measured end-to-end HTTP `POST /v1/recall` at `p50 = 2.73ms` / `p95 = 3.06ms` (`362 QPS`, `11.9s` cold SQLite boot) on Apple Silicon (`macos/aarch64`, 18 CPUs) with `100.0%` exact-ID recall@5 (`25` probes) and `86.0%` zero-sigil pure semantic-paraphrase recall@5 (`50` probes).

---

## 5-Minute Quick Start

### Option A: Failure-Propagating Version-Pinned Install (macOS & Linux)

A single `&&`-chained command downloads the release-pinned `install.sh` and `SHA256SUMS.txt` for `v1.1.2`, verifies `install.sh` against `SHA256SUMS.txt` **before** executing it (aborting immediately on checksum mismatch), verifies the platform tarball SHA-256, checks `/health` service identity and exact matching version (failing closed if a different service or mismatched `hived` version occupies the target port), and starts a persistent `local_only` node on `http://127.0.0.1:7701`:

```bash
curl -fsSL https://github.com/up2itnow0822/Hive-Mind/releases/download/v1.1.2/install.sh -o install.sh \
  && curl -fsSL https://github.com/up2itnow0822/Hive-Mind/releases/download/v1.1.2/SHA256SUMS.txt -o SHA256SUMS.txt \
  && grep " install.sh$" SHA256SUMS.txt | (command -v sha256sum >/dev/null && sha256sum -c - || shasum -a 256 -c -) \
  && bash install.sh --version v1.1.2
```

> **Distribution Integrity & Verification:** `SHA256SUMS.txt` establishes transport integrity against corruption or partial downloads (independent Sigstore/cosign publisher code-signing is planned for a future release). Installer failure semantics (corrupted checksum, missing checksum, HTTP 404, wrong service, wrong running version, clean install, and matching-version re-run) are verified on every CI run by [`scripts/test-install.sh`](./scripts/test-install.sh).

Then open **`http://127.0.0.1:7701/ui`** and click **"Run Live 4-Step Walkthrough"** to execute an asserted live demonstration (two balanced disposable notes, baseline verification that the bad workaround starts #1 ahead of the fix #2, identical post-feedback query asserting strict `#2 → #1` reranking, required numeric egress delta = `0 B`, anchored backup verification, and verified cleanup).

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

### 1. Granular Federation Consent & Centralized Governed Outbound Audit

Federation is **disabled (`local_only`) by default**. Every governed outbound HTTP operation routes exclusively through `GovernedHttpClient` (`crates/hive-node/src/egress.rs`), enforcing granular consent (`allow_peer_recall`, `allow_fl_updates`, `allow_gossip`, `allow_peer_discovery`), requiring a durable SQLite `--db` store for governed network egress, and verifying zero wire hits under denial, startup bootstrap, missing store, revocation, and SQLite audit failure (`api::tests::governed_egress_blocks_wire_requests_on_denial_startup_missing_store_revocation_and_audit_failure`):

```bash
# Inspect current consent policy (defaults to mode="local_only", all 4 outbound gates false, strip_query_metadata=true)
pnpm hive consent status

# Opt into peer recall + discovery ONLY (FL updates and gossip remain false unless explicitly flagged)
pnpm hive consent explicit-opt-in
# Optional granular flags: pnpm hive consent explicit-opt-in --allow-fl --allow-gossip

# Recall strictly locally (default) vs explicitly including peers
pnpm hive recall "Postgres connection pool exhaustion fix"
pnpm hive recall "staging deploy WAL checkpointing" --include-peers

# Inspect monotonic lifetime egress totals (authorized attempted + HTTP 2xx confirmed) & recent audit rows
pnpm hive egress --limit 25
```

### 2. Anchored Verified Backup & Verified-Rollback Restore (Local Disk or NAS)

Snapshots use SQLite's native **Online Backup API** (WAL-safe while `hived` is running), write a **zero-plaintext** `manifest.json` signed with your node's Ed25519 key, authenticate a single in-memory `BackupManifest` through verification and restore (zero second manifest read), reject undeclared files, verify SHA-256 digests + SQLite `PRAGMA integrity_check` + isolated restore + live HNSW recall probe, and restore under an exclusive `.restore.lock` with verified rollback (re-hashing and `PRAGMA integrity_check`-validating the recovered original DB, or preserving `.hive-restore-rollback-*` intact on disk if rollback itself fails):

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

# Restore safely with exclusive locking, staged SHA-256 re-check, and verified rollback on failure
./target/release/hived backup restore \
  --snapshot /Volumes/NAS/hive-backups/<SNAPSHOT_DIR> \
  --db ~/.hive-mind/recovered.db \
  --expected-pubkey <NODE_ED25519_PUBKEY_HEX> \
  --force
```

---

## Independent Benchmarks & Hardware Qualification (`v1.1.2`)

Full version-pinned machine-readable evidence is published in [`benchmarks/evidence-v1.1.2.json`](./benchmarks/evidence-v1.1.2.json) (mandatory in `.github/workflows/release.yml` and hashed in `SHA256SUMS.txt`), evaluated over two SHA-256 manifest-verified external corpora (`benchmarks/MANIFEST.sha256`):
- [`benchmarks/corpus/blind_v1.1.1.json`](./benchmarks/corpus/blind_v1.1.1.json) (`120` scenarios + `360` unique distractors)
- [`benchmarks/corpus/holdout_v1.1.2.json`](./benchmarks/corpus/holdout_v1.1.2.json) (`60` unseen scenarios + `180` fresh unique distractors authored after `v1.1.1` with zero scoring changes)

Reproduce all `19/19` release gates locally—or substitute your own external corpus via `--corpus` / `--holdout-corpus`:

```bash
cargo build --release -p hive-node -p hive-bench
./target/release/hive-bench --scale-max 100000 --e2e-n 100000 --min-e2e-n 100000 --queries 200 --hived-bin ./target/release/hived --check-thresholds --release-gate
```

### 1. Scale, 75-Probe Accuracy & End-to-End HTTP Latency (`200` timed queries after `25` warmup)

Evaluated on `macos/aarch64` (Apple Silicon, 18 logical CPUs, release profile) against combinatorial distractors (`48` subsystems × `20` actions × `16` metric patterns × `12` environments), measuring **25 exact-ID needle probes** and **50 zero-sigil pure semantic-paraphrase probes**:

| Workload | Population (`N`) | Strategy | Latency (`macos/aarch64`, 18 CPUs) | Exact-ID R@5 (`25` probes) | Pure Semantic R@5 (`50` probes) |
|---|---:|---|---|---:|---:|
| Internal `local_auction` | `1,000` | `exact_f32` | `p50=1.37ms` · `p95=1.52ms` · `p99=1.57ms` (`722 QPS`) | `100.0%` | `100.0%` |
| Internal `local_auction` | `10,000` | `quantized_int8` | `p50=1.87ms` · `p95=2.08ms` · `p99=2.15ms` (`528 QPS`) | `100.0%` | `100.0%` |
| Internal `local_auction` | `50,000` | `hnsw_ann` | `p50=2.18ms` · `p95=2.43ms` · `p99=2.55ms` (`452 QPS`) | `100.0%` | `92.0%` |
| Internal `local_auction` | `100,000` | `hnsw_ann` | `p50=2.58ms` · `p95=2.92ms` · `p99=3.09ms` (`383 QPS`) | `100.0%` | `88.0%` |
| **End-to-End HTTP `POST /v1/recall`** | **`100,000`** *(persisted SQLite)* | `hnsw_ann` | **`p50=2.73ms` · `p95=3.06ms` · `p99=3.21ms` (`362 QPS`)** | **`100.0%`** | **`86.0%`** |

> **Hardware & Scope Qualification:** Single-machine loopback benchmark, not a multi-host distributed load test. Cold startup loading `100,000` persisted SQLite memories and rebuilding HNSW measured `11.9s` on Apple Silicon (`0 B` outbound egress in `local_only` mode). Shared virtualized CI runners (`ubuntu-latest`, 4 vCPUs) typically observe **~3–4× higher latency**. Always benchmark on your target deployment hardware.

### 2. Five-Arm Information-Parity Ablation Ladder (`1,000`-Resample Paired 95% Bootstrap CIs)

To avoid conflating query-side parity, document-side parity, and full system architecture lift, `hive-bench` evaluates **five arms** on the exact same active document population (using the zero-dependency 64-dim local embedder and uniform `Deep` SLA):

1. `Flat Text` — cosine similarity on query text only.
2. `HIVE Text` — HIVE system with query `tags=[]`, `desired_kind=None` *(system-level lift on text-only queries)*.
3. `Flat Struct` — cosine + identical query `tags` and `desired_kind` *(query-side parity)*.
4. `Flat EqDoc` — cosine + identical query `tags`/`kind` **plus** identical document-side `importance`, learned `q_value`, and `Contradicts` penalty *(true document-side + query-side parity)*.
5. `HIVE Struct` — full HIVE engine *(hybrid lexical + relevance-gated MemRL + 2-hop spreading activation + stigmergy)*.

| Corpus | Metric | Flat Text | HIVE Text | Flat Struct | Flat EqDoc | **HIVE Struct** | HIVE vs Flat EqDoc MRR Lift (`95% CI`) |
|---|---|---:|---:|---:|---:|---:|---|
| **`blind_v1.1.1`** (`120` + `360` dist.) | Recall@1 | `30.8%` | `67.5%` | `71.7%` | **`80.8%`** | `80.0%` | — |
| **`blind_v1.1.1`** | Recall@5 | `58.3%` | `91.7%` | `82.5%` | `84.2%` | **`98.3%`** | — |
| **`blind_v1.1.1`** | **MRR@5** | `0.4281` | `0.7569` | `0.7708` | `0.8190` | **`0.8593`** | **`+0.0403` `[+0.0179, +0.0637]`** |
| **`holdout_v1.1.2`** *(unseen, `60` + `180` dist.)* | Recall@1 | `35.0%` | `78.3%` | `71.7%` | `80.0%` | **`83.3%`** | — |
| **`holdout_v1.1.2`** *(unseen)* | Recall@5 | `60.0%` | `98.3%` | `85.0%` | `85.0%` | **`100.0%`** | — |
| **`holdout_v1.1.2`** *(unseen)* | **MRR@5** | `0.4561` | `0.8475` | `0.7714` | `0.8194` | **`0.8844`** | **`+0.0650` `[+0.0317, +0.1025]`** |

- **System-Level Text-Query Lift (`HIVE Text - Flat Text`):** `+0.3289` MRR (`[+0.2664, +0.3900]`) on `blind_v1.1.1`; `+0.3914` MRR (`[+0.2997, +0.4894]`) on unseen `holdout_v1.1.2`.
- **Published Limitations & Category Trade-Offs:**
  - On `multihop_causal` (disjoint symptom vs remediation vocabulary), the Symptom ranks #1 and the Remediation lands at Rank #3–#5 (`R@1 = 0.0%`, while `R@5 = 90.0%` on `blind_v1.1.1` and `100.0%` on `holdout_v1.1.2`, vs `0.0%–5.0%` for flat baselines).
  - On `blind_v1.1.1`, `Flat EqDoc` slightly edges out `HIVE Struct` on overall R@1 (`80.8%` vs `80.0%`), while `HIVE Struct` leads decisively on R@5 (`98.3%` vs `84.2%`) and MRR@5 (`0.8593` vs `0.8190`, `95% CI` strictly positive). On unseen `holdout_v1.1.2`, `HIVE Struct` leads on R@1 (`83.3%` vs `80.0%`), R@5 (`100.0%` vs `85.0%`), and MRR@5 (`0.8844` vs `0.8194`).
  - Both corpora were authored within the project; third-party evaluators are encouraged to run `hive-bench --corpus <external.json>` on their own independent private workloads.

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
    API["REST + WebSocket + Centralized GovernedHttpClient (egress.rs)"]
    CORE["Micro-Actor Engine (Relevance-Gated MemRL + Hybrid HNSW/Rare-Token + Stigmergy)"]
    TIERS["Self-Evolving Tiers + Hard Switch + Nurse-Bee Consolidation"]
    IMMUNE["Guard-Bee Quarantine & Digital Immune Registry"]
    STORE["SQLite WAL + Anchored Verified-Rollback Backups + 0600 Ed25519 Key"]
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
  API -.->|"Single GovernedHttpClient + Durable SQLite Audit"| PEERS
  IMMUNE -.->|"Human-Approved, Scrubbed & Audited"| INTEL
```

| Core Subsystem | Location | Role |
|---|---|---|
| **Virtual Micro-Actor Memories** | `crates/hive-core/src/engram.rs` | Relevance-gated 12-feature utility policy `(theta_fed + delta_i) · x`, MemRL Q-values, spreading activation with ACT-R fan-in damping |
| **Hybrid HNSW + Rare-Token Index** | `crates/hive-core/src/hnsw.rs` | Incremental Rust `int8` HNSW ANN (Malkov & Yashunin Alg. 4) paired with a bounded O(1) discriminative token index |
| **Self-Evolving Tiers & Consolidation** | `crates/hive-core/src/tiers.rs`, `consolidator.rs` | Autonomous hysteresis evolution (`Temp` ↔ `Short` ↔ `Medium` ↔ `Long` ↔ `Archived` with autophagy) + 1-click `HardSwitch(Perm \| Temp)` + optional local Ollama Nurse-Bee distillation |
| **Centralized Egress & Verified Backups** | `crates/hive-node/src/egress.rs`, `crates/hive-core/src/backup.rs` | Encapsulated `GovernedHttpClient`, granular `FederationPolicy`, mandatory durable SQLite pre-send audit, and single-manifest verified-rollback SQLite Online Backups |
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

Launches `hive-alpha` (`:7711`), `hive-beta` (`:7712`), and `hive-gamma` (`:7713`) with persistent SQLite volumes (`--db`), mutual Ed25519 auth (`--require-peer-auth`), explicit `--federation-mode=mesh`, and 5-second P2P gossip.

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

- [PRIVACY.md](./PRIVACY.md) — Centralized `GovernedHttpClient` boundary, granular consent matrix, durability caveats, and honest limitations
- [SECURITY.md](./SECURITY.md) — Strictly defensive security model and vulnerability disclosure
- [CHANGELOG.md](./CHANGELOG.md) — Release history (`v1.0.0` → `v1.1.2`)
- [benchmarks/evidence-v1.1.2.json](./benchmarks/evidence-v1.1.2.json) — Mandatory version-pinned 19-gate release evidence bundle
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Development setup, testing requirements, and PR guidelines
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — Community standards
- [AGENTS.md](./AGENTS.md) — Engineering contract for AI coding agents & contributors

## License

Licensed under the [Apache License 2.0](./LICENSE).
