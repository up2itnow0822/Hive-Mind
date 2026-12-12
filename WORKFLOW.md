# Workflow: HIVE MIND v1.0 Production Delivery
**Status:** running
**Objective:** Complete Phase 3 production engineering, adversarial security & bug audit, Karpathy auto-improve loop, live local/Docker deployment with Claude & GrokBot integrations, and supervised ChatGPT 6.3 Astra High UAT until zero bugs remain.

## Phases

### Phase A: Discovery & State Setup — done
- [x] Verify toolchains, `codex` (`gpt-6.3-astra` High), `claude`, `grok`, `ollama`, `docker`, and Tailscale hosts — result: Astra High `READY`; Docker 29.9.3 & Ollama (`llama3.2:3b`) ready; SSH to `bills-macbook-pro`/`dh2300` denied (logged in `GOAL.md` Blockers).
- [x] Initialize `GOAL.md` and `WORKFLOW.md` — result: written at project root.

### Phase B: Phase 3 Production Hardening, HNSW, Consolidation, Gossip & UI — done
- [x] B1 (`hive-core`): Persistent `0600` Ed25519 keystore, Web-of-Trust quorum, Vaccine Revocation List, incremental HNSW ANN index (`hnsw.rs` with diversity heuristic), full cross-restart SQLite persistence, Nurse-Bee `SleepConsolidator` trait & live mitosis execution — result: 26/26 `hive-core` unit tests passing; 15k-engram recall p95 dropped `40.34ms -> 1.18ms`.
- [x] B2 (`hive-node`): Mutual Ed25519 request auth + replay/rate-limit guard, SSRF/ReDoS hardening, live Ollama `OllamaConsolidator`, background Gossip peer sync, and upgraded Live Force-Directed Swarm Graph Visualizer UI — result: 2/2 `hived` tests passing.
- [x] B3 (Packaging & SDK/CLI/MCP): `Dockerfile`, `docker-compose.yml` (3-node authenticated mesh), `scripts/install-node.sh`, `scripts/connect-apps.sh`, plus SDK/MCP revocation & mitosis hooks — result: 5/5 TS/MCP/Search tests passing.
- [x] B4 (PR #4): Merged PR #4 (`3508e01`) via `pr-automerge`.

### Phase C: Independent Security & Bug Audit — done
- [x] C1: Adversarial read-only security & bug review subagent across all Rust & TS code — result: 25 line-verified findings (5 Critical, 10 High, 8 Medium, 2 Low).
- [x] C2: Fixed all 25 findings across `hive-core`, `hive-node`, `hive-forager`, `hive-sdk`, `hive-mcp`, `hive-cli`, `docker-compose.yml`, and `scripts/install-node.sh` (Bearer `--api-token` auth, loopback-only CORS, Ed25519 mutual auth + single-use replay nonces on FL/immune/attest endpoints, `url::Url` + DNS/IPv6 SSRF + `Policy::none()`, real 2-node Ed25519 cryptographic vaccine quorum `/v1/immune/vaccines/attest`, read-only `--import-dir` DB bridge, TS streaming byte-cap + DNS SSRF, `OsRng` DP + manifest caching, `LocalOnly` consolidation privacy preservation, `TrimmedMean` N=3 Byzantine defense, `NaN`/`Inf` validation, exact-match revocation + persistence, CSP + delegated UI click handlers, Waggle concurrency fix, SQLite batch transactions + HNSW/SQLite sync) — result: 29/29 Rust tests, 6/6 TS tests, release `hive-bench`, and `pnpm hive demo` passing; landing PR #5 via `pr-automerge`.

### Phase D: Karpathy `/auto-improve` Loop — pending
- [ ] D1: Build & freeze external train/held-out/canary objective harness (`scorecard.py init` + `freeze`).
- [ ] D2: Run disciplined worktree improvement rounds (diagnose → propose → score → judge veto → accept/reject → `.autoimprove/report.md`).
- [ ] D3: Land verified champion improvements via PR (`pr-automerge`).

### Phase E: Live Deployment & App Integrations — pending
- [ ] E1: Run persistent local `hived` daemon (`bills-mac` localhost + Tailscale) and live 3-node Docker Compose mesh; verify live Ollama Nurse-Bee consolidation.
- [ ] E2: Connect HIVE MIND MCP server to Claude Code (`claude mcp`) and Grok (`grok mcp`) + prepare Claude Desktop/Cursor configs; verify live MCP tool calls.
- [ ] E3: Visually verify `http://127.0.0.1:7701/ui` force-directed swarm graph via `browser` subagent.

### Phase F: Supervised ChatGPT 6.3 Astra High UAT & Final Goal Audit — pending
- [ ] F1: Run supervised end-user UAT session with `gpt-6.3-astra` (High) staying practical and out of the weeds.
- [ ] F2: Triage & fix all real bugs discovered by Astra High via PR (`pr-automerge`), then re-verify with Astra High to 100% PASS.
- [ ] F3: Fresh `/goal` final audit of all v1.0 criteria + update `GOAL.md`, `WORKFLOW.md`, and `walkthrough.md`.

## Verified Findings
- **PR #4 (`3508e01`)**: Phase 3 core, HNSW (`p50=0.40ms`, `p95=1.18ms` at 15k engrams), Ollama consolidator, gossip, Docker mesh, and Canvas Swarm Graph merged green on `main`.
- **PR #5 (Security Hardening)**: All 25 adversarial audit findings (5 Critical, 10 High, 8 Medium, 2 Low) fixed and verified with 29/29 Rust tests, 6/6 TS tests, release `hive-bench` (`p95=1.99ms` at 15k engrams, 0/2400 privacy leaks), and live 2-node cryptographic Ed25519 quorum `pnpm hive demo`.

## Rejected / Unverified
- (Populated if any finding fails verification)

## Blockers
- Remote SSH to `bills-macbook-pro` (`100.78.155.121`) and `dh2300` (`100.124.33.127`) requires user SSH key authorization; mitigated locally via live 3-node Docker Compose mesh + Tailscale-bound daemon + `scripts/install-node.sh`.
