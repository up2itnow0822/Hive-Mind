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

### Phase D: Karpathy `/auto-improve` Loop — done
- [x] D1: Built & froze external 27-scenario train/held-out/canary objective harness (`autoimprove_eval.py`, `scorecard.py init` + `freeze` SHA-256 verified, deterministic composite `0.6*NDCG@5 + 0.4*MRR`, 20 background distractors per scenario + hard guards).
- [x] D2: Ran disciplined worktree improvement rounds:
  - Baseline: `train=0.9043`, `held_out=0.9312`, `canaries=1.0000`, cold-start FL gap `0.2776`, 15k HNSW `p95=1.99ms`.
  - Round 1 (`r1_subtoken_stem_embed`): **REJECTED** (`held_out=0.9395`, delta `+0.0083 < 0.015` band, `cargo_test_ok=False` due to sigmoid saturation); diff archived in `.autoimprove/archive/rejected/`.
  - Round 2 (`r2_subtoken_calibrated_causal_policy`): **ACCEPTED** (`train=0.9982`, `held_out=0.9982`, delta `+0.0670` = 4.5x noise band, `canaries=1.0000`, MRR `1.0000` across all 27 tasks, cold-start FL bid gap improved `+59%` from `0.2776 -> 0.4415`, 15k HNSW `p95=1.83ms`, 30/30 Rust tests passing, 0 privacy leaks). Reached metric ceiling (`0.9982 / 1.0000`, remaining headroom `0.0018 < 0.015`).
- [x] D3: Generated `.autoimprove/report.md` and opened PR #6 via `pr-automerge`.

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
- **PR #5 (`46c45f2`)**: All 25 adversarial audit findings (5 Critical, 10 High, 8 Medium, 2 Low) fixed and verified with 29/29 Rust tests, 6/6 TS tests, release `hive-bench` (`p95=1.99ms` at 15k engrams, 0/2400 privacy leaks), and live 2-node cryptographic Ed25519 quorum `pnpm hive demo`.
- **PR #6 (`/auto-improve`)**: Held-out Recall NDCG@5/MRR composite improved `0.9312 -> 0.9982` (`+0.0670`, MRR `1.0000` on 27/27 scenarios), cold-start FL bid separation jumped `0.2776 -> 0.4415`, and 15k HNSW latency improved `1.99ms -> 1.83ms` with 30/30 Rust tests and 0 privacy leaks.

## Rejected / Unverified
- (Populated if any finding fails verification)

## Blockers
- Remote SSH to `bills-macbook-pro` (`100.78.155.121`) and `dh2300` (`100.124.33.127`) requires user SSH key authorization; mitigated locally via live 3-node Docker Compose mesh + Tailscale-bound daemon + `scripts/install-node.sh`.
