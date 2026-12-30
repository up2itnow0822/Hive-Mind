# `docs/reverse-engineering/` — Reverse-Engineering Dossiers & Frozen Contracts

## Purpose
Owns the REA-backed reverse-engineering dossiers, compact evidence summary, Anvil audit guide, and frozen cross-agent integration contracts for the `feat/hive-cortex-rust-blood` architecture.

## Ownership
- `docs/reverse-engineering/integration-architecture.md` — Frozen HTTP/WS/SQLite/Rust/Blood/SDK/MCP/CLI/UI contracts, RBAC `route_required_permission()` table, branding rules, and Wave 2 ownership map.
- `docs/reverse-engineering/mapme-dossier.md` — REA evidence dossier covering hybrid scoring, vault conventions, review inbox, serendipity bridges, and credential scanning.
- `docs/reverse-engineering/obsidian-force-graph-dossier.md` — REA evidence dossier covering JSON Canvas 1.0, Obsidian Bases (`.base`), `d3-force` Barnes-Hut math, and `force-graph` Canvas rendering architecture.
- `docs/reverse-engineering/rea-evidence-summary.json` — Compact digest/count/ID manifest referencing raw REA dumps kept outside Git.
- `docs/reverse-engineering/sota-phase-contracts.md` — Frozen Phase 1–3 contracts (Blood C-ABI staticlib FFI, bi-temporal KG, conversation extraction, Core Memory/Context Compiler, Preflight, PSI/RSI archive/restore, SQLite `v2.2.0_sota`).
- `docs/reverse-engineering/preflight-evaluation.md` — Evidence-backed evaluation and Rust + Blood integration blueprint comparing Preflight against Hive Mind Cortex.
- `docs/reverse-engineering/anvil-audit-guide.md` — Runnable Anvil quality, security, and UAT audit commands.

## Local Contracts
- **Evidence hygiene:** Distinguish observations, derivations, inferences, and unknowns. Never commit multi-megabyte raw REA dumps into Git.
- **Branding boundary:** Analytical references to external studied targets stay inside this dossier directory; user-facing HIVE MIND Cortex code, UI, API payloads, MCP tools, CLI flags, and exported vault files use HIVE MIND branding only.
- **Contract authority:** Treat `integration-architecture.md` as the frozen contract shared by `crates/`, `blood/`, `packages/`, and UI. Update it deliberately when any wire schema, route path, or RBAC permission changes.

## Work Guidance
- Record exact REA Evidence IDs and tool limitations alongside derived architectural decisions.
- Never invoke Ethereum Foundry's `anvil` binary; follow the explicit absolute path documented in `anvil-audit-guide.md`.

## Verification
- Confirm all routes in `integration-architecture.md` match `crates/hive-node/src/api.rs`, `crates/hive-node/src/enterprise_api.rs`, and `packages/hive-sdk/src/client.ts`.
- Confirm `rea-evidence-summary.json` stays compact and valid JSON (`python3 -m json.tool docs/reverse-engineering/rea-evidence-summary.json > /dev/null`).

## Child DOX Index
- None.
- Parent retains: repository-wide invariants, DOX hierarchy, and release policies.
