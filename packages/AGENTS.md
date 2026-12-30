# `packages/` — TypeScript SDK, Forager, MCP & CLI Contract

## Purpose
Owns the pnpm TypeScript workspace packages connecting AI agents, operator shells, and web-research swarms to a sovereign `hived` node over REST and stdio MCP JSON-RPC.

## Ownership
- `packages/hive-sdk/` (`@hive-mind/sdk`) — Typed Zod-validated `HiveClient`, `HiveHttpError`, modular `cortex-types.ts`, `cortex.ts`, `sota-types.ts`, `sota.ts`, and Vercel AI SDK adapter `ai-sdk.ts` (`createHiveMemoryTools`, `prepareHiveSystemContext`) covering all core, commercial, enterprise, Cortex, Self-Improve, and Phase 2 SOTA routes.
- `packages/hive-forager/` (`@hive-mind/forager`) — Bounded concurrent Research Forager Bee swarm (`LiveHttpFetcher` with pinned-IP SSRF protection, `MockWebNetwork`, pluggable `SearchProvider`s, Waggle Dance recruitment, Guard-Bee quarantine admission).
- `packages/hive-mcp/` (`@hive-mind/mcp`) — Native `stdio` JSON-RPC 2.0 MCP server (`server.ts` + `cortex.ts` + `sota.ts`) exposing `47` tools (`22` legacy + `12` Cortex/Self-Improve + `13` Phase 2 SOTA) and `7` resources (`hive://status`, `hive://memory.md`, `hive://egress-audit`, `hive://graph`, `hive://inbox`, `hive://core-memory`, `hive://preflight`).
- `packages/hive-cli/` (`@hive-mind/cli`) — `hive` CLI (`index.ts` + `cortex.ts` + `sota.ts`) exposing all legacy commands plus `turbo-recall`, `graph`, `vault`, `inbox`, `serendipity`, `blood`, `self-improve`, `ingest-conversation`, `core-memory`, `context-pack`, and `preflight`.
- `packages/hive-py/` (`hive-mind-py`) — Typed Python `>=3.10` / Pydantic v2 SDK (`HiveClient`, `AsyncHiveClient`, WebSocket/SSE `streaming.py`) and zero-heavy-dep adapters for LangGraph, CrewAI, and OpenAI Agents SDK (`src/hive_mind/adapters/`).

## Local Contracts
- **Zero query-string credentials:** Send `HIVE_API_TOKEN` exclusively as `Authorization: Bearer <token>` and `HIVE_TENANT_ID` as `x-hive-tenant-id`. Never put tokens in URL query strings.
- **Privacy defaults:** `include_peers` defaults to `false` across SDK/MCP/CLI (`recall` and `turboRecall`); `vaultSync` defaults `default_privacy_tier` to `"local_only"`.
- **Fail-closed parsing:** Validate HTTP responses with Zod in `hive-sdk`, propagate HTTP status via `HiveHttpError`, and reject unknown CLI flags in `parseCliArgs`.
- **Backward compatibility:** Preserve all `22` legacy MCP tools, `3` legacy MCP resources, and all existing CLI subcommands intact (`47` tools, `7` resources total).
- **Branding:** Strictly HIVE MIND Cortex naming; zero `MapMe`/`mapme` strings in tool schemas, descriptions, CLI help, or exported types.
- **SSRF defense:** `packages/hive-forager` outbound fetches must retain pinned-IP single-lookup request enforcement.

## Work Guidance
- Export new SDK schemas/types from `packages/hive-sdk/src/types.ts` (re-exported via `src/index.ts`) and keep `pnpm -r build` clean before testing downstream packages.
- Add mock-HTTP unit tests for new routes/tools so CI and local checks work cleanly alongside live `hived` integration tests.
- Keep `packages/hive-mcp/src/server.test.ts` tool/resource count assertions synchronized with `MCP_TOOLS` and `MCP_RESOURCES`.

## Verification
```bash
./node_modules/.bin/tsc -p packages/hive-sdk/tsconfig.json
./node_modules/.bin/tsc -p packages/hive-forager/tsconfig.json
./node_modules/.bin/tsc -p packages/hive-mcp/tsconfig.json
./node_modules/.bin/tsc -p packages/hive-cli/tsconfig.json
for pkg in hive-sdk hive-forager hive-cli hive-mcp; do (cd "packages/$pkg" && ../../node_modules/.bin/vitest run) || exit 1; done
python3 -B -m pytest packages/hive-py/tests -v
```

## Child DOX Index
- None (packages are coordinated directly by `packages/AGENTS.md`).
- Parent retains: repository-wide invariants, Rust daemon contracts, and release verification.
