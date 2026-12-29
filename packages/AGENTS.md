# `packages/` — TypeScript SDK, Forager, MCP & CLI Contract

## Purpose
Owns the pnpm TypeScript workspace packages connecting AI agents, operator shells, and web-research swarms to a sovereign `hived` node over REST and stdio MCP JSON-RPC.

## Ownership
- `packages/hive-sdk/` (`@hive-mind/sdk`) — Typed Zod-validated `HiveClient`, `HiveHttpError`, and shared request/response schemas for all core, commercial, enterprise, and Cortex routes (`turboRecall`, `graphSnapshot`, `graphLayout`, `vaultSync`, `vaultCanvas`, `importVaultCanvas`, `vaultBases`, `inboxList`, `inboxDecide`, `serendipity`, `discoverSerendipity`, `bloodStatus`).
- `packages/hive-forager/` (`@hive-mind/forager`) — Bounded concurrent Research Forager Bee swarm (`LiveHttpFetcher` with pinned-IP SSRF protection, `MockWebNetwork`, pluggable `SearchProvider`s, Waggle Dance recruitment, Guard-Bee quarantine admission).
- `packages/hive-mcp/` (`@hive-mind/mcp`) — Native `stdio` JSON-RPC 2.0 MCP server exposing `32` tools (`22` legacy + `10` Cortex) and `5` resources (`hive://status`, `hive://memory.md`, `hive://egress-audit`, `hive://graph`, `hive://inbox`).
- `packages/hive-cli/` (`@hive-mind/cli`) — `hive` CLI exposing `init`, `tour`, `demo`, `status`, `consent`, `egress`, `backup`, `ingest`, `recall`, `hard-switch`, `forage`, `inspect`, `contradictions`, `provenance`, `revoke-source`, `roi`, `migrate`, `enterprise`, plus Cortex commands (`turbo-recall`, `graph`, `vault`, `inbox`, `serendipity`, `blood`).

## Local Contracts
- **Zero query-string credentials:** Send `HIVE_API_TOKEN` exclusively as `Authorization: Bearer <token>` and `HIVE_TENANT_ID` as `x-hive-tenant-id`. Never put tokens in URL query strings.
- **Privacy defaults:** `include_peers` defaults to `false` across SDK/MCP/CLI (`recall` and `turboRecall`); `vaultSync` defaults `default_privacy_tier` to `"local_only"`.
- **Fail-closed parsing:** Validate HTTP responses with Zod in `hive-sdk`, propagate HTTP status via `HiveHttpError`, and reject unknown CLI flags in `parseCliArgs`.
- **Backward compatibility:** Preserve all `22` legacy MCP tools, `3` legacy MCP resources, and all existing CLI subcommands intact.
- **Branding:** Strictly HIVE MIND Cortex naming; zero `MapMe`/`mapme` strings in tool schemas, descriptions, CLI help, or exported types.
- **SSRF defense:** `packages/hive-forager` outbound fetches must retain pinned-IP single-lookup request enforcement.

## Work Guidance
- Export new SDK schemas/types from `packages/hive-sdk/src/types.ts` (re-exported via `src/index.ts`) and keep `pnpm -r build` clean before testing downstream packages.
- Add mock-HTTP unit tests for new routes/tools so CI and local checks work cleanly alongside live `hived` integration tests.
- Keep `packages/hive-mcp/src/server.test.ts` tool/resource count assertions synchronized with `MCP_TOOLS` and `MCP_RESOURCES`.

## Verification
```bash
pnpm install --frozen-lockfile
pnpm -r build
pnpm --filter @hive-mind/sdk exec vitest run src/cortex.test.ts
pnpm --filter @hive-mind/mcp exec vitest run src/cortex.test.ts
pnpm --filter @hive-mind/cli exec vitest run src/index.test.ts
pnpm -r test
```

## Child DOX Index
- None (packages are coordinated directly by `packages/AGENTS.md`).
- Parent retains: repository-wide invariants, Rust daemon contracts, and release verification.
