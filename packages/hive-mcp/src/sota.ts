import {
  ConversationExtractorMode,
  ConversationTurn,
  HiveClient,
  PrivacyTier,
} from "@hive-mind/sdk";

export const SOTA_MCP_TOOLS = [
  {
    name: "hive_ingest_conversation",
    description:
      "Extract atomic facts, entities, temporal transitions, and [[wikilinks]] from multi-turn conversation transcripts and reconcile via ADD/UPDATE/SUPERSEDE/NOOP (local_only by default).",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string" },
        tenant_id: { type: "string" },
        turns: {
          type: "array",
          items: {
            type: "object",
            properties: {
              role: { type: "string", enum: ["user", "assistant", "system", "tool"] },
              content: { type: "string" },
              timestamp: { type: "integer" },
            },
            required: ["role", "content"],
          },
        },
        extractor: { type: "string", enum: ["deterministic", "ollama", "auto"] },
        privacy_tier: { type: "string", enum: ["local_only", "abstract_only", "federated_skill"] },
        dry_run: { type: "boolean" },
      },
      required: ["session_id", "turns"],
    },
  },
  {
    name: "hive_core_memory_list",
    description: "List all tenant-scoped mutable Core Memory Blocks (persona, user_profile, active_project, operating_rules, scratchpad).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "hive_core_memory_get",
    description: "Read a single versioned Core Memory Block by name.",
    inputSchema: {
      type: "object",
      properties: { block: { type: "string" } },
      required: ["block"],
    },
  },
  {
    name: "hive_core_memory_put",
    description: "Update a Core Memory Block with optimistic concurrency (expected_version) and credential rejection.",
    inputSchema: {
      type: "object",
      properties: {
        block: { type: "string" },
        content: { type: "string" },
        max_chars: { type: "integer", minimum: 1 },
        reason: { type: "string" },
        expected_version: { type: "integer", minimum: 0 },
      },
      required: ["block", "content"],
    },
  },
  {
    name: "hive_core_memory_history",
    description: "Fetch descending version history snapshots for a Core Memory Block.",
    inputSchema: {
      type: "object",
      properties: { block: { type: "string" } },
      required: ["block"],
    },
  },
  {
    name: "hive_context_pack",
    description: "Compile a token-budgeted prompt context packing Preflight block, Core Memory Blocks, and deduplicated Turbo Recall engrams.",
    inputSchema: {
      type: "object",
      properties: {
        query_text: { type: "string" },
        session_id: { type: "string" },
        token_budget: { type: "integer", minimum: 1 },
        include_core_blocks: { type: "array", items: { type: "string" } },
        include_preflight: { type: "boolean" },
        include_recent_turns: { type: "integer", minimum: 0 },
        as_of: { type: "integer" },
        top_k: { type: "integer", minimum: 1, maximum: 100 },
      },
      required: ["query_text"],
    },
  },
  {
    name: "hive_preflight_route",
    description: "Route a user message through native Rust + Blood Preflight inventory & governing rules to build a <hive-preflight> context block.",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string" },
        message: { type: "string" },
        budget: { type: "integer", minimum: 1 },
      },
      required: ["session_id", "message"],
    },
  },
  {
    name: "hive_preflight_check",
    description: "Run the hardened PF-1..PF-10 Preflight safety/reuse/approval gate before executing a tool call (fail-closed on critical rules).",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string" },
        tool_name: { type: "string" },
        arguments: { type: "object" },
        user_message: { type: "string" },
        prior_calls: { type: "array" },
        explicit_go_token: { type: "string" },
        cost_cap_usd: { type: "number", exclusiveMinimum: 0 },
      },
      required: ["session_id", "tool_name"],
    },
  },
  {
    name: "hive_preflight_record",
    description: "Record a newly created account/asset/tool outcome into the tenant Preflight inventory (accepting key_ref vault pointers only, never raw secrets).",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string" },
        tool_name: { type: "string" },
        arguments: { type: "object" },
        tool_response: {},
        kind: { type: "string" },
        name: { type: "string" },
        service: { type: "string" },
        desc: { type: "string" },
        key_ref: { type: "string" },
      },
      required: ["session_id", "tool_name", "kind", "name", "service"],
    },
  },
  {
    name: "hive_preflight_inventory_get",
    description: "Fetch the tenant-scoped Preflight assets and governing rules inventory.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "hive_preflight_inventory_put",
    description: "Atomically upsert/import tenant Preflight assets and rules (JSON arrays or YAML; regexes and secrets validated before commit).",
    inputSchema: {
      type: "object",
      properties: {
        assets: { type: "array", items: { type: "object" } },
        rules: { type: "array", items: { type: "object" } },
        yaml: { type: "string" },
      },
    },
  },
  {
    name: "hive_self_improve_archive",
    description: "List non-destructive PSI/RSI undo archive snapshots created during quality_gated_adoption.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "hive_self_improve_restore",
    description: "Non-destructively restore a previously archived PSI/RSI snapshot by ID with audit logging.",
    inputSchema: {
      type: "object",
      properties: { id: { type: "string" } },
      required: ["id"],
    },
  },
] as const;

export const SOTA_MCP_RESOURCES = [
  {
    uri: "hive://core-memory",
    name: "Core Memory Blocks",
    description: "Tenant-scoped mutable Core Memory Blocks (persona, user_profile, active_project, operating_rules, scratchpad).",
    mimeType: "application/json",
  },
  {
    uri: "hive://preflight",
    name: "Preflight Inventory",
    description: "Tenant-scoped Preflight assets and governing rules inventory.",
    mimeType: "application/json",
  },
] as const;

export async function readSotaResource(
  client: HiveClient,
  uri: string
): Promise<{ contents: Array<{ uri: string; mimeType: string; text: string }> } | null> {
  if (uri === "hive://core-memory") {
    const blocks = await client.coreMemoryList();
    return { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(blocks, null, 2) }] };
  }
  if (uri === "hive://preflight") {
    const inv = await client.preflightInventoryGet();
    return { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(inv, null, 2) }] };
  }
  return null;
}

export async function dispatchSotaTool(
  client: HiveClient,
  name: string,
  args: Record<string, unknown>
): Promise<{ handled: true; data: unknown } | { handled: false }> {
  switch (name) {
    case "hive_ingest_conversation":
      return {
        handled: true,
        data: await client.ingestConversation({
          session_id: String(args.session_id ?? ""),
          tenant_id: typeof args.tenant_id === "string" ? args.tenant_id : undefined,
          turns: (Array.isArray(args.turns) ? args.turns : []) as ConversationTurn[],
          extractor: (args.extractor as ConversationExtractorMode | undefined) ?? "auto",
          privacy_tier: (args.privacy_tier as PrivacyTier | undefined) ?? "local_only",
          dry_run: typeof args.dry_run === "boolean" ? args.dry_run : undefined,
        }),
      };
    case "hive_core_memory_list":
      return { handled: true, data: await client.coreMemoryList() };
    case "hive_core_memory_get":
      return { handled: true, data: await client.coreMemoryGet(String(args.block ?? "")) };
    case "hive_core_memory_put":
      return {
        handled: true,
        data: await client.coreMemoryPut(String(args.block ?? ""), {
          content: String(args.content ?? ""),
          max_chars: typeof args.max_chars === "number" ? Math.round(args.max_chars) : undefined,
          reason: typeof args.reason === "string" ? args.reason : undefined,
          expected_version:
            typeof args.expected_version === "number" ? Math.round(args.expected_version) : undefined,
        }),
      };
    case "hive_core_memory_history":
      return { handled: true, data: await client.coreMemoryHistory(String(args.block ?? "")) };
    case "hive_context_pack":
      return {
        handled: true,
        data: await client.contextPack({
          query_text: String(args.query_text ?? ""),
          session_id: typeof args.session_id === "string" ? args.session_id : undefined,
          token_budget: typeof args.token_budget === "number" ? Math.round(args.token_budget) : 4000,
          include_core_blocks: Array.isArray(args.include_core_blocks)
            ? args.include_core_blocks.map(String)
            : undefined,
          include_preflight:
            typeof args.include_preflight === "boolean" ? args.include_preflight : true,
          include_recent_turns:
            typeof args.include_recent_turns === "number"
              ? Math.round(args.include_recent_turns)
              : undefined,
          as_of: typeof args.as_of === "number" ? Math.trunc(args.as_of) : undefined,
          top_k: typeof args.top_k === "number" ? Math.round(args.top_k) : undefined,
        }),
      };
    case "hive_preflight_route":
      return {
        handled: true,
        data: await client.preflightRoute({
          session_id: String(args.session_id ?? ""),
          message: String(args.message ?? ""),
          budget: typeof args.budget === "number" ? Math.round(args.budget) : undefined,
        }),
      };
    case "hive_preflight_check":
      return {
        handled: true,
        data: await client.preflightCheck({
          session_id: String(args.session_id ?? ""),
          tool_name: String(args.tool_name ?? ""),
          arguments:
            args.arguments && typeof args.arguments === "object" && !Array.isArray(args.arguments)
              ? (args.arguments as Record<string, unknown>)
              : {},
          user_message: typeof args.user_message === "string" ? args.user_message : undefined,
          prior_calls: Array.isArray(args.prior_calls) ? args.prior_calls : undefined,
          explicit_go_token:
            typeof args.explicit_go_token === "string" ? args.explicit_go_token : undefined,
          cost_cap_usd: typeof args.cost_cap_usd === "number" ? args.cost_cap_usd : undefined,
        }),
      };
    case "hive_preflight_record":
      return {
        handled: true,
        data: await client.preflightRecord({
          session_id: String(args.session_id ?? ""),
          tool_name: String(args.tool_name ?? ""),
          arguments:
            args.arguments && typeof args.arguments === "object" && !Array.isArray(args.arguments)
              ? (args.arguments as Record<string, unknown>)
              : {},
          tool_response: args.tool_response ?? {},
          kind: String(args.kind ?? ""),
          name: String(args.name ?? ""),
          service: String(args.service ?? ""),
          desc: typeof args.desc === "string" ? args.desc : "",
          key_ref: typeof args.key_ref === "string" ? args.key_ref : "",
        }),
      };
    case "hive_preflight_inventory_get":
      return { handled: true, data: await client.preflightInventoryGet() };
    case "hive_preflight_inventory_put":
      return {
        handled: true,
        data: await client.preflightInventoryPut({
          assets: Array.isArray(args.assets) ? (args.assets as Array<Record<string, unknown>>) : undefined,
          rules: Array.isArray(args.rules) ? (args.rules as Array<Record<string, unknown>>) : undefined,
          yaml: typeof args.yaml === "string" ? args.yaml : undefined,
        }),
      };
    case "hive_self_improve_archive":
      return { handled: true, data: await client.selfImproveArchive() };
    case "hive_self_improve_restore":
      return { handled: true, data: await client.selfImproveRestore(String(args.id ?? "")) };
    default:
      return { handled: false };
  }
}
