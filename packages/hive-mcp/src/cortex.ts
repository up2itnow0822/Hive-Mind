import {
  CanvasGroupBy,
  HiveClient,
  InboxAction,
  InboxCategory,
  InboxStatus,
  JsonCanvas,
  MemoryTier,
  PrivacyTier,
  RecallFusionMode,
  SerendipityMode,
  VaultBasesPreset,
  VaultSyncDirection,
} from "@hive-mind/sdk";

export const CORTEX_MCP_TOOLS = [
  {
    name: "hive_turbo_recall",
    description:
      "Execute hybrid Cortex Turbo Recall (BM25+ + HNSW/Int8 Vector + Multi-Hop PPR + RRF or linear fusion + MemRL Q-utility) with optional Blood acceleration and auditable signal breakdowns. Strictly local-only by default (include_peers=false).",
    inputSchema: {
      type: "object",
      properties: {
        query_text: { type: "string" },
        top_k: { type: "integer", minimum: 1, maximum: 100 },
        session_id: { type: "string" },
        tags: { type: "array", items: { type: "string" } },
        as_of: { type: "integer", description: "Optional Unix epoch seconds for bi-temporal recall." },
        include_peers: { type: "boolean", description: "Defaults to false (local-only)." },
        fusion: { type: "string", enum: ["rrf", "linear"] },
        rrf_k: { type: "integer", minimum: 1, maximum: 1000 },
        ppr_damping: { type: "number", minimum: 0, maximum: 1 },
        ppr_iterations: { type: "integer", minimum: 1, maximum: 100 },
        min_score: { type: "number", minimum: 0 },
        prefer_blood: { type: "boolean" },
        weights: {
          type: "object",
          properties: {
            vector: { type: "number", minimum: 0 },
            bm25: { type: "number", minimum: 0 },
            graph_ppr: { type: "number", minimum: 0 },
            recency: { type: "number", minimum: 0 },
            q_utility: { type: "number", minimum: 0 },
          },
        },
      },
      required: ["query_text"],
    },
  },
  {
    name: "hive_graph_snapshot",
    description:
      "Return the tenant-scoped Cortex Graph projection (nodes, typed edges, clusters, tier status, deterministic radii, and optional layout coordinates).",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 10000 },
        offset: { type: "integer", minimum: 0 },
        tier: { type: "string", enum: ["archived", "temp", "short", "medium", "long", "perm"] },
        tag: { type: "string" },
        as_of: { type: "integer" },
        include_quarantined: { type: "boolean" },
        include_layout: { type: "boolean" },
      },
    },
  },
  {
    name: "hive_graph_layout",
    description:
      "Compute Barnes-Hut O(N log N) force-directed graph layout via the Blood accelerator (with deterministic Rust fallback).",
    inputSchema: {
      type: "object",
      properties: {
        node_ids: { type: "array", items: { type: "string" } },
        iterations: { type: "integer", minimum: 1, maximum: 500 },
        theta: { type: "number", minimum: 0.1, maximum: 2.0 },
        charge_strength: { type: "number" },
        link_distance: { type: "number", minimum: 0.1 },
        link_strength: { type: "number", minimum: 0, maximum: 2 },
        velocity_decay: { type: "number", minimum: 0, maximum: 1 },
        alpha_decay: { type: "number", minimum: 0, maximum: 1 },
        alpha_min: { type: "number", minimum: 0, maximum: 1 },
        center_strength: { type: "number", minimum: 0, maximum: 1 },
        collide_radius_padding: { type: "number", minimum: 0 },
        seed: { type: "integer" },
        pinned: { type: "object" },
        prefer_blood: { type: "boolean" },
      },
    },
  },
  {
    name: "hive_vault_sync",
    description:
      "Run bidirectional Obsidian-compatible Markdown vault synchronization with flat YAML frontmatter, [[wikilinks]], credential redaction, and --import-dir confinement.",
    inputSchema: {
      type: "object",
      properties: {
        vault_path: { type: "string" },
        direction: { type: "string", enum: ["export", "import", "bidirectional"] },
        tenant_id: { type: "string" },
        dry_run: { type: "boolean" },
        emit_canvas: { type: "boolean" },
        emit_bases: { type: "boolean" },
        mirror_typed_edges_as_wikilinks: { type: "boolean" },
        default_privacy_tier: { type: "string", enum: ["local_only", "abstract_only", "federated_skill"] },
        preserve_foreign_frontmatter: { type: "boolean" },
      },
      required: ["vault_path"],
    },
  },
  {
    name: "hive_vault_canvas",
    description:
      "Export or import Obsidian JSON Canvas 1.0 (.canvas) boards with strict schema validation and LocalOnly default for imported text nodes.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["export", "import"] },
        group_by: { type: "string", enum: ["tier", "cluster", "tag", "none"] },
        limit: { type: "integer", minimum: 1, maximum: 2000 },
        include_edges: { type: "boolean" },
        format: { type: "string", enum: ["envelope", "json"] },
        canvas: { type: "object", description: "Required when action='import'." },
        tenant_id: { type: "string" },
        import_text_nodes: { type: "boolean" },
        import_edges: { type: "boolean" },
      },
    },
  },
  {
    name: "hive_vault_bases",
    description:
      "Generate valid Obsidian Bases (.base) YAML specifications for table, tier kanban, review queue, and high-Q anchor views.",
    inputSchema: {
      type: "object",
      properties: {
        preset: { type: "string", enum: ["all", "memory_table", "tier_kanban", "review_queue", "high_q"] },
        format: { type: "string", enum: ["envelope", "yaml"] },
      },
    },
  },
  {
    name: "hive_inbox_list",
    description:
      "List tenant-scoped Cortex Review Inbox items awaiting owner confirmation (discoveries, provisional memories, proposed links, contradictions).",
    inputSchema: {
      type: "object",
      properties: {
        category: { type: "string", enum: ["all", "discovery", "memory", "link", "contradiction"] },
        status: { type: "string", enum: ["pending", "accepted", "rejected", "snoozed", "all"] },
        offset: { type: "integer", minimum: 0 },
        limit: { type: "integer", minimum: 1, maximum: 100 },
      },
    },
  },
  {
    name: "hive_inbox_decide",
    description:
      "Apply an explicit owner decision (approve, promote, reject, dismiss, snooze, save) to a Review Inbox item with evidence SHA-256 drift check and audit logging.",
    inputSchema: {
      type: "object",
      properties: {
        item_id: { type: "string" },
        action: { type: "string", enum: ["approve", "promote", "reject", "dismiss", "snooze", "save"] },
        reason: { type: "string" },
        snooze_seconds: { type: "integer", minimum: 60, maximum: 2592000 },
        target_tier: { type: "string", enum: ["archived", "temp", "short", "medium", "long", "perm"] },
      },
      required: ["item_id", "action"],
    },
  },
  {
    name: "hive_serendipity",
    description:
      "List or discover deterministic, credential-free cross-cluster Serendipity Bridges connecting weakly linked memory clusters.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["list", "discover"] },
        mode: { type: "string", enum: ["all", "resurface", "unblock", "bridge"] },
        limit: { type: "integer", minimum: 1, maximum: 24 },
        min_score: { type: "number", minimum: 0, maximum: 1 },
        anchor_ids: { type: "array", items: { type: "string" }, maxItems: 4 },
        min_bridge_distance: { type: "integer", minimum: 1 },
        enqueue_to_inbox: { type: "boolean" },
        tenant_id: { type: "string" },
      },
    },
  },
  {
    name: "hive_blood_status",
    description:
      "Inspect the live runtime status, binary identity, capabilities, fallback state, and RPC latency telemetry of the Blood numerical/graph accelerator.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "hive_self_improve_status",
    description:
      "Inspect the PSI-first + governed L1–L2 RSI engine status, GO-required gates, pending sandbox proposals, reuse escalation candidates, and undo-archive count.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "hive_self_improve_cycle",
    description:
      "Run a sandboxed PSI-first (4-phase) + governed L1–L2 RSI self-improvement cycle with fail-closed GO/cost-cap blocking for gated actions (weight_rewrite, aide_squared, live_production, wallet, credentials).",
    inputSchema: {
      type: "object",
      properties: {
        run_psi: { type: "boolean" },
        run_rsi: { type: "boolean" },
        rsi_level: { type: "integer", enum: [1, 2, 3] },
        sandbox: { type: "boolean" },
        action_kind: { type: "string" },
        explicit_go: { type: "boolean" },
        cost_cap_usd: { type: "number", exclusiveMinimum: 0 },
        observed_tasks: { type: "array", items: { type: "string" } },
        note: { type: "string" },
      },
    },
  },
] as const;

export const CORTEX_MCP_RESOURCES = [
  {
    uri: "hive://graph",
    name: "Cortex Graph Snapshot",
    description:
      "Tenant-scoped Cortex Graph projection of up to 200 active nodes, typed edges, and cluster metadata.",
    mimeType: "application/json",
  },
  {
    uri: "hive://inbox",
    name: "Cortex Review Inbox",
    description:
      "Pending Review Inbox items awaiting owner confirmation (discoveries, provisional memories, proposed links, contradictions).",
    mimeType: "application/json",
  },
] as const;

function numOpt(v: unknown, round = false): number | undefined {
  if (typeof v !== "number" || !Number.isFinite(v)) return undefined;
  return round ? Math.round(v) : v;
}

function boolOpt(v: unknown): boolean | undefined {
  return typeof v === "boolean" ? v : undefined;
}

function strOpt(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

function strArrOpt(v: unknown): string[] | undefined {
  return Array.isArray(v) ? v.map(String) : undefined;
}

function objOpt<T>(v: unknown): T | undefined {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as T) : undefined;
}

export async function readCortexResource(
  client: HiveClient,
  uri: string
): Promise<{ contents: Array<{ uri: string; mimeType: string; text: string }> } | null> {
  if (uri === "hive://graph") {
    const graph = await client.graphSnapshot({ limit: 200, include_layout: false });
    return { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(graph, null, 2) }] };
  }
  if (uri === "hive://inbox") {
    const inbox = await client.inboxList({ status: "pending", limit: 30 });
    return { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(inbox, null, 2) }] };
  }
  return null;
}

export async function dispatchCortexTool(
  client: HiveClient,
  name: string,
  args: Record<string, unknown>
): Promise<{ handled: true; data: unknown } | { handled: false }> {
  switch (name) {
    case "hive_turbo_recall": {
      const topK = numOpt(args.top_k, true);
      return {
        handled: true,
        data: await client.turboRecall({
          query_text: String(args.query_text ?? ""),
          top_k: topK !== undefined ? Math.min(100, Math.max(1, topK)) : undefined,
          session_id: strOpt(args.session_id) ?? "mcp-session",
          tags: strArrOpt(args.tags),
          as_of: typeof args.as_of === "number" ? Math.trunc(args.as_of) : undefined,
          include_peers: boolOpt(args.include_peers) ?? false,
          fusion: args.fusion as RecallFusionMode | undefined,
          rrf_k: numOpt(args.rrf_k, true),
          ppr_damping: numOpt(args.ppr_damping),
          ppr_iterations: numOpt(args.ppr_iterations, true),
          min_score: numOpt(args.min_score),
          prefer_blood: boolOpt(args.prefer_blood),
          weights: objOpt<Record<string, number>>(args.weights),
        }),
      };
    }
    case "hive_graph_snapshot":
      return {
        handled: true,
        data: await client.graphSnapshot({
          limit: numOpt(args.limit, true),
          offset: numOpt(args.offset, true),
          tier: args.tier as MemoryTier | undefined,
          tag: strOpt(args.tag),
          as_of: typeof args.as_of === "number" ? Math.trunc(args.as_of) : undefined,
          include_quarantined: boolOpt(args.include_quarantined),
          include_layout: boolOpt(args.include_layout),
        }),
      };
    case "hive_graph_layout":
      return {
        handled: true,
        data: await client.graphLayout({
          node_ids: strArrOpt(args.node_ids),
          iterations: numOpt(args.iterations, true),
          theta: numOpt(args.theta),
          charge_strength: numOpt(args.charge_strength),
          link_distance: numOpt(args.link_distance),
          link_strength: numOpt(args.link_strength),
          velocity_decay: numOpt(args.velocity_decay),
          alpha_decay: numOpt(args.alpha_decay),
          alpha_min: numOpt(args.alpha_min),
          center_strength: numOpt(args.center_strength),
          collide_radius_padding: numOpt(args.collide_radius_padding),
          seed: typeof args.seed === "number" ? Math.trunc(args.seed) : undefined,
          pinned: objOpt<Record<string, { x: number; y: number }>>(args.pinned),
          prefer_blood: boolOpt(args.prefer_blood),
        }),
      };
    case "hive_vault_sync":
      return {
        handled: true,
        data: await client.vaultSync({
          vault_path: String(args.vault_path ?? ""),
          direction: (args.direction as VaultSyncDirection | undefined) ?? "bidirectional",
          tenant_id: strOpt(args.tenant_id),
          dry_run: boolOpt(args.dry_run),
          emit_canvas: boolOpt(args.emit_canvas),
          emit_bases: boolOpt(args.emit_bases),
          mirror_typed_edges_as_wikilinks: boolOpt(args.mirror_typed_edges_as_wikilinks),
          default_privacy_tier: (args.default_privacy_tier as PrivacyTier | undefined) ?? "local_only",
          preserve_foreign_frontmatter: boolOpt(args.preserve_foreign_frontmatter),
        }),
      };
    case "hive_vault_canvas": {
      if (String(args.action ?? "export") === "import") {
        const canvas = objOpt<JsonCanvas>(args.canvas);
        if (!canvas) throw new Error("hive_vault_canvas with action='import' requires a 'canvas' object.");
        return {
          handled: true,
          data: await client.importVaultCanvas({
            canvas,
            tenant_id: strOpt(args.tenant_id),
            import_text_nodes: boolOpt(args.import_text_nodes) ?? true,
            import_edges: boolOpt(args.import_edges) ?? true,
          }),
        };
      }
      const base = {
        group_by: args.group_by as CanvasGroupBy | undefined,
        limit: numOpt(args.limit, true),
        include_edges: boolOpt(args.include_edges),
      };
      return {
        handled: true,
        data: args.format === "json"
          ? await client.vaultCanvas({ ...base, format: "json" })
          : await client.vaultCanvas({ ...base, format: "envelope" }),
      };
    }
    case "hive_vault_bases": {
      const preset = args.preset as VaultBasesPreset | undefined;
      return {
        handled: true,
        data: args.format === "yaml"
          ? { yaml: await client.vaultBases({ preset, format: "yaml" }) }
          : await client.vaultBases({ preset, format: "envelope" }),
      };
    }
    case "hive_inbox_list":
      return {
        handled: true,
        data: await client.inboxList({
          category: args.category as InboxCategory | undefined,
          status: args.status as InboxStatus | undefined,
          offset: numOpt(args.offset, true),
          limit: numOpt(args.limit, true),
        }),
      };
    case "hive_inbox_decide":
      return {
        handled: true,
        data: await client.inboxDecide(String(args.item_id ?? ""), {
          action: String(args.action ?? "dismiss") as InboxAction,
          reason: strOpt(args.reason),
          snooze_seconds: numOpt(args.snooze_seconds, true),
          target_tier: args.target_tier as MemoryTier | undefined,
        }),
      };
    case "hive_serendipity":
      if (String(args.action ?? "list") === "discover") {
        return {
          handled: true,
          data: await client.discoverSerendipity({
            anchor_ids: strArrOpt(args.anchor_ids),
            limit: numOpt(args.limit, true),
            min_bridge_distance: numOpt(args.min_bridge_distance, true),
            enqueue_to_inbox: boolOpt(args.enqueue_to_inbox),
            tenant_id: strOpt(args.tenant_id),
          }),
        };
      }
      return {
        handled: true,
        data: await client.serendipity({
          mode: args.mode as SerendipityMode | undefined,
          limit: numOpt(args.limit, true),
          min_score: numOpt(args.min_score),
        }),
      };
    case "hive_blood_status":
      return { handled: true, data: await client.bloodStatus() };
    case "hive_self_improve_status":
      return { handled: true, data: await client.selfImproveStatus() };
    case "hive_self_improve_cycle":
      return {
        handled: true,
        data: await client.selfImproveCycle({
          run_psi: boolOpt(args.run_psi),
          run_rsi: boolOpt(args.run_rsi),
          rsi_level: numOpt(args.rsi_level, true),
          sandbox: boolOpt(args.sandbox),
          action_kind: strOpt(args.action_kind),
          explicit_go: boolOpt(args.explicit_go),
          cost_cap_usd: numOpt(args.cost_cap_usd),
          observed_tasks: strArrOpt(args.observed_tasks),
          note: strOpt(args.note),
        }),
      };
    default:
      return { handled: false };
  }
}
