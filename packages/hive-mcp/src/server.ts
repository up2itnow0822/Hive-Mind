import readline from "node:readline";
import {
  CanvasGroupBy,
  ContradictionAction,
  ContradictionStatus,
  HiveClient,
  InboxAction,
  InboxCategory,
  InboxStatus,
  JsonCanvas,
  MemoryKind,
  MemoryTier,
  MigrationFormat,
  PrivacyTier,
  RecallFusionMode,
  SerendipityMode,
  SlaBudget,
  SourceType,
  TlpMarking,
  VaultBasesPreset,
  VaultSyncDirection,
} from "@hive-mind/sdk";
import {
  buildSearchProviderFromEnv,
  ForagerCoordinator,
  LiveHttpFetcher,
  MockWebNetwork,
} from "@hive-mind/forager";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export const MCP_TOOLS = [
  {
    name: "hive_ingest",
    description:
      "Store a new micro-actor memory (Engram) into the local sovereign HiveNode with explicit tier and privacy boundary (defaults to local_only).",
    inputSchema: {
      type: "object",
      properties: {
        content: { type: "string" },
        kind: {
          type: "string",
          enum: ["episodic", "semantic", "procedural", "fact", "preference", "event", "insight", "task", "relationship"],
        },
        tier: { type: "string", enum: ["temp", "short", "medium", "long", "perm"] },
        privacy_tier: { type: "string", enum: ["local_only", "abstract_only", "federated_skill"] },
        tags: { type: "array", items: { type: "string" } },
        importance: { type: "integer", minimum: 1, maximum: 10 },
        source_id: { type: "string", description: "Optional citation source identifier (e.g. adr:0042 or file path)." },
        source_type: {
          type: "string",
          enum: ["manual", "file", "url", "conversation", "tool_output", "migration", "derived", "federated_peer", "unknown"],
        },
        location: { type: "string", description: "Optional supporting location (line range, URL anchor, section)." },
        author_agent: { type: "string" },
        derived_from_ids: { type: "array", items: { type: "string" } },
      },
      required: ["content"],
    },
  },
  {
    name: "hive_recall",
    description:
      "Execute a micro-actor recall auction returning structured source citations (provenance) and named score breakdowns on every winner. Strictly local-only by default (include_peers=false).",
    inputSchema: {
      type: "object",
      properties: {
        query_text: { type: "string" },
        session_id: { type: "string" },
        tags: { type: "array", items: { type: "string" } },
        sla: { type: "string", enum: ["reflex", "standard", "deep"] },
        top_k: { type: "integer", minimum: 1, maximum: 50 },
        include_peers: {
          type: "boolean",
          description: "Defaults to false (local-only). Requires explicit operator federation consent on hived.",
        },
      },
      required: ["query_text"],
    },
  },
  {
    name: "hive_feedback",
    description:
      "Stream task-outcome reward (-1.0 to 1.0) back to recalled micro-actors to update MemRL Q-values, federated policy gradients, pheromones, and autonomous tier evolution.",
    inputSchema: {
      type: "object",
      properties: {
        query_id: { type: "string" },
        engram_id: { type: "string" },
        origin_node: { type: "string" },
        reward: { type: "number", minimum: -1, maximum: 1 },
        session_id: { type: "string" },
        co_recalled_ids: { type: "array", items: { type: "string" } },
      },
      required: ["query_id", "engram_id", "origin_node", "reward", "session_id"],
    },
  },
  {
    name: "hive_hard_switch",
    description:
      "Explicitly hard-switch a memory actor to Perm (permanent pinned anchor) or Temp (immediate downgrade/quarantine).",
    inputSchema: {
      type: "object",
      properties: {
        engram_id: { type: "string" },
        target: { type: "string", enum: ["perm", "temp", "short", "medium", "long", "archived"] },
        lock: { type: "boolean" },
        quarantine: { type: "boolean" },
        reason: { type: "string" },
      },
      required: ["engram_id", "target"],
    },
  },
  {
    name: "hive_forage",
    description:
      "Dispatch a bounded Research Forager Bee swarm (with Waggle Dance follow-up recruitment) and pipe all extracted fragments through the Rust Guard-Bee Quarantine Gate.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        mode: { type: "string", enum: ["mock", "urls", "live_search"] },
        urls: { type: "array", items: { type: "string" } },
        max_foragers: { type: "integer", minimum: 1, maximum: 50 },
      },
      required: ["query"],
    },
  },
  {
    name: "hive_status",
    description:
      "Inspect sovereign HiveNode status: Ed25519 identity, memory tier distribution, homeostatic index mode, p95 latency, FL round, and defensive antibodies.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "hive_sleep",
    description:
      "Run Nurse-Bee sleep maintenance: autonomous tier evolution, apoptosis/autophagy tag recycling, trophallaxis, pheromone evaporation, and mitosis check.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "hive_immune_vaccine",
    description:
      "Create, dry-run verify, and optionally apply a defensive Vaccine / Quick-Fix package, with optional STIX 2.1, OSV 1.6, or MISP threat-intel export.",
    inputSchema: {
      type: "object",
      properties: {
        title: { type: "string" },
        summary: { type: "string" },
        threat_category: { type: "string" },
        pattern_regex: { type: "string" },
        tlp: { type: "string", enum: ["TLP_CLEAR", "TLP_GREEN", "TLP_AMBER", "TLP_RED"] },
        quorum_required: { type: "integer", minimum: 1 },
        request_peer_quorum: { type: "boolean" },
        malicious_samples: { type: "array", items: { type: "string" } },
        apply_if_passed: { type: "boolean" },
        human_approved_for_public_export: { type: "boolean" },
        export_format: { type: "string", enum: ["none", "stix", "osv", "misp"] },
      },
      required: ["title", "summary", "threat_category", "pattern_regex"],
    },
  },
  {
    name: "hive_revoke_vaccine",
    description:
      "Broadcast a signed emergency Vaccine Revocation, immediately removing its dynamic Guard-Cell regex rules locally and across peers.",
    inputSchema: {
      type: "object",
      properties: {
        vaccine_id: { type: "string" },
        reason: { type: "string" },
      },
      required: ["vaccine_id", "reason"],
    },
  },
  {
    name: "hive_mitosis_split",
    description:
      "Execute Live Mitosis to partition active engrams into two orthogonal specialized child domain clusters.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "hive_federation_audit",
    description:
      "Inspect the node's granular federation consent policy, monotonic lifetime outbound counters, and recent bounded outbound egress audit entries (up to limit<=500).",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 500 },
      },
    },
  },
  {
    name: "hive_inspect",
    description:
      "Server-side paginated/filtered/full-text search across all stored memories, or deep single-memory inspection (provenance, score breakdown, reinforcement & tier history, dependencies, audit trail).",
    inputSchema: {
      type: "object",
      properties: {
        engram_id: { type: "string", description: "If provided, inspects this specific memory in full detail." },
        q: { type: "string", description: "SQLite FTS5 full-text search query." },
        tier: { type: "string" },
        privacy: { type: "string" },
        source_id: { type: "string" },
        include_deleted: { type: "boolean" },
        limit: { type: "integer", minimum: 1, maximum: 500 },
        offset: { type: "integer", minimum: 0 },
      },
    },
  },
  {
    name: "hive_memory_mutate",
    description:
      "Authorized audited operator lifecycle action on a memory: correct content/metadata, pin, quarantine, forget, soft_delete, or restore.",
    inputSchema: {
      type: "object",
      properties: {
        engram_id: { type: "string" },
        action: { type: "string", enum: ["correct", "pin", "quarantine", "forget", "soft_delete", "restore"] },
        content: { type: "string" },
        reason: { type: "string" },
        actor: { type: "string" },
      },
      required: ["engram_id", "action"],
    },
  },
  {
    name: "hive_contradictions",
    description:
      "List competing assertions side-by-side (with sources, dates, and conflict classification) or trigger a non-destructive contradiction scan.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["list", "scan"] },
        status: { type: "string", enum: ["open", "superseded", "merged", "retained_both", "deferred"] },
      },
    },
  },
  {
    name: "hive_resolve_contradiction",
    description:
      "Resolve or reverse a contradiction without silently destroying competing evidence (supersede, merge, retain_both, defer, or reverse).",
    inputSchema: {
      type: "object",
      properties: {
        contradiction_id: { type: "string" },
        action: { type: "string", enum: ["supersede", "merge", "retain_both", "defer", "reverse"] },
        winning_engram_id: { type: "string" },
        merged_content: { type: "string" },
        note: { type: "string" },
        actor: { type: "string" },
      },
      required: ["contradiction_id", "action"],
    },
  },
  {
    name: "hive_provenance",
    description:
      "Trace a memory's derivation chain, list revoked sources, or transitively revoke a source across primary and derived memories, indexes, and exports.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["chain", "list_revocations", "revoke_source"] },
        engram_id: { type: "string" },
        source_id: { type: "string" },
        reason: { type: "string" },
        actor: { type: "string" },
      },
      required: ["action"],
    },
  },
  {
    name: "hive_roi_report",
    description:
      "Return the matched-task Token & Cost Savings ROI report (JSON or CSV) comparing no_memory, flat_rag, and hive_mind with explicit dated pricing and HIVE operating costs deducted.",
    inputSchema: {
      type: "object",
      properties: {
        format: { type: "string", enum: ["json", "csv"] },
      },
    },
  },
  {
    name: "hive_migrate",
    description:
      "Export, dry-run/import, list jobs, or roll back cross-agent memory migrations across hive_portable_v1, claude_code, cursor_rules, and mem0_jsonl (zero credentials, strict privacy ceiling).",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["export", "import", "jobs", "rollback"] },
        format: { type: "string", enum: ["hive_portable_v1", "claude_code", "cursor_rules", "mem0_jsonl"] },
        payload: { type: "string" },
        dry_run: { type: "boolean" },
        max_privacy_tier: { type: "string", enum: ["local_only", "abstract_only", "federated_skill"] },
        job_id: { type: "string" },
        actor: { type: "string" },
      },
      required: ["action"],
    },
  },
  {
    name: "hive_enterprise_audit",
    description:
      "Inspect, cryptographically verify, or create a signed checkpoint over the append-only SHA-256 + Ed25519 enterprise audit chain.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["list", "verify", "checkpoint"] },
        tenant_id: { type: "string" },
        limit: { type: "integer", minimum: 1, maximum: 500 },
      },
      required: ["action"],
    },
  },
  {
    name: "hive_fleet_status",
    description:
      "Inspect managed enterprise fleet node health, policy compliance drift, or revoke a compromised fleet node.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["drift", "nodes", "revoke"] },
        node_id: { type: "string" },
        reason: { type: "string" },
        stale_after_secs: { type: "integer", minimum: 1 },
      },
      required: ["action"],
    },
  },
  {
    name: "hive_learning_analytics",
    description:
      "Compute privacy-preserving organizational learning analytics with fail-closed k >= 5 cohort suppression and revoked-record exclusion.",
    inputSchema: {
      type: "object",
      properties: {
        tenant_id: { type: "string" },
        k_min: { type: "integer", minimum: 5 },
      },
    },
  },
  {
    name: "hive_marketplace",
    description:
      "List, install (Ed25519 signature + least-privilege verified), uninstall, or emergency-revoke signed commercial marketplace integrations.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["list", "install", "uninstall", "revoke"] },
        integration_id: { type: "string" },
        granted_scopes: { type: "array", items: { type: "string" } },
        reason: { type: "string" },
      },
      required: ["action"],
    },
  },
  {
    name: "hive_turbo_recall",
    description:
      "Execute hybrid Cortex Turbo Recall (FTS5 BM25 + HNSW/Int8 Vector + Multi-Hop PPR + RRF or linear fusion + MemRL Q-utility) with optional Blood acceleration and auditable signal breakdowns. Strictly local-only by default (include_peers=false).",
    inputSchema: {
      type: "object",
      properties: {
        query_text: { type: "string" },
        top_k: { type: "integer", minimum: 1, maximum: 100 },
        session_id: { type: "string" },
        tags: { type: "array", items: { type: "string" } },
        as_of: { type: "integer", description: "Optional Unix epoch seconds for bi-temporal recall." },
        include_peers: {
          type: "boolean",
          description: "Defaults to false (local-only). Requires explicit federation consent on hived.",
        },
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
] as const;

export const MCP_RESOURCES = [
  {
    uri: "hive://status",
    name: "HiveNode Status",
    description: "Live JSON snapshot of node identity, memory tiers, self-reconfiguration telemetry, and immune state.",
    mimeType: "application/json",
  },
  {
    uri: "hive://memory.md",
    name: "Curated Persistent Memory (MEMORY.md)",
    description: "Curated Perm and Long engrams rendered in memory-system MEMORY.md format.",
    mimeType: "text/markdown",
  },
  {
    uri: "hive://egress-audit",
    name: "Outbound Federation Egress Audit Log",
    description:
      "Granular federation consent policy, monotonic lifetime outbound totals, and the 50 most recent outbound egress audit entries (use hive_federation_audit with limit up to 500 for larger windows).",
    mimeType: "application/json",
  },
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

export class HiveMcpServer {
  private readonly client: HiveClient;

  constructor(hivedUrl = process.env.HIVE_URL ?? "http://127.0.0.1:7701") {
    this.client = new HiveClient(hivedUrl);
  }

  async handleRequest(req: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    // Notifications have no id and expect no response
    if (req.id === undefined) {
      return null;
    }
    const id = req.id;

    try {
      switch (req.method) {
        case "initialize":
          return {
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion: "2024-11-05",
              capabilities: {
                tools: {},
                resources: {},
              },
              serverInfo: {
                name: "hive-mind-mcp",
                version: "2.0.2",
              },
            },
          };

        case "ping":
          return { jsonrpc: "2.0", id, result: {} };

        case "tools/list":
          return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };

        case "tools/call": {
          const params = req.params ?? {};
          const name = String(params.name ?? "");
          const args = (params.arguments ?? {}) as Record<string, unknown>;
          const data = await this.dispatchTool(name, args);
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
            },
          };
        }

        case "resources/list":
          return { jsonrpc: "2.0", id, result: { resources: MCP_RESOURCES } };

        case "resources/read": {
          const uri = String(req.params?.uri ?? "");
          if (uri === "hive://status") {
            const st = await this.client.status();
            return {
              jsonrpc: "2.0",
              id,
              result: {
                contents: [{ uri, mimeType: "application/json", text: JSON.stringify(st, null, 2) }],
              },
            };
          }
          if (uri === "hive://memory.md") {
            const md = await this.client.exportMemoryMd();
            return {
              jsonrpc: "2.0",
              id,
              result: {
                contents: [{ uri, mimeType: "text/markdown", text: md }],
              },
            };
          }
          if (uri === "hive://egress-audit") {
            const audit = await this.client.getEgressAudit(50);
            return {
              jsonrpc: "2.0",
              id,
              result: {
                contents: [{ uri, mimeType: "application/json", text: JSON.stringify(audit, null, 2) }],
              },
            };
          }
          if (uri === "hive://graph") {
            const graph = await this.client.graphSnapshot({ limit: 200, include_layout: false });
            return {
              jsonrpc: "2.0",
              id,
              result: {
                contents: [{ uri, mimeType: "application/json", text: JSON.stringify(graph, null, 2) }],
              },
            };
          }
          if (uri === "hive://inbox") {
            const inbox = await this.client.inboxList({ status: "pending", limit: 30 });
            return {
              jsonrpc: "2.0",
              id,
              result: {
                contents: [{ uri, mimeType: "application/json", text: JSON.stringify(inbox, null, 2) }],
              },
            };
          }
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          };
        }

        default:
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Method not found: ${req.method}` },
          };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32000, message: msg },
      };
    }
  }

  private async dispatchTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    switch (name) {
      case "hive_ingest": {
        const rawImp = typeof args.importance === "number" && Number.isFinite(args.importance) ? args.importance : 5;
        const hasProv =
          typeof args.source_id === "string" ||
          typeof args.source_type === "string" ||
          typeof args.location === "string" ||
          typeof args.author_agent === "string" ||
          Array.isArray(args.derived_from_ids);
        return this.client.ingest({
          content: String(args.content ?? ""),
          kind: (args.kind as MemoryKind | undefined) ?? "fact",
          tier: (args.tier as MemoryTier | undefined) ?? "short",
          privacy_tier: (args.privacy_tier as PrivacyTier | undefined) ?? "local_only",
          tags: Array.isArray(args.tags) ? args.tags.map(String) : [],
          importance: Math.min(10, Math.max(1, Math.round(rawImp))),
          provenance: hasProv
            ? {
                source_id: typeof args.source_id === "string" ? args.source_id : undefined,
                source_type: args.source_type as SourceType | undefined,
                location: typeof args.location === "string" ? args.location : undefined,
                author_agent: typeof args.author_agent === "string" ? args.author_agent : "mcp-agent",
                derived_from_ids: Array.isArray(args.derived_from_ids) ? args.derived_from_ids.map(String) : [],
              }
            : undefined,
        });
      }

      case "hive_recall": {
        const rawTopK = typeof args.top_k === "number" && Number.isFinite(args.top_k) ? args.top_k : 8;
        return this.client.recall({
          queryText: String(args.query_text ?? ""),
          sessionId: typeof args.session_id === "string" ? args.session_id : "mcp-session",
          tags: Array.isArray(args.tags) ? args.tags.map(String) : [],
          sla: (args.sla as SlaBudget | undefined) ?? "standard",
          topK: Math.min(50, Math.max(1, Math.round(rawTopK))),
          includePeers: typeof args.include_peers === "boolean" ? args.include_peers : false,
        });
      }

      case "hive_feedback":
        return this.client.feedback({
          query_id: String(args.query_id ?? ""),
          engram_id: String(args.engram_id ?? ""),
          origin_node: String(args.origin_node ?? ""),
          reward: Number(args.reward ?? 0),
          session_id: String(args.session_id ?? "mcp-session"),
          co_recalled_ids: Array.isArray(args.co_recalled_ids)
            ? args.co_recalled_ids.map(String)
            : [],
        });

      case "hive_hard_switch": {
        const target = String(args.target ?? "temp") as MemoryTier;
        return this.client.hardSwitchTier(String(args.engram_id ?? ""), {
          target,
          lock: typeof args.lock === "boolean" ? args.lock : target === "perm",
          quarantine: Boolean(args.quarantine),
          reason: typeof args.reason === "string" ? args.reason : "mcp_hard_switch",
        });
      }

      case "hive_forage": {
        const query = String(args.query ?? "");
        const mode = String(args.mode ?? "mock");
        const rawMax = typeof args.max_foragers === "number" && Number.isFinite(args.max_foragers) ? args.max_foragers : 24;
        const maxForagers = Math.min(50, Math.max(1, Math.round(rawMax)));
        if (mode === "urls" && Array.isArray(args.urls) && args.urls.length > 0) {
          const coord = new ForagerCoordinator({
            fetcher: new LiveHttpFetcher(),
            config: { maxForagers },
          });
          return coord.runSwarm({
            query,
            seedUrls: args.urls.map(String),
            hiveClient: this.client,
          });
        }
        if (mode === "live_search") {
          const sp = buildSearchProviderFromEnv();
          if (!sp) {
            throw new Error(
              "No live search API key configured (set BRAVE_API_KEY, TAVILY_API_KEY, or EXA_API_KEY) or use mode='mock'/'urls'."
            );
          }
          const coord = new ForagerCoordinator({
            fetcher: new LiveHttpFetcher(),
            searchProvider: sp,
            config: { maxForagers },
          });
          return coord.runSwarm({ query, hiveClient: this.client });
        }
        const mock = new MockWebNetwork();
        const coord = new ForagerCoordinator({
          fetcher: mock,
          searchProvider: mock,
          config: { maxForagers },
        });
        return coord.runSwarm({ query, hiveClient: this.client });
      }

      case "hive_status":
        return this.client.status();

      case "hive_sleep":
        return this.client.runSleep();

      case "hive_immune_vaccine": {
        const rawQuorum =
          typeof args.quorum_required === "number" && Number.isFinite(args.quorum_required)
            ? Math.max(1, Math.round(args.quorum_required))
            : 1;
        const res = await this.client.createVaccine({
          title: String(args.title ?? ""),
          summary: String(args.summary ?? ""),
          threat_category: String(args.threat_category ?? "prompt-injection"),
          pattern_regex: String(args.pattern_regex ?? ""),
          tlp: (args.tlp as TlpMarking | undefined) ?? "TLP_GREEN",
          quorum_required: rawQuorum,
          request_peer_quorum: Boolean(args.request_peer_quorum) || rawQuorum > 1,
          malicious_samples: Array.isArray(args.malicious_samples)
            ? args.malicious_samples.map(String)
            : [],
          apply_if_passed: Boolean(args.apply_if_passed),
          human_approved_for_public_export: Boolean(args.human_approved_for_public_export),
        });
        const fmt = String(args.export_format ?? "none");
        let exported: Record<string, unknown> | undefined;
        if (fmt === "stix") exported = await this.client.exportStix(res.vaccine.vaccine_id);
        else if (fmt === "osv") exported = await this.client.exportOsv(res.vaccine.vaccine_id);
        else if (fmt === "misp") exported = await this.client.exportMisp(res.vaccine.vaccine_id);
        return { ...res, exported };
      }

      case "hive_revoke_vaccine":
        return this.client.revokeVaccine(
          String(args.vaccine_id ?? ""),
          String(args.reason ?? "mcp_revoked")
        );

      case "hive_mitosis_split":
        return this.client.mitosisSplit();

      case "hive_federation_audit": {
        const rawLimit = typeof args.limit === "number" && Number.isFinite(args.limit) ? args.limit : 50;
        return this.client.getEgressAudit(Math.min(500, Math.max(1, Math.round(rawLimit))));
      }

      case "hive_inspect": {
        if (typeof args.engram_id === "string" && args.engram_id.trim()) {
          return this.client.inspectEngram(args.engram_id.trim());
        }
        return this.client.inspectEngramsPage({
          q: typeof args.q === "string" ? args.q : undefined,
          tier: typeof args.tier === "string" ? args.tier : undefined,
          privacy: typeof args.privacy === "string" ? args.privacy : undefined,
          source_id: typeof args.source_id === "string" ? args.source_id : undefined,
          include_deleted: Boolean(args.include_deleted),
          limit: typeof args.limit === "number" ? args.limit : 25,
          offset: typeof args.offset === "number" ? args.offset : 0,
        });
      }

      case "hive_memory_mutate": {
        const eid = String(args.engram_id ?? "");
        const action = String(args.action ?? "");
        const reason = typeof args.reason === "string" ? args.reason : `mcp_${action}`;
        const actor = typeof args.actor === "string" ? args.actor : "mcp-operator";
        if (action === "correct") {
          return this.client.correctEngram(eid, {
            content: typeof args.content === "string" ? args.content : undefined,
            reason,
            actor,
          });
        }
        if (action === "pin") return this.client.pinEngram(eid, { actor, reason });
        if (action === "quarantine") return this.client.quarantineEngram(eid, { actor, reason });
        if (action === "forget") return this.client.forgetEngram(eid, { actor, reason });
        if (action === "soft_delete") return this.client.deleteEngram(eid, { hard: false, actor, reason });
        if (action === "restore") return this.client.restoreEngram(eid, { actor, reason });
        throw new Error(`Unsupported hive_memory_mutate action: ${action}`);
      }

      case "hive_contradictions": {
        if (args.action === "scan") return this.client.scanContradictions();
        return this.client.listContradictions(args.status as ContradictionStatus | undefined);
      }

      case "hive_resolve_contradiction":
        return this.client.resolveContradiction(String(args.contradiction_id ?? ""), {
          action: String(args.action ?? "defer") as ContradictionAction,
          winning_engram_id: typeof args.winning_engram_id === "string" ? args.winning_engram_id : undefined,
          merged_content: typeof args.merged_content === "string" ? args.merged_content : undefined,
          note: typeof args.note === "string" ? args.note : undefined,
          actor: typeof args.actor === "string" ? args.actor : "mcp-operator",
        });

      case "hive_provenance": {
        const action = String(args.action ?? "chain");
        if (action === "list_revocations") return this.client.listRevokedSources();
        if (action === "revoke_source") {
          return this.client.revokeSource(String(args.source_id ?? ""), {
            reason: typeof args.reason === "string" ? args.reason : "mcp_source_revocation",
            actor: typeof args.actor === "string" ? args.actor : "mcp-operator",
          });
        }
        return this.client.getProvenanceChain(String(args.engram_id ?? ""));
      }

      case "hive_roi_report": {
        if (args.format === "csv") return { csv: await this.client.exportRoiCsv() };
        return this.client.getRoiReport();
      }

      case "hive_migrate": {
        const action = String(args.action ?? "jobs");
        if (action === "jobs") return this.client.listMigrationJobs();
        if (action === "export") {
          return this.client.exportMigration(
            (args.format as MigrationFormat | undefined) ?? "hive_portable_v1",
            args.max_privacy_tier as PrivacyTier | undefined
          );
        }
        if (action === "import") {
          return this.client.importMigration({
            format: (args.format as MigrationFormat | undefined) ?? "hive_portable_v1",
            payload: String(args.payload ?? ""),
            dry_run: Boolean(args.dry_run),
            max_privacy_tier: args.max_privacy_tier as PrivacyTier | undefined,
            actor: typeof args.actor === "string" ? args.actor : "mcp-operator",
          });
        }
        if (action === "rollback") {
          return this.client.rollbackMigrationJob(
            String(args.job_id ?? ""),
            typeof args.actor === "string" ? args.actor : "mcp-operator"
          );
        }
        throw new Error(`Unsupported hive_migrate action: ${action}`);
      }

      case "hive_enterprise_audit": {
        const action = String(args.action ?? "verify");
        if (action === "verify") return this.client.verifyEnterpriseAuditChain();
        if (action === "checkpoint") return this.client.createAuditCheckpoint();
        if (action === "list") {
          return this.client.listEnterpriseAudit({
            tenant_id: typeof args.tenant_id === "string" ? args.tenant_id : undefined,
            limit: typeof args.limit === "number" ? args.limit : 50,
          });
        }
        throw new Error(`Unsupported hive_enterprise_audit action: ${action}`);
      }

      case "hive_fleet_status": {
        const action = String(args.action ?? "drift");
        if (action === "drift") {
          const stale = typeof args.stale_after_secs === "number" ? args.stale_after_secs : 120;
          return this.client.getFleetDrift(stale);
        }
        if (action === "nodes") return this.client.listFleetNodes();
        if (action === "revoke") {
          return this.client.revokeFleetNode(
            String(args.node_id ?? ""),
            typeof args.reason === "string" ? args.reason : "mcp_fleet_revocation"
          );
        }
        throw new Error(`Unsupported hive_fleet_status action: ${action}`);
      }

      case "hive_learning_analytics":
        return this.client.getLearningAnalytics({
          tenant_id: typeof args.tenant_id === "string" ? args.tenant_id : undefined,
          k_min: typeof args.k_min === "number" ? args.k_min : undefined,
        });

      case "hive_marketplace": {
        const action = String(args.action ?? "list");
        if (action === "list") return this.client.listMarketplace();
        if (action === "install") {
          return this.client.installMarketplaceIntegration({
            integration_id: String(args.integration_id ?? ""),
            granted_scopes: Array.isArray(args.granted_scopes)
              ? args.granted_scopes.map(String)
              : undefined,
          });
        }
        if (action === "uninstall") {
          return this.client.uninstallMarketplaceIntegration(String(args.integration_id ?? ""));
        }
        if (action === "revoke") {
          return this.client.revokeMarketplaceIntegration(
            String(args.integration_id ?? ""),
            typeof args.reason === "string" ? args.reason : "mcp_marketplace_revocation"
          );
        }
        throw new Error(`Unsupported hive_marketplace action: ${action}`);
      }

      case "hive_turbo_recall": {
        const rawTopK = typeof args.top_k === "number" && Number.isFinite(args.top_k) ? args.top_k : undefined;
        return this.client.turboRecall({
          query_text: String(args.query_text ?? ""),
          top_k: rawTopK !== undefined ? Math.min(100, Math.max(1, Math.round(rawTopK))) : undefined,
          session_id: typeof args.session_id === "string" ? args.session_id : "mcp-session",
          tags: Array.isArray(args.tags) ? args.tags.map(String) : undefined,
          as_of: typeof args.as_of === "number" ? Math.trunc(args.as_of) : undefined,
          include_peers: typeof args.include_peers === "boolean" ? args.include_peers : false,
          fusion: args.fusion as RecallFusionMode | undefined,
          rrf_k: typeof args.rrf_k === "number" ? Math.round(args.rrf_k) : undefined,
          ppr_damping: typeof args.ppr_damping === "number" ? args.ppr_damping : undefined,
          ppr_iterations: typeof args.ppr_iterations === "number" ? Math.round(args.ppr_iterations) : undefined,
          min_score: typeof args.min_score === "number" ? args.min_score : undefined,
          prefer_blood: typeof args.prefer_blood === "boolean" ? args.prefer_blood : undefined,
          weights:
            args.weights && typeof args.weights === "object" && !Array.isArray(args.weights)
              ? (args.weights as Record<string, number>)
              : undefined,
        });
      }

      case "hive_graph_snapshot":
        return this.client.graphSnapshot({
          limit: typeof args.limit === "number" ? Math.round(args.limit) : undefined,
          offset: typeof args.offset === "number" ? Math.round(args.offset) : undefined,
          tier: args.tier as MemoryTier | undefined,
          tag: typeof args.tag === "string" ? args.tag : undefined,
          as_of: typeof args.as_of === "number" ? Math.trunc(args.as_of) : undefined,
          include_quarantined:
            typeof args.include_quarantined === "boolean" ? args.include_quarantined : undefined,
          include_layout: typeof args.include_layout === "boolean" ? args.include_layout : undefined,
        });

      case "hive_graph_layout":
        return this.client.graphLayout({
          node_ids: Array.isArray(args.node_ids) ? args.node_ids.map(String) : undefined,
          iterations: typeof args.iterations === "number" ? Math.round(args.iterations) : undefined,
          theta: typeof args.theta === "number" ? args.theta : undefined,
          charge_strength: typeof args.charge_strength === "number" ? args.charge_strength : undefined,
          link_distance: typeof args.link_distance === "number" ? args.link_distance : undefined,
          link_strength: typeof args.link_strength === "number" ? args.link_strength : undefined,
          velocity_decay: typeof args.velocity_decay === "number" ? args.velocity_decay : undefined,
          alpha_decay: typeof args.alpha_decay === "number" ? args.alpha_decay : undefined,
          alpha_min: typeof args.alpha_min === "number" ? args.alpha_min : undefined,
          center_strength: typeof args.center_strength === "number" ? args.center_strength : undefined,
          collide_radius_padding:
            typeof args.collide_radius_padding === "number" ? args.collide_radius_padding : undefined,
          seed: typeof args.seed === "number" ? Math.trunc(args.seed) : undefined,
          pinned:
            args.pinned && typeof args.pinned === "object" && !Array.isArray(args.pinned)
              ? (args.pinned as Record<string, { x: number; y: number }>)
              : undefined,
          prefer_blood: typeof args.prefer_blood === "boolean" ? args.prefer_blood : undefined,
        });

      case "hive_vault_sync":
        return this.client.vaultSync({
          vault_path: String(args.vault_path ?? ""),
          direction: (args.direction as VaultSyncDirection | undefined) ?? "bidirectional",
          tenant_id: typeof args.tenant_id === "string" ? args.tenant_id : undefined,
          dry_run: typeof args.dry_run === "boolean" ? args.dry_run : undefined,
          emit_canvas: typeof args.emit_canvas === "boolean" ? args.emit_canvas : undefined,
          emit_bases: typeof args.emit_bases === "boolean" ? args.emit_bases : undefined,
          mirror_typed_edges_as_wikilinks:
            typeof args.mirror_typed_edges_as_wikilinks === "boolean"
              ? args.mirror_typed_edges_as_wikilinks
              : undefined,
          default_privacy_tier: (args.default_privacy_tier as PrivacyTier | undefined) ?? "local_only",
          preserve_foreign_frontmatter:
            typeof args.preserve_foreign_frontmatter === "boolean"
              ? args.preserve_foreign_frontmatter
              : undefined,
        });

      case "hive_vault_canvas": {
        const action = String(args.action ?? "export");
        if (action === "import") {
          if (!args.canvas || typeof args.canvas !== "object" || Array.isArray(args.canvas)) {
            throw new Error("hive_vault_canvas with action='import' requires a 'canvas' object.");
          }
          return this.client.importVaultCanvas({
            canvas: args.canvas as JsonCanvas,
            tenant_id: typeof args.tenant_id === "string" ? args.tenant_id : undefined,
            import_text_nodes:
              typeof args.import_text_nodes === "boolean" ? args.import_text_nodes : true,
            import_edges: typeof args.import_edges === "boolean" ? args.import_edges : true,
          });
        }
        const fmt = args.format === "json" ? "json" : "envelope";
        if (fmt === "json") {
          return this.client.vaultCanvas({
            group_by: args.group_by as CanvasGroupBy | undefined,
            limit: typeof args.limit === "number" ? Math.round(args.limit) : undefined,
            include_edges: typeof args.include_edges === "boolean" ? args.include_edges : undefined,
            format: "json",
          });
        }
        return this.client.vaultCanvas({
          group_by: args.group_by as CanvasGroupBy | undefined,
          limit: typeof args.limit === "number" ? Math.round(args.limit) : undefined,
          include_edges: typeof args.include_edges === "boolean" ? args.include_edges : undefined,
          format: "envelope",
        });
      }

      case "hive_vault_bases": {
        const fmt = args.format === "yaml" ? "yaml" : "envelope";
        if (fmt === "yaml") {
          return {
            yaml: await this.client.vaultBases({
              preset: args.preset as VaultBasesPreset | undefined,
              format: "yaml",
            }),
          };
        }
        return this.client.vaultBases({
          preset: args.preset as VaultBasesPreset | undefined,
          format: "envelope",
        });
      }

      case "hive_inbox_list":
        return this.client.inboxList({
          category: args.category as InboxCategory | undefined,
          status: args.status as InboxStatus | undefined,
          offset: typeof args.offset === "number" ? Math.round(args.offset) : undefined,
          limit: typeof args.limit === "number" ? Math.round(args.limit) : undefined,
        });

      case "hive_inbox_decide":
        return this.client.inboxDecide(String(args.item_id ?? ""), {
          action: String(args.action ?? "dismiss") as InboxAction,
          reason: typeof args.reason === "string" ? args.reason : undefined,
          snooze_seconds:
            typeof args.snooze_seconds === "number" ? Math.round(args.snooze_seconds) : undefined,
          target_tier: args.target_tier as MemoryTier | undefined,
        });

      case "hive_serendipity": {
        const action = String(args.action ?? "list");
        if (action === "discover") {
          return this.client.discoverSerendipity({
            anchor_ids: Array.isArray(args.anchor_ids) ? args.anchor_ids.map(String) : undefined,
            limit: typeof args.limit === "number" ? Math.round(args.limit) : undefined,
            min_bridge_distance:
              typeof args.min_bridge_distance === "number"
                ? Math.round(args.min_bridge_distance)
                : undefined,
            enqueue_to_inbox:
              typeof args.enqueue_to_inbox === "boolean" ? args.enqueue_to_inbox : undefined,
            tenant_id: typeof args.tenant_id === "string" ? args.tenant_id : undefined,
          });
        }
        return this.client.serendipity({
          mode: args.mode as SerendipityMode | undefined,
          limit: typeof args.limit === "number" ? Math.round(args.limit) : undefined,
          min_score: typeof args.min_score === "number" ? args.min_score : undefined,
        });
      }

      case "hive_blood_status":
        return this.client.bloodStatus();

      default:
        throw new Error(`Unknown MCP tool: ${name}`);
    }
  }

  /** Starts newline-delimited JSON-RPC 2.0 MCP server loop over stdio. */
  listenStdio(): void {
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      void (async () => {
        try {
          const req = JSON.parse(trimmed) as JsonRpcRequest;
          const resp = await this.handleRequest(req);
          if (resp) {
            process.stdout.write(`${JSON.stringify(resp)}\n`);
          }
        } catch (err) {
          const parseErr: JsonRpcResponse = {
            jsonrpc: "2.0",
            id: null,
            error: {
              code: -32700,
              message: err instanceof Error ? err.message : "Parse error",
            },
          };
          process.stdout.write(`${JSON.stringify(parseErr)}\n`);
        }
      })();
    });
  }
}
