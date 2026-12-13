import readline from "node:readline";
import { HiveClient, MemoryKind, MemoryTier, PrivacyTier, SlaBudget, TlpMarking } from "@hive-mind/sdk";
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
      },
      required: ["content"],
    },
  },
  {
    name: "hive_recall",
    description:
      "Execute a micro-actor recall auction. Strictly local-only by default (include_peers=false); pass include_peers=true only when the operator has enabled explicit federation consent.",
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
                version: "1.1.5",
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
        return this.client.ingest({
          content: String(args.content ?? ""),
          kind: (args.kind as MemoryKind | undefined) ?? "fact",
          tier: (args.tier as MemoryTier | undefined) ?? "short",
          privacy_tier: (args.privacy_tier as PrivacyTier | undefined) ?? "local_only",
          tags: Array.isArray(args.tags) ? args.tags.map(String) : [],
          importance: Math.min(10, Math.max(1, Math.round(rawImp))),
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
