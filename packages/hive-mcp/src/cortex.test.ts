import http from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HiveMcpServer, MCP_RESOURCES, MCP_TOOLS } from "./server.js";

const LEGACY_22_TOOLS = [
  "hive_ingest",
  "hive_recall",
  "hive_feedback",
  "hive_hard_switch",
  "hive_forage",
  "hive_status",
  "hive_sleep",
  "hive_immune_vaccine",
  "hive_revoke_vaccine",
  "hive_mitosis_split",
  "hive_federation_audit",
  "hive_inspect",
  "hive_memory_mutate",
  "hive_contradictions",
  "hive_resolve_contradiction",
  "hive_provenance",
  "hive_roi_report",
  "hive_migrate",
  "hive_enterprise_audit",
  "hive_fleet_status",
  "hive_learning_analytics",
  "hive_marketplace",
];

const CORTEX_10_TOOLS = [
  "hive_turbo_recall",
  "hive_graph_snapshot",
  "hive_graph_layout",
  "hive_vault_sync",
  "hive_vault_canvas",
  "hive_vault_bases",
  "hive_inbox_list",
  "hive_inbox_decide",
  "hive_serendipity",
  "hive_blood_status",
  "hive_self_improve_status",
  "hive_self_improve_cycle",
];

describe("HiveMcpServer Cortex tools & resources", () => {
  let server: http.Server;
  let mcp: HiveMcpServer;

  beforeAll(async () => {
    server = http.createServer(async (req, res) => {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
      const sendJson = (obj: unknown, status = 200) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(obj));
      };

      if (req.method === "POST" && parsed.pathname === "/v1/recall/turbo") {
        sendJson({
          query_id: "tq_mcp",
          tenant_id: "default",
          engine: "blood",
          fusion: "rrf",
          rrf_k: 60,
          as_of: null,
          latency_ms: 0.9,
          signals: {
            availability: { vector: true, bm25: true, graph_ppr: true, recency: true, q_utility: true },
            active_weights: { vector: 0.4, bm25: 0.25, graph_ppr: 0.2, recency: 0.05, q_utility: 0.1 },
          },
          candidates_evaluated: { fts5_bm25: 4, hnsw_vector: 4, ppr_expanded: 2, union_total: 5 },
          hits: [],
        });
        return;
      }
      if (req.method === "GET" && parsed.pathname === "/v1/graph/snapshot") {
        sendJson({
          generated_at: "2026-12-29T13:30:00Z",
          tenant_id: "default",
          as_of: null,
          total_nodes: 0,
          total_edges: 0,
          truncated: false,
          engine: "rust",
          nodes: [],
          edges: [],
          clusters: [],
        });
        return;
      }
      if (req.method === "POST" && parsed.pathname === "/v1/graph/layout") {
        sendJson({
          engine: "blood",
          iterations_run: 10,
          final_alpha: 0.2,
          elapsed_ms: 0.4,
          node_count: 0,
          edge_count: 0,
          positions: {},
          bounds: { min_x: 0, max_x: 0, min_y: 0, max_y: 0 },
        });
        return;
      }
      if (req.method === "POST" && parsed.pathname === "/v1/vault/sync") {
        sendJson({
          direction: "bidirectional",
          dry_run: true,
          tenant_id: "default",
          vault_path: "/vault",
          imported_notes: 0,
          exported_notes: 0,
          updated_notes: 0,
          skipped_unchanged: 0,
          wikilinks_resolved: 0,
          wikilinks_unresolved: 0,
          edges_mirrored: 0,
          credentials_redacted: 0,
          canvas_written: null,
          bases_written: null,
          warnings: [],
        });
        return;
      }
      if (req.method === "GET" && parsed.pathname === "/v1/vault/canvas") {
        sendJson({
          spec: "jsoncanvas-1.0",
          tenant_id: "default",
          generated_at: "2026-12-29T13:30:00Z",
          validation: { valid: true, node_count: 0, edge_count: 0, group_count: 0 },
          canvas: { nodes: [], edges: [] },
        });
        return;
      }
      if (req.method === "POST" && parsed.pathname === "/v1/vault/canvas") {
        sendJson({ imported_nodes: 0, imported_edges: 0, engram_ids: [] });
        return;
      }
      if (req.method === "GET" && parsed.pathname === "/v1/vault/bases") {
        if (parsed.searchParams.get("format") === "yaml") {
          res.writeHead(200, { "content-type": "text/yaml" });
          res.end("filters:\n  and: []\n");
        } else {
          sendJson({
            spec: "obsidian-bases-1.0",
            tenant_id: "default",
            generated_at: "2026-12-29T13:30:00Z",
            filename: "HiveCortex.base",
            views: ["Active Engrams"],
            yaml: "filters:\n  and: []\n",
          });
        }
        return;
      }
      if (req.method === "GET" && parsed.pathname === "/v1/inbox") {
        sendJson({
          tenant_id: "default",
          total: 0,
          unread: 0,
          offset: 0,
          limit: 30,
          counts: { discovery: 0, memory: 0, link: 0, contradiction: 0 },
          items: [],
        });
        return;
      }
      if (req.method === "POST" && parsed.pathname === "/v1/inbox/ibx_1/decide") {
        sendJson({
          id: "ibx_1",
          action: "promote",
          new_status: "accepted",
          affected_engram_ids: ["eng_1"],
          created_engram_id: null,
          decided_by: "operator",
          decided_at: 1735479100,
        });
        return;
      }
      if ((req.method === "GET" || req.method === "POST") && parsed.pathname === "/v1/serendipity") {
        sendJson({
          generated_at: "2026-12-29T13:30:00Z",
          tenant_id: "default",
          engine: "rust",
          enqueued_inbox_ids: [],
          bridges: [],
        });
        return;
      }
      if (req.method === "GET" && parsed.pathname === "/v1/blood/status") {
        sendJson({
          enabled: true,
          active_backend: "blood",
          engine: "hive-blood-engine",
          engine_version: "0.1.0",
          protocol: "ndjson-v1",
          blood_compiler_version: "blood 0.0.26",
          accelerator_binary: null,
          accelerator_sha256: null,
          self_test_passed: true,
          fallback_reason: null,
          capabilities: ["rerank", "layout"],
          stats: {
            requests: 1,
            reranks: 0,
            batch_cosine_i8: 0,
            batch_hamming: 0,
            layouts: 0,
            fallback_calls: 0,
            errors: 0,
            avg_latency_ms: 0.1,
            uptime_ms: 100,
            last_error: null,
          },
        });
        return;
      }
      if (req.method === "GET" && parsed.pathname === "/v1/self-improve/status") {
        sendJson({
          ok: true,
          mode: "psi_first_rsi_l1_l2",
          psi_enabled: true,
          rsi_max_level: 2,
          go_required_gates: ["weight_rewrite", "aide_squared", "live_production", "wallet", "credentials"],
          cycles_total: 0,
          pending_proposals: 0,
          reuse_candidates: [],
          last_cycle: null,
          undo_archive_count: 0,
        });
        return;
      }
      if (req.method === "POST" && parsed.pathname === "/v1/self-improve/cycle") {
        sendJson({
          ok: true,
          cycle: { id: "cyc_mcp" },
          psi_phases: [],
          rsi_review: { level: 1, status: "sandbox_passed", findings: [], reuse_escalations: [] },
          blocked_reason: null,
        });
        return;
      }
      sendJson({ error: "not_found" }, 404);
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    mcp = new HiveMcpServer(`http://127.0.0.1:${addr.port}`);
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("exposes all 47 tools (22 legacy + 12 Cortex/Self-Improve + 13 SOTA Phase 2) and 7 resources with zero foreign branding", () => {
    const toolNames = MCP_TOOLS.map((t) => t.name);
    expect(toolNames).toHaveLength(47);
    for (const name of [...LEGACY_22_TOOLS, ...CORTEX_10_TOOLS]) {
      expect(toolNames).toContain(name);
    }

    const resourceUris = MCP_RESOURCES.map((r) => r.uri);
    expect(resourceUris).toEqual([
      "hive://status",
      "hive://memory.md",
      "hive://egress-audit",
      "hive://graph",
      "hive://inbox",
      "hive://core-memory",
      "hive://preflight",
    ]);

    const blob = JSON.stringify({ MCP_TOOLS, MCP_RESOURCES }).toLowerCase();
    expect(blob).not.toContain("mapme");
  });

  it("dispatches every new Cortex tool and both new resources cleanly", async () => {
    const callTool = async (id: number, name: string, args: Record<string, unknown> = {}) => {
      const resp = await mcp.handleRequest({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name, arguments: args },
      });
      expect(resp?.error).toBeUndefined();
      return JSON.parse((resp?.result as { content: Array<{ text: string }> }).content[0].text);
    };

    expect((await callTool(1, "hive_turbo_recall", { query_text: "test" })).query_id).toBe("tq_mcp");
    expect((await callTool(2, "hive_graph_snapshot", { limit: 50 })).tenant_id).toBe("default");
    expect((await callTool(3, "hive_graph_layout", { iterations: 10 })).engine).toBe("blood");
    expect((await callTool(4, "hive_vault_sync", { vault_path: "/vault", dry_run: true })).dry_run).toBe(true);
    expect((await callTool(5, "hive_vault_canvas", { action: "export" })).spec).toBe("jsoncanvas-1.0");
    expect(
      (await callTool(6, "hive_vault_canvas", { action: "import", canvas: { nodes: [], edges: [] } }))
        .imported_nodes
    ).toBe(0);
    expect((await callTool(7, "hive_vault_bases", { format: "yaml" })).yaml).toContain("filters:");
    expect((await callTool(8, "hive_inbox_list", { status: "pending" })).total).toBe(0);
    expect((await callTool(9, "hive_inbox_decide", { item_id: "ibx_1", action: "promote" })).new_status).toBe(
      "accepted"
    );
    expect((await callTool(10, "hive_serendipity", { action: "list" })).bridges).toEqual([]);
    expect((await callTool(11, "hive_serendipity", { action: "discover", enqueue_to_inbox: true })).engine).toBe(
      "rust"
    );
    expect((await callTool(12, "hive_blood_status")).self_test_passed).toBe(true);
    expect((await callTool(121, "hive_self_improve_status")).mode).toBe("psi_first_rsi_l1_l2");
    expect((await callTool(122, "hive_self_improve_cycle", { rsi_level: 1 })).cycle.id).toBe("cyc_mcp");

    const graphRes = await mcp.handleRequest({
      jsonrpc: "2.0",
      id: 13,
      method: "resources/read",
      params: { uri: "hive://graph" },
    });
    expect(graphRes?.error).toBeUndefined();
    expect(JSON.parse((graphRes?.result as { contents: Array<{ text: string }> }).contents[0].text).engine).toBe(
      "rust"
    );

    const inboxRes = await mcp.handleRequest({
      jsonrpc: "2.0",
      id: 14,
      method: "resources/read",
      params: { uri: "hive://inbox" },
    });
    expect(inboxRes?.error).toBeUndefined();
    expect(JSON.parse((inboxRes?.result as { contents: Array<{ text: string }> }).contents[0].text).unread).toBe(0);
  });
});
