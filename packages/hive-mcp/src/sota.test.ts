import http from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HiveMcpServer, MCP_RESOURCES, MCP_TOOLS } from "./server.js";

const SOTA_13_TOOLS = [
  "hive_ingest_conversation",
  "hive_core_memory_list",
  "hive_core_memory_get",
  "hive_core_memory_put",
  "hive_core_memory_history",
  "hive_context_pack",
  "hive_preflight_route",
  "hive_preflight_check",
  "hive_preflight_record",
  "hive_preflight_inventory_get",
  "hive_preflight_inventory_put",
  "hive_self_improve_archive",
  "hive_self_improve_restore",
];

describe("HiveMcpServer Phase 2 SOTA tools & resources", () => {
  let server: http.Server;
  let mcp: HiveMcpServer;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://127.0.0.1");
      const send = (obj: unknown) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(obj));
      };
      if (u.pathname === "/v1/ingest/conversation") {
        send({
          session_id: "s1",
          tenant_id: "default",
          extractor_used: "deterministic",
          dry_run: false,
          actions: [],
          counts: { add: 1, update: 0, supersede: 0, noop: 0, quarantined: 0 },
        });
        return;
      }
      if (u.pathname === "/v1/core-memory") {
        send([{ tenant_id: "default", block: "persona", content: "HIVE", max_chars: 4000, version: 1, read_only: false, updated_by: "sys", updated_at: 1, content_sha256: "a".repeat(64) }]);
        return;
      }
      if (u.pathname === "/v1/core-memory/persona") {
        send({ tenant_id: "default", block: "persona", content: "HIVE", max_chars: 4000, version: 1, read_only: false, updated_by: "sys", updated_at: 1, content_sha256: "a".repeat(64) });
        return;
      }
      if (u.pathname === "/v1/core-memory/persona/history") {
        send([{ version: 1, content: "HIVE", content_sha256: "a".repeat(64), updated_by: "sys", updated_at: 1, reason: "init" }]);
        return;
      }
      if (u.pathname === "/v1/context/pack") {
        send({ tenant_id: "default", token_budget: 1000, tokens_used: 100, sections: { preflight_tokens: 0, core_memory_tokens: 50, recalled_tokens: 50 }, included_engram_ids: [], omitted_engram_ids: [], compiled_prompt: "<hive-context/>" });
        return;
      }
      if (u.pathname === "/v1/preflight/route") {
        send({ session_id: "s1", turn_sha256: "b".repeat(64), engine: "blood_ffi", elapsed_ms: 0.1, picks: [], rules: [], block: "<hive-preflight/>" });
        return;
      }
      if (u.pathname === "/v1/preflight/check") {
        send({ allowed: true, fail_closed: true, rule_id: null, reuse_asset: null, message: "ok" });
        return;
      }
      if (u.pathname === "/v1/preflight/record") {
        send({ status: "recorded", asset: null, inbox_item_id: null });
        return;
      }
      if (u.pathname === "/v1/preflight/inventory") {
        send({ tenant_id: "default", assets: [], rules: [] });
        return;
      }
      if (u.pathname === "/v1/self-improve/archive") {
        send({ tenant_id: "default", count: 0, archives: [] });
        return;
      }
      if (u.pathname === "/v1/self-improve/restore/arc_1") {
        send({ ok: true, id: "arc_1", target_kind: "memory", target_key: "eng_1", restored_at: 2 });
        return;
      }
      res.writeHead(404);
      res.end("{}");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    mcp = new HiveMcpServer(`http://127.0.0.1:${addr.port}`);
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("exposes 47 total tools and 7 total resources with zero foreign branding", () => {
    const names = MCP_TOOLS.map((t) => t.name);
    expect(names).toHaveLength(47);
    for (const n of SOTA_13_TOOLS) expect(names).toContain(n);

    const uris = MCP_RESOURCES.map((r) => r.uri);
    expect(uris).toHaveLength(7);
    expect(uris).toContain("hive://core-memory");
    expect(uris).toContain("hive://preflight");
    expect(JSON.stringify({ MCP_TOOLS, MCP_RESOURCES }).toLowerCase()).not.toContain("mapme");
  });

  it("dispatches all 13 Phase 2 tools and both new resources cleanly", async () => {
    const call = async (id: number, name: string, args: Record<string, unknown> = {}) => {
      const resp = await mcp.handleRequest({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
      expect(resp?.error).toBeUndefined();
      return JSON.parse((resp?.result as { content: Array<{ text: string }> }).content[0].text);
    };

    expect((await call(1, "hive_ingest_conversation", { session_id: "s1", turns: [{ role: "user", content: "hi" }] })).counts.add).toBe(1);
    expect(await call(2, "hive_core_memory_list")).toHaveLength(1);
    expect((await call(3, "hive_core_memory_get", { block: "persona" })).block).toBe("persona");
    expect((await call(4, "hive_core_memory_put", { block: "persona", content: "HIVE" })).version).toBe(1);
    expect(await call(5, "hive_core_memory_history", { block: "persona" })).toHaveLength(1);
    expect((await call(6, "hive_context_pack", { query_text: "db", token_budget: 1000 })).token_budget).toBe(1000);
    expect((await call(7, "hive_preflight_route", { session_id: "s1", message: "test" })).engine).toBe("blood_ffi");
    expect((await call(8, "hive_preflight_check", { session_id: "s1", tool_name: "read" })).allowed).toBe(true);
    expect((await call(9, "hive_preflight_record", { session_id: "s1", tool_name: "signup", kind: "account", name: "Fly", service: "fly" })).status).toBe("recorded");
    expect((await call(10, "hive_preflight_inventory_get")).assets).toEqual([]);
    expect((await call(11, "hive_preflight_inventory_put", { assets: [] })).rules).toEqual([]);
    expect((await call(12, "hive_self_improve_archive")).count).toBe(0);
    expect((await call(13, "hive_self_improve_restore", { id: "arc_1" })).ok).toBe(true);

    for (const uri of ["hive://core-memory", "hive://preflight"]) {
      const r = await mcp.handleRequest({ jsonrpc: "2.0", id: 20, method: "resources/read", params: { uri } });
      expect(r?.error).toBeUndefined();
    }
  });
});
