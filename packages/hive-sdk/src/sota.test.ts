import http from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HiveClient } from "./client.js";

const FORBIDDEN_QUERY_PARAMS = ["token", "api_key", "access_token", "bearer", "jwt", "auth"];

describe("HiveClient Phase 2 SOTA routes (Zod validation, Bearer auth, zero query tokens)", () => {
  let server: http.Server;
  let client: HiveClient;
  const seen: Array<{ method: string; url: string; auth?: string; body: string }> = [];
  let forceConflict = false;

  beforeAll(async () => {
    server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const body = Buffer.concat(chunks).toString("utf8");
      const rawUrl = req.url ?? "/";
      seen.push({ method: req.method ?? "GET", url: rawUrl, auth: req.headers.authorization, body });
      const u = new URL(rawUrl, "http://127.0.0.1");
      const send = (obj: unknown, status = 200) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(obj));
      };

      if (req.method === "POST" && u.pathname === "/v1/ingest/conversation") {
        send({
          session_id: "sess_1",
          tenant_id: "acme",
          extractor_used: "deterministic",
          dry_run: false,
          actions: [
            {
              op: "SUPERSEDE",
              engram_id: "eng_new",
              superseded_engram_id: "eng_old",
              kind: "fact",
              valid_from: 1735564800,
              content_preview: "Migrated to PostgreSQL 16.",
              reason: "TemporalSupersession",
            },
          ],
          counts: { add: 0, update: 0, supersede: 1, noop: 0, quarantined: 0 },
        });
        return;
      }
      if (req.method === "GET" && u.pathname === "/v1/core-memory") {
        send([
          {
            tenant_id: "acme",
            block: "operating_rules",
            content: "Use merge commits.",
            max_chars: 4000,
            version: 2,
            read_only: false,
            updated_by: "op",
            updated_at: 1735564800,
            content_sha256: "a".repeat(64),
          },
        ]);
        return;
      }
      if (req.method === "GET" && u.pathname === "/v1/core-memory/operating_rules") {
        send({
          tenant_id: "acme",
          block: "operating_rules",
          content: "Use merge commits.",
          max_chars: 4000,
          version: 2,
          read_only: false,
          updated_by: "op",
          updated_at: 1735564800,
          content_sha256: "a".repeat(64),
        });
        return;
      }
      if (req.method === "PUT" && u.pathname === "/v1/core-memory/operating_rules") {
        if (forceConflict) {
          send({ error: "version_conflict" }, 409);
          return;
        }
        send({
          tenant_id: "acme",
          block: "operating_rules",
          content: "Updated rule.",
          max_chars: 4000,
          version: 3,
          read_only: false,
          updated_by: "op",
          updated_at: 1735564900,
          content_sha256: "b".repeat(64),
        });
        return;
      }
      if (req.method === "GET" && u.pathname === "/v1/core-memory/operating_rules/history") {
        send([
          {
            version: 2,
            content: "Use merge commits.",
            content_sha256: "a".repeat(64),
            updated_by: "op",
            updated_at: 1735564800,
            reason: "initial",
          },
        ]);
        return;
      }
      if (req.method === "POST" && u.pathname === "/v1/context/pack") {
        send({
          tenant_id: "acme",
          token_budget: 2000,
          tokens_used: 410,
          sections: { preflight_tokens: 90, core_memory_tokens: 120, recalled_tokens: 200 },
          included_engram_ids: ["eng_1"],
          omitted_engram_ids: [],
          compiled_prompt: "<hive-context>packed</hive-context>",
        });
        return;
      }
      if (req.method === "POST" && u.pathname === "/v1/preflight/route") {
        send({
          session_id: "s1",
          turn_sha256: "c".repeat(64),
          engine: "blood_ffi",
          elapsed_ms: 0.19,
          picks: [{ id: "asset_1", kind: "account", line: "OpenAI", why: "alias" }],
          rules: [],
          block: "<hive-preflight/>",
        });
        return;
      }
      if (req.method === "POST" && u.pathname === "/v1/preflight/check") {
        send({
          allowed: false,
          fail_closed: true,
          rule_id: "owned",
          reuse_asset: { id: "asset_1", name: "OpenAI", desc: "Existing key", key_ref: "op://vault/openai" },
          message: "BLOCKED by HIVE MIND Preflight: reuse existing OpenAI key",
        });
        return;
      }
      if (req.method === "POST" && u.pathname === "/v1/preflight/record") {
        send({ status: "recorded", asset: { id: "asset_2" }, inbox_item_id: "ibx_9" });
        return;
      }
      if ((req.method === "GET" || req.method === "PUT") && u.pathname === "/v1/preflight/inventory") {
        send({ tenant_id: "acme", assets: [{ id: "asset_1" }], rules: [] });
        return;
      }
      if (req.method === "GET" && u.pathname === "/v1/self-improve/archive") {
        send({
          tenant_id: "acme",
          count: 1,
          archives: [
            {
              id: "arc_1",
              cycle_id: "cyc_1",
              target_kind: "memory",
              target_key: "eng_1",
              content_sha256: "d".repeat(64),
              reason: "dedup",
              created_at: 1735564800,
              restored_at: null,
            },
          ],
        });
        return;
      }
      if (req.method === "POST" && u.pathname === "/v1/self-improve/restore/arc_1") {
        send({ ok: true, id: "arc_1", target_kind: "memory", target_key: "eng_1", restored_at: 1735565000 });
        return;
      }
      send({ error: "not_found" }, 404);
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    client = new HiveClient(`http://127.0.0.1:${addr.port}`, {
      apiToken: "hive_ent_sota_tok",
      tenantId: "acme",
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("calls all 13 Phase 2 SOTA methods with Zod validation, Bearer auth, and zero query tokens", async () => {
    seen.length = 0;

    const conv = await client.ingestConversation({
      session_id: "sess_1",
      turns: [{ role: "user", content: "Migrated MySQL 8.0 to PostgreSQL 16." }],
    });
    expect(conv.counts.supersede).toBe(1);
    expect(JSON.parse(seen[0].body).privacy_tier).toBe("local_only");

    const list = await client.coreMemoryList();
    expect(Array.isArray(list) ? list : list.blocks).toHaveLength(1);
    const blk = await client.coreMemoryGet("operating_rules");
    expect(blk.version).toBe(2);
    const updated = await client.coreMemoryPut("operating_rules", {
      content: "Updated rule.",
      expected_version: 2,
    });
    expect(updated.version).toBe(3);
    const hist = await client.coreMemoryHistory("operating_rules");
    expect(Array.isArray(hist) ? hist : hist.history).toHaveLength(1);

    const packed = await client.contextPack({ query_text: "deploy db", token_budget: 2000, as_of: 1735564800 });
    expect(packed.tokens_used).toBeLessThanOrEqual(packed.token_budget);

    const routed = await client.preflightRoute({ session_id: "s1", message: "create openai key" });
    expect(routed.engine).toBe("blood_ffi");
    const checked = await client.preflightCheck({ session_id: "s1", tool_name: "mcp__openai__create_api_key" });
    expect(checked.allowed).toBe(false);
    expect(checked.fail_closed).toBe(true);
    const rec = await client.preflightRecord({
      session_id: "s1",
      tool_name: "mcp__fly__signup",
      kind: "account",
      name: "Fly",
      service: "fly",
      key_ref: "op://vault/fly",
    });
    expect(rec.status).toBe("recorded");
    const inv = await client.preflightInventoryGet();
    expect(inv.assets).toHaveLength(1);
    const invPut = await client.preflightInventoryPut({ assets: [{ id: "asset_1" }] });
    expect(invPut.assets).toHaveLength(1);

    const arc = await client.selfImproveArchive();
    expect(arc.count).toBe(1);
    const rest = await client.selfImproveRestore("arc_1");
    expect(rest.ok).toBe(true);

    for (const r of seen) {
      expect(r.auth).toBe("Bearer hive_ent_sota_tok");
      const u = new URL(r.url, "http://127.0.0.1");
      for (const bad of FORBIDDEN_QUERY_PARAMS) expect(u.searchParams.has(bad)).toBe(false);
    }
  });

  it("propagates HTTP 409 optimistic concurrency conflicts via HiveHttpError", async () => {
    forceConflict = true;
    try {
      await expect(
        client.coreMemoryPut("operating_rules", { content: "stale", expected_version: 1 })
      ).rejects.toMatchObject({ name: "HiveHttpError", status: 409 });
    } finally {
      forceConflict = false;
    }
  });
});
