import http from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHiveMemoryTools, prepareHiveSystemContext } from "./ai-sdk.js";
import { HiveClient, HiveHttpError } from "./client.js";

const FORBIDDEN_QUERY_PARAMS = ["token", "api_key", "access_token", "bearer", "jwt", "auth"];

describe("Vercel AI SDK adapter (createHiveMemoryTools + prepareHiveSystemContext)", () => {
  let server: http.Server;
  let client: HiveClient;
  const seen: Array<{ method: string; url: string; auth?: string; body: string }> = [];
  let forceUnauthorized = false;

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
      if (forceUnauthorized) {
        send({ error: "unauthorized" }, 401);
        return;
      }
      if (req.method === "POST" && u.pathname === "/v1/context/pack") {
        const reqBody = JSON.parse(body || "{}") as { token_budget?: number };
        const budget = reqBody.token_budget ?? 4000;
        send({
          tenant_id: "acme",
          token_budget: budget,
          tokens_used: Math.min(180, budget),
          sections: { preflight_tokens: 40, core_memory_tokens: 60, recalled_tokens: 80 },
          included_engram_ids: ["eng_1"],
          omitted_engram_ids: ["eng_2"],
          compiled_prompt: "<hive-context>grounded</hive-context>",
        });
        return;
      }
      if (req.method === "POST" && u.pathname === "/v1/recall/turbo") {
        send({
          query_id: "tq_ai",
          tenant_id: "acme",
          engine: "blood_ffi",
          fusion: "rrf",
          rrf_k: 60,
          as_of: null,
          latency_ms: 0.21,
          signals: {
            availability: { vector: true, bm25: true, graph_ppr: true, recency: true, q_utility: true },
            active_weights: { vector: 0.4, bm25: 0.25, graph_ppr: 0.2, recency: 0.05, q_utility: 0.1 },
          },
          candidates_evaluated: { fts5_bm25: 5, hnsw_vector: 5, ppr_expanded: 2, union_total: 6 },
          hits: [],
        });
        return;
      }
      if (req.method === "POST" && u.pathname === "/v1/ingest/conversation") {
        send({
          session_id: "ai-s1",
          tenant_id: "acme",
          extractor_used: "deterministic",
          dry_run: false,
          actions: [],
          counts: { add: 1, update: 0, supersede: 0, noop: 0, quarantined: 0 },
        });
        return;
      }
      if (req.method === "POST" && u.pathname === "/v1/preflight/check") {
        send({
          allowed: false,
          fail_closed: true,
          rule_id: "spend",
          reuse_asset: { id: "openai_acct", name: "OpenAI", desc: "Existing key", key_ref: "op://vault/openai" },
          message: "BLOCKED: negation detected — explicit GO required",
        });
        return;
      }
      if (req.method === "GET" && u.pathname === "/v1/core-memory/persona") {
        send({
          tenant_id: "acme",
          block: "persona",
          content: "Be concise.",
          max_chars: 4000,
          version: 1,
          read_only: false,
          updated_by: "op",
          updated_at: 1735564800,
          content_sha256: "a".repeat(64),
        });
        return;
      }
      send({ error: "not_found" }, 404);
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    client = new HiveClient(`http://127.0.0.1:${addr.port}`, {
      apiToken: "hive_ent_aisdk_tok",
      tenantId: "acme",
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("validates Zod schemas, forwards Preflight denials, enforces context budget, and emits zero query tokens", async () => {
    seen.length = 0;
    const tools = createHiveMemoryTools(client, {
      sessionId: "ai-s1",
      defaultTokenBudget: 256,
      includeCoreBlocks: ["persona"],
    });

    expect(Object.keys(tools)).toEqual([
      "hive_context_pack",
      "hive_turbo_recall",
      "hive_ingest_conversation",
      "hive_preflight_check",
      "hive_core_memory_get",
    ]);

    expect(() => tools.hive_turbo_recall.parameters.parse({ query_text: "" })).toThrow();

    const sys = await prepareHiveSystemContext(client, "deploy migrations", {
      sessionId: "ai-s1",
      defaultTokenBudget: 150,
    });
    expect(sys.tokensUsed).toBeLessThanOrEqual(sys.tokenBudget);
    expect(sys.systemPrompt).toContain("<hive-context>");
    expect(sys.includedEngramIds).toEqual(["eng_1"]);

    const packed = await tools.hive_context_pack.execute({ query_text: "deploy migrations" });
    expect(packed.token_budget).toBe(256);

    const recalled = await tools.hive_turbo_recall.execute({
      query_text: "postgres migration",
      include_peers: false,
    });
    expect(recalled.engine).toBe("blood_ffi");
    expect(JSON.parse(seen[2].body).include_peers).toBe(false);

    const ingested = await tools.hive_ingest_conversation.execute({
      turns: [{ role: "user", content: "Switched to PostgreSQL 16." }],
      extractor: "auto",
      privacy_tier: "local_only",
    });
    expect(ingested.counts.add).toBe(1);
    expect(JSON.parse(seen[3].body).privacy_tier).toBe("local_only");

    const checked = await tools.hive_preflight_check.execute({
      tool_name: "mcp__openai__create_api_key",
      arguments: {},
      user_message: "don't buy it yet",
    });
    expect(checked.allowed).toBe(false);
    expect(checked.fail_closed).toBe(true);
    expect(checked.rule_id).toBe("spend");

    const persona = await tools.hive_core_memory_get.execute({ block: "persona" });
    expect(persona.block).toBe("persona");

    for (const r of seen) {
      expect(r.auth).toBe("Bearer hive_ent_aisdk_tok");
      const u = new URL(r.url, "http://127.0.0.1");
      for (const bad of FORBIDDEN_QUERY_PARAMS) expect(u.searchParams.has(bad)).toBe(false);
    }
  });

  it("propagates HTTP 401 errors cleanly as HiveHttpError", async () => {
    forceUnauthorized = true;
    try {
      await expect(prepareHiveSystemContext(client, "test")).rejects.toBeInstanceOf(HiveHttpError);
    } finally {
      forceUnauthorized = false;
    }
  });
});
