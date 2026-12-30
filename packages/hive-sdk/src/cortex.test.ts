import http from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HiveClient, HiveHttpError } from "./client.js";

const FORBIDDEN_QUERY_PARAMS = ["token", "api_key", "access_token", "bearer", "jwt", "auth"];

interface RecordedRequest {
  method: string;
  url: string;
  authorization?: string;
  tenantId?: string;
  body: string;
}

describe("HiveClient Cortex routes (Zod validation, Bearer auth, zero query tokens)", () => {
  let server: http.Server;
  let baseUrl: string;
  let client: HiveClient;
  const requests: RecordedRequest[] = [];
  let forceErrorStatus: number | null = null;
  let forceMalformedBlood = false;

  beforeAll(async () => {
    server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const body = Buffer.concat(chunks).toString("utf8");
      const rawUrl = req.url ?? "/";
      requests.push({
        method: req.method ?? "GET",
        url: rawUrl,
        authorization: req.headers.authorization,
        tenantId: req.headers["x-hive-tenant-id"] as string | undefined,
        body,
      });

      const parsedUrl = new URL(rawUrl, "http://127.0.0.1");
      if (forceErrorStatus !== null) {
        res.writeHead(forceErrorStatus, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "forced_error" }));
        return;
      }

      const sendJson = (obj: unknown, status = 200) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(obj));
      };

      if (req.method === "POST" && parsedUrl.pathname === "/v1/recall/turbo") {
        sendJson({
          query_id: "tq_1",
          tenant_id: "acme",
          engine: "blood",
          fusion: "rrf",
          rrf_k: 60,
          as_of: null,
          latency_ms: 1.42,
          signals: {
            availability: { vector: true, bm25: true, graph_ppr: true, recency: true, q_utility: true },
            active_weights: { vector: 0.4, bm25: 0.25, graph_ppr: 0.2, recency: 0.05, q_utility: 0.1 },
          },
          candidates_evaluated: { fts5_bm25: 10, hnsw_vector: 10, ppr_expanded: 8, union_total: 16 },
          hits: [
            {
              engram_id: "eng_1",
              kind: "insight",
              tier: "long",
              privacy_tier: "local_only",
              content: "Barnes-Hut quadtree reduces force step complexity.",
              score: 0.91,
              age_damp: null,
              ranks: { vector: 1, bm25: 1, graph_ppr: 2 },
              breakdown: { vector: 0.95, bm25: 0.9, graph_ppr: 0.8, recency: 0.99, q_utility: 0.82 },
              contributions: { vector: 0.38, bm25: 0.225, graph_ppr: 0.16, recency: 0.0495, q_utility: 0.082 },
              provenance: { source_id: "adr:cortex" },
            },
          ],
        });
        return;
      }

      if (req.method === "GET" && parsedUrl.pathname === "/v1/graph/snapshot") {
        sendJson({
          generated_at: "2026-12-29T13:30:00Z",
          tenant_id: "acme",
          as_of: null,
          total_nodes: 2,
          total_edges: 1,
          truncated: false,
          engine: "blood",
          nodes: [
            {
              id: "eng_1",
              tenant_id: "acme",
              title: "Quadtree",
              content_preview: "Barnes-Hut quadtree",
              kind: "insight",
              tier: "long",
              privacy_tier: "local_only",
              status: "trusted",
              q_value: 0.82,
              importance: 8,
              access_count: 16,
              radius: 14,
              tags: ["cortex"],
              cluster_id: 0,
              pinned: false,
              quarantined: false,
              invalidated: false,
              created_at: 1735478400,
              updated_at: 1735479000,
              valid_from: null,
              valid_until: null,
              superseded_by: null,
              vault_path: "wiki/insights/quadtree.md",
              x: 10,
              y: -12,
            },
          ],
          edges: [
            {
              id: "edge_1",
              source: "eng_1",
              target: "eng_2",
              edge_type: "wikilink",
              weight: 0.8,
              confirmed: true,
              invalidated: false,
              pheromone: 0.5,
            },
          ],
          clusters: [{ cluster_id: 0, label: "cortex", node_count: 1, centroid_x: 10, centroid_y: -12 }],
        });
        return;
      }

      if (req.method === "POST" && parsedUrl.pathname === "/v1/graph/layout") {
        sendJson({
          engine: "blood",
          iterations_run: 60,
          final_alpha: 0.05,
          elapsed_ms: 2.1,
          node_count: 1,
          edge_count: 0,
          positions: { eng_1: { x: 0, y: 0, vx: 0, vy: 0, pinned: true } },
          bounds: { min_x: -10, max_x: 10, min_y: -10, max_y: 10 },
        });
        return;
      }

      if (req.method === "POST" && parsedUrl.pathname === "/v1/vault/sync") {
        sendJson({
          direction: "bidirectional",
          dry_run: true,
          tenant_id: "acme",
          vault_path: "/vault",
          imported_notes: 1,
          exported_notes: 2,
          updated_notes: 0,
          skipped_unchanged: 1,
          wikilinks_resolved: 3,
          wikilinks_unresolved: 0,
          edges_mirrored: 1,
          credentials_redacted: 0,
          canvas_written: "HiveCortex.canvas",
          bases_written: "HiveCortex.base",
          warnings: [],
        });
        return;
      }

      if (req.method === "GET" && parsedUrl.pathname === "/v1/vault/canvas") {
        const canvas = {
          nodes: [{ id: "a1b2c3d4e5f60718", type: "file", file: "wiki/a.md", x: 0, y: 0, width: 320, height: 180 }],
          edges: [],
        };
        if (parsedUrl.searchParams.get("format") === "json") {
          sendJson(canvas);
        } else {
          sendJson({
            spec: "jsoncanvas-1.0",
            tenant_id: "acme",
            generated_at: "2026-12-29T13:30:00Z",
            validation: { valid: true, node_count: 1, edge_count: 0, group_count: 0 },
            canvas,
          });
        }
        return;
      }

      if (req.method === "POST" && parsedUrl.pathname === "/v1/vault/canvas") {
        sendJson({ imported_nodes: 1, imported_edges: 0, engram_ids: ["eng_new"] });
        return;
      }

      if (req.method === "GET" && parsedUrl.pathname === "/v1/vault/bases") {
        const yaml = "filters:\n  and:\n    - 'file.ext == \"md\"'\n";
        if (parsedUrl.searchParams.get("format") === "yaml") {
          res.writeHead(200, { "content-type": "text/yaml" });
          res.end(yaml);
        } else {
          sendJson({
            spec: "obsidian-bases-1.0",
            tenant_id: "acme",
            generated_at: "2026-12-29T13:30:00Z",
            filename: "HiveCortex.base",
            views: ["Active Engrams"],
            yaml,
          });
        }
        return;
      }

      if (req.method === "GET" && parsedUrl.pathname === "/v1/inbox") {
        sendJson({
          tenant_id: "acme",
          total: 1,
          unread: 1,
          offset: 0,
          limit: 30,
          counts: { discovery: 1, memory: 0, link: 0, contradiction: 0 },
          items: [
            {
              id: "ibx_001",
              tenant_id: "acme",
              category: "discovery",
              status: "pending",
              title: "Bridge candidate",
              summary: "Connects cluster 0 and 1",
              confidence: 0.84,
              created_at: 1735478400,
              updated_at: 1735478400,
              snoozed_until: null,
              engram_ids: ["eng_1", "eng_2"],
              allowed_actions: ["approve", "reject", "snooze"],
              evidence_sha256: "a".repeat(64),
              payload: {},
            },
          ],
        });
        return;
      }

      if (req.method === "POST" && parsedUrl.pathname === "/v1/inbox/ibx_001/decide") {
        sendJson({
          id: "ibx_001",
          action: "approve",
          new_status: "accepted",
          affected_engram_ids: ["eng_1", "eng_2"],
          created_engram_id: null,
          decided_by: "operator",
          decided_at: 1735479100,
        });
        return;
      }

      if ((req.method === "GET" || req.method === "POST") && parsedUrl.pathname === "/v1/serendipity") {
        sendJson({
          generated_at: "2026-12-29T13:30:00Z",
          tenant_id: "acme",
          engine: "rust",
          enqueued_inbox_ids: req.method === "POST" ? ["ibx_002"] : [],
          bridges: [
            {
              id: "brg_1",
              mode: "bridge",
              score: 0.79,
              graph_distance: 4,
              source_cluster: 0,
              target_cluster: 1,
              shared_terms: ["quadtree", "latency"],
              title: "Cluster 0 ↔ Cluster 1",
              summary: "Deterministic bridge",
              why_now: "Shared domain terms across distance 4.",
              limitations: ["No LLM verified semantic compatibility."],
              evidence: [
                { engram_id: "eng_1", quote: "Quadtree layout", content_sha256: "b".repeat(64), tier: "long" },
              ],
            },
          ],
        });
        return;
      }

      if (req.method === "GET" && parsedUrl.pathname === "/v1/blood/status") {
        if (forceMalformedBlood) {
          sendJson({ enabled: "yes" });
          return;
        }
        sendJson({
          enabled: true,
          active_backend: "blood",
          engine: "hive-blood-engine",
          engine_version: "0.1.0",
          protocol: "ndjson-v1",
          blood_compiler_version: "blood 0.0.26",
          accelerator_binary: "/tmp/hive-blood-engine",
          accelerator_sha256: "c".repeat(64),
          self_test_passed: true,
          fallback_reason: null,
          capabilities: ["batch_hamming", "batch_cosine_i8", "rerank", "layout", "stats"],
          stats: {
            requests: 12,
            reranks: 4,
            batch_cosine_i8: 3,
            batch_hamming: 2,
            layouts: 3,
            fallback_calls: 0,
            errors: 0,
            avg_latency_ms: 0.35,
            uptime_ms: 5000,
            last_error: null,
          },
        });
        return;
      }

      if (req.method === "GET" && parsedUrl.pathname === "/v1/self-improve/status") {
        sendJson({
          ok: true,
          mode: "psi_first_rsi_l1_l2",
          psi_enabled: true,
          rsi_max_level: 2,
          go_required_gates: ["weight_rewrite", "aide_squared", "live_production", "wallet", "credentials"],
          cycles_total: 1,
          pending_proposals: 1,
          reuse_candidates: [{ key: "deploy_check", count: 3, stage: "skill", recommendation: "promote_to_skill" }],
          last_cycle: { id: "cyc_1" },
          undo_archive_count: 1,
        });
        return;
      }

      if (req.method === "POST" && parsedUrl.pathname === "/v1/self-improve/cycle") {
        const parsedBody = JSON.parse(body || "{}") as {
          rsi_level?: number;
          action_kind?: string;
          explicit_go?: boolean;
          cost_cap_usd?: number;
        };
        if ((parsedBody.rsi_level ?? 1) > 2 || (parsedBody.action_kind === "weight_rewrite" && !parsedBody.explicit_go)) {
          sendJson({ ok: false, blocked_reason: "explicit_go_and_cost_cap_required" }, 403);
          return;
        }
        sendJson({
          ok: true,
          cycle: { id: "cyc_2" },
          psi_phases: [
            {
              phase: "guided_exploration",
              status: "completed",
              candidates_found: 2,
              quality_score: 0.85,
              archived_count: 0,
              summary: "ok",
            },
          ],
          rsi_review: { level: 1, status: "sandbox_passed", findings: [], reuse_escalations: [] },
          blocked_reason: null,
        });
        return;
      }

      sendJson({ error: "not_found" }, 404);
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}`;
    client = new HiveClient(baseUrl, { apiToken: "hive_ent_secret_test", tenantId: "acme" });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("calls all 10 Cortex routes with Zod validation, Bearer header only, and safe privacy defaults", async () => {
    requests.length = 0;

    const turbo = await client.turboRecall({ query_text: "quadtree layout" });
    expect(turbo.fusion).toBe("rrf");
    expect(turbo.hits).toHaveLength(1);
    const turboBody = JSON.parse(requests[0].body);
    expect(turboBody.include_peers).toBe(false);

    const snap = await client.graphSnapshot({ limit: 500, tier: "long", include_layout: true });
    expect(snap.nodes).toHaveLength(1);
    expect(snap.edges[0].edge_type).toBe("wikilink");

    const layout = await client.graphLayout({ iterations: 60, theta: 0.9, prefer_blood: true });
    expect(layout.positions.eng_1.pinned).toBe(true);

    const sync = await client.vaultSync({ vault_path: "/vault", dry_run: true });
    expect(sync.canvas_written).toBe("HiveCortex.canvas");
    const syncReqBody = JSON.parse(requests[3].body);
    expect(syncReqBody.default_privacy_tier).toBe("local_only");

    const canvasEnv = await client.vaultCanvas({ group_by: "tier" });
    expect(canvasEnv.spec).toBe("jsoncanvas-1.0");
    const canvasRaw = await client.vaultCanvas({ format: "json" });
    expect(canvasRaw.nodes).toHaveLength(1);
    const canvasImp = await client.importVaultCanvas({ canvas: canvasRaw });
    expect(canvasImp.imported_nodes).toBe(1);

    const basesEnv = await client.vaultBases({ preset: "tier_kanban" });
    expect(basesEnv.filename).toBe("HiveCortex.base");
    const basesYaml = await client.vaultBases({ format: "yaml" });
    expect(basesYaml).toContain("filters:");

    const inbox = await client.inboxList({ status: "pending", limit: 30 });
    expect(inbox.unread).toBe(1);
    const dec = await client.inboxDecide("ibx_001", { action: "approve", reason: "verified" });
    expect(dec.new_status).toBe("accepted");

    const serList = await client.serendipity({ mode: "bridge", limit: 5 });
    expect(serList.bridges).toHaveLength(1);
    const serDisc = await client.discoverSerendipity({ anchor_ids: ["eng_1"], enqueue_to_inbox: true });
    expect(serDisc.enqueued_inbox_ids).toEqual(["ibx_002"]);

    const blood = await client.bloodStatus();
    expect(blood.protocol).toBe("ndjson-v1");
    expect(blood.self_test_passed).toBe(true);

    const siStatus = await client.selfImproveStatus();
    expect(siStatus.mode).toBe("psi_first_rsi_l1_l2");
    expect(siStatus.rsi_max_level).toBe(2);

    const siCycle = await client.selfImproveCycle({ run_psi: true, run_rsi: true, rsi_level: 1 });
    expect(siCycle.ok).toBe(true);
    expect(siCycle.psi_phases[0].phase).toBe("guided_exploration");

    await expect(
      client.selfImproveCycle({ action_kind: "weight_rewrite", rsi_level: 3 })
    ).rejects.toMatchObject({ name: "HiveHttpError", status: 403 });

    for (const r of requests) {
      expect(r.authorization).toBe("Bearer hive_ent_secret_test");
      expect(r.tenantId).toBe("acme");
      const u = new URL(r.url, "http://127.0.0.1");
      for (const bad of FORBIDDEN_QUERY_PARAMS) {
        expect(u.searchParams.has(bad)).toBe(false);
      }
      expect(r.url).not.toContain("hive_ent_secret_test");
    }
  });

  it("propagates HTTP errors as HiveHttpError and fails closed on malformed responses", async () => {
    forceErrorStatus = 403;
    try {
      await expect(client.bloodStatus()).rejects.toMatchObject({
        name: "HiveHttpError",
        status: 403,
      });
      await expect(client.vaultBases({ format: "yaml" })).rejects.toBeInstanceOf(HiveHttpError);
    } finally {
      forceErrorStatus = null;
    }

    forceMalformedBlood = true;
    try {
      await expect(client.bloodStatus()).rejects.toThrow();
    } finally {
      forceMalformedBlood = false;
    }
  });
});
