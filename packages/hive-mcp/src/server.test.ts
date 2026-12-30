import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawn, ChildProcess } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HiveClient } from "@hive-mind/sdk";
import { HiveMcpServer } from "./server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const hivedBin = path.join(repoRoot, "target", "debug", "hived");

async function waitForHealth(client: HiveClient, timeoutMs = 8000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const h = await client.health();
      if (h.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error("hived did not become healthy in time");
}

describe("HiveMcpServer live JSON-RPC integration against hived", () => {
  let proc: ChildProcess;
  const hivedUrl = "http://127.0.0.1:17721";
  let mcp: HiveMcpServer;

  beforeAll(async () => {
    proc = spawn(hivedBin, ["--node-id", "mcp-live-node", "--port", "17721"], {
      stdio: "ignore",
    });
    await waitForHealth(new HiveClient(hivedUrl));
    mcp = new HiveMcpServer(hivedUrl);
  });

  afterAll(() => {
    proc?.kill("SIGTERM");
  });

  it("handles MCP initialize, tools/list, ingest, hard-switch, recall, forage, and MEMORY.md resource", async () => {
    const init = await mcp.handleRequest({ jsonrpc: "2.0", id: 1, method: "initialize" });
    expect((init?.result as Record<string, unknown>).protocolVersion).toBe("2024-11-05");

    const tools = await mcp.handleRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const toolNames = ((tools?.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name);
    expect(toolNames).toContain("hive_ingest");
    expect(toolNames).toContain("hive_recall");
    expect(toolNames).toContain("hive_forage");
    expect(toolNames).toContain("hive_immune_vaccine");
    expect(toolNames).toContain("hive_federation_audit");

    // Ingest via MCP tool
    const ingResp = await mcp.handleRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "hive_ingest",
        arguments: {
          content: "MCP server connects agents directly to sovereign HIVE MIND nodes",
          kind: "fact",
          tier: "short",
          privacy_tier: "local_only",
          tags: ["mcp", "hive"],
          importance: 8,
        },
      },
    });
    const ingData = JSON.parse(
      (ingResp?.result as { content: Array<{ text: string }> }).content[0].text
    );
    expect(ingData.id).toBeTruthy();

    // Hard-switch to Perm via MCP tool
    await mcp.handleRequest({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "hive_hard_switch",
        arguments: { engram_id: ingData.id, target: "perm", lock: true, reason: "mcp_pin" },
      },
    });

    // Run mock Forager Bee swarm via MCP tool
    const forageResp = await mcp.handleRequest({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "hive_forage",
        arguments: {
          query: "federated agent memory spreading activation embedding inversion quorum",
          mode: "mock",
          max_foragers: 24,
        },
      },
    });
    const forageData = JSON.parse(
      (forageResp?.result as { content: Array<{ text: string }> }).content[0].text
    );
    expect(forageData.admissionReport.quarantined_injections).toBe(4);
    expect(forageData.admissionReport.admitted).toBeGreaterThanOrEqual(5);

    // Read hive://memory.md resource
    const mdResp = await mcp.handleRequest({
      jsonrpc: "2.0",
      id: 6,
      method: "resources/read",
      params: { uri: "hive://memory.md" },
    });
    const mdText = (mdResp?.result as { contents: Array<{ text: string }> }).contents[0].text;
    expect(mdText).toContain("MCP server connects agents directly");

    // Verify local-only default & hive_federation_audit / hive://egress-audit resource
    const auditResp = await mcp.handleRequest({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "hive_federation_audit", arguments: { limit: 20 } },
    });
    const auditData = JSON.parse(
      (auditResp?.result as { content: Array<{ text: string }> }).content[0].text
    );
    expect(auditData.federation_policy.mode).toBe("local_only");
    expect(auditData.federation_policy.allow_peer_recall).toBe(false);
    expect(auditData.total_bytes_sent).toBe(0);

    const egressRes = await mcp.handleRequest({
      jsonrpc: "2.0",
      id: 8,
      method: "resources/read",
      params: { uri: "hive://egress-audit" },
    });
    const egressJson = JSON.parse(
      (egressRes?.result as { contents: Array<{ text: string }> }).contents[0].text
    );
    expect(egressJson.federation_policy.strip_query_metadata).toBe(true);
  });

  it("supports v1.2.0 commercial MCP tools (inspect, mutate, contradictions, provenance, ROI, migration)", async () => {
    const callTool = async (id: number, name: string, args: Record<string, unknown>) => {
      const resp = await mcp.handleRequest({
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: { name, arguments: args },
      });
      expect(resp?.error).toBeUndefined();
      return JSON.parse((resp?.result as { content: Array<{ text: string }> }).content[0].text);
    };

    const a = await callTool(20, "hive_ingest", {
      content: "MCP production telemetry uses OpenTelemetry collector on port 4317",
      tier: "long",
      privacy_tier: "local_only",
      tags: ["otel", "production"],
      source_id: "adr:otel-2025",
      source_type: "file",
      location: "docs/adr/otel.md#L12",
    });
    const b = await callTool(21, "hive_ingest", {
      content: "MCP production telemetry must never use OpenTelemetry; send directly to StatsD on port 8125",
      tier: "long",
      privacy_tier: "local_only",
      tags: ["otel", "production"],
      source_id: "adr:statsd-2026",
      source_type: "file",
      location: "docs/adr/statsd.md#L8",
    });

    // Recall carries consistent structured provenance & score breakdown
    const rec = await callTool(22, "hive_recall", { query_text: "MCP production telemetry port 4317", top_k: 5 });
    const hitA = rec.winners.find((w: Record<string, unknown>) => w.engram_id === a.id);
    expect(hitA).toBeTruthy();
    expect(hitA.provenance.source_id).toBe("adr:otel-2025");
    expect(hitA.provenance.verification_status).toBe("recorded_origin_unverified_truth");
    expect(hitA.score_breakdown.contributions.length).toBe(12);

    // Server-side inspect + single-engram inspection
    const inspPage = await callTool(23, "hive_inspect", { q: "OpenTelemetry", limit: 10 });
    expect(inspPage.total_matching).toBeGreaterThanOrEqual(2);
    const inspDetail = await callTool(24, "hive_inspect", { engram_id: a.id });
    expect(inspDetail.summary.provenance.location).toBe("docs/adr/otel.md#L12");

    // Contradiction scan + resolve (retain_both)
    const scanned = await callTool(25, "hive_contradictions", { action: "scan" });
    expect(scanned.length).toBeGreaterThanOrEqual(1);
    const resolved = await callTool(26, "hive_resolve_contradiction", {
      contradiction_id: scanned[0].id,
      action: "retain_both",
      note: "distinct telemetry pipelines",
    });
    expect(resolved.status).toBe("retained_both");

    // Provenance chain + source revocation
    const chain = await callTool(27, "hive_provenance", { action: "chain", engram_id: a.id });
    expect(chain.length).toBe(1);
    const rev = await callTool(28, "hive_provenance", {
      action: "revoke_source",
      source_id: "adr:otel-2025",
      reason: "superseded_spec",
    });
    expect(rev.affected_engram_ids).toContain(a.id);

    // ROI & Migration export/dry-run
    const roi = await callTool(29, "hive_roi_report", { format: "json" });
    expect(roi.pricing.effective_date).toBeTruthy();
    const exp = await callTool(30, "hive_migrate", { action: "export", format: "hive_portable_v1" });
    expect(exp.credentials_excluded).toBe(true);
    expect(exp.payload).not.toContain("adr:otel-2025");
    expect(exp.payload).toContain(b.id);

    // v2.0.2 + Cortex + Self-Improve + SOTA Phase 2 MCP tools (47 tools total, 7 resources total)
    const toolsList = await mcp.handleRequest({ jsonrpc: "2.0", id: 31, method: "tools/list" });
    const allToolNames = (toolsList?.result as { tools: Array<{ name: string }> }).tools.map((t) => t.name);
    expect(allToolNames.length).toBe(47);
    expect(allToolNames).toContain("hive_enterprise_audit");
    expect(allToolNames).toContain("hive_fleet_status");
    expect(allToolNames).toContain("hive_learning_analytics");
    expect(allToolNames).toContain("hive_marketplace");
    expect(allToolNames).toContain("hive_turbo_recall");
    expect(allToolNames).toContain("hive_graph_snapshot");
    expect(allToolNames).toContain("hive_graph_layout");
    expect(allToolNames).toContain("hive_vault_sync");
    expect(allToolNames).toContain("hive_vault_canvas");
    expect(allToolNames).toContain("hive_vault_bases");
    expect(allToolNames).toContain("hive_inbox_list");
    expect(allToolNames).toContain("hive_inbox_decide");
    expect(allToolNames).toContain("hive_serendipity");
    expect(allToolNames).toContain("hive_blood_status");
    expect(allToolNames).toContain("hive_self_improve_status");
    expect(allToolNames).toContain("hive_self_improve_cycle");
    expect(allToolNames).toContain("hive_ingest_conversation");
    expect(allToolNames).toContain("hive_core_memory_list");
    expect(allToolNames).toContain("hive_context_pack");
    expect(allToolNames).toContain("hive_preflight_route");
    expect(allToolNames).toContain("hive_preflight_check");
    expect(allToolNames).toContain("hive_self_improve_archive");
    expect(allToolNames).toContain("hive_self_improve_restore");

    const resList = await mcp.handleRequest({ jsonrpc: "2.0", id: 311, method: "resources/list" });
    const allResUris = (resList?.result as { resources: Array<{ uri: string }> }).resources.map((r) => r.uri);
    expect(allResUris.length).toBe(7);
    expect(allResUris).toContain("hive://graph");
    expect(allResUris).toContain("hive://inbox");
    expect(allResUris).toContain("hive://core-memory");
    expect(allResUris).toContain("hive://preflight");

    const auditVer = await callTool(32, "hive_enterprise_audit", { action: "verify" });
    expect(auditVer.verified).toBe(true);
    const fleetDrift = await callTool(33, "hive_fleet_status", { action: "drift" });
    expect(fleetDrift.total_enrolled).toBe(0);
    const learning = await callTool(34, "hive_learning_analytics", { k_min: 1 });
    expect(learning.k_anonymity_threshold).toBe(5);
    const mkt = await callTool(35, "hive_marketplace", { action: "list" });
    expect((mkt.catalog as unknown[]).length).toBe(5);
    const installed = await callTool(36, "hive_marketplace", {
      action: "install",
      integration_id: "claude-code-enterprise",
    });
    expect(installed.enabled).toBe(true);

    // M4: author_agent passed alone without source_id/location MUST be preserved
    const authorOnly = await callTool(37, "hive_ingest", {
      content: "Author-only MCP provenance preservation test",
      tier: "short",
      author_agent: "specialist-reviewer-9",
    });
    const authorDetail = await callTool(38, "hive_inspect", { engram_id: authorOnly.id });
    expect(authorDetail.summary.provenance.author_agent).toBe("specialist-reviewer-9");
  });
});
