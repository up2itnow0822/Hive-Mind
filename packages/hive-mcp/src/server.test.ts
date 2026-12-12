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
});
