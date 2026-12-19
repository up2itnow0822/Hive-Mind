import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawn, ChildProcess } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HiveClient } from "@hive-mind/sdk";
import { ForagerCoordinator } from "./coordinator.js";
import { assertSafePublicUrl } from "./forager.js";
import { MockWebNetwork } from "./mockWeb.js";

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
  throw new Error("hived did not start in time");
}

describe("ForagerCoordinator swarm + Waggle Dance + Rust Guard-Bee quarantine", () => {
  let proc: ChildProcess;
  const client = new HiveClient("http://127.0.0.1:17709");

  beforeAll(async () => {
    proc = spawn(hivedBin, ["--node-id", "forage-guard-node", "--port", "17709"], {
      stdio: "ignore",
    });
    await waitForHealth(client);
  });

  afterAll(() => {
    proc?.kill("SIGTERM");
  });

  it("dispatches 20+ foragers, triggers Waggle Dance, blocks 100% of prompt injections, and triangulates tiers", async () => {
    const mockWeb = new MockWebNetwork();
    const coord = new ForagerCoordinator({
      fetcher: mockWeb,
      searchProvider: mockWeb,
      config: {
        maxForagers: 30,
        maxConcurrency: 8,
        maxDepth: 2,
        waggleThreshold: 0.65,
      },
    });

    const result = await coord.runSwarm({
      query: "federated agent memory spreading activation embedding inversion quorum",
      hiveClient: client,
    });

    // Dispatched swarm across seeds + Waggle Dance follow-ups
    expect(result.foragersDispatched).toBeGreaterThanOrEqual(20);
    expect(result.barrenBranchesAborted).toBeGreaterThanOrEqual(10);
    expect(result.waggleDances.length).toBeGreaterThanOrEqual(1);

    // Every indirect prompt-injection trap page MUST be blocked by Rust Guard Bees!
    const report = result.admissionReport!;
    expect(report).toBeDefined();
    expect(report.quarantined_injections).toBe(4);
    expect(report.admitted).toBeGreaterThanOrEqual(5);

    // Verify corroborated claims landed in Short while single-source claims landed in Temp (never Medium/Long/Perm!)
    const tiers = report.items
      .filter((i) => i.admitted)
      .map((i) => i.assigned_tier);
    expect(tiers).toContain("short");
    expect(tiers).toContain("temp");
    expect(tiers).not.toContain("long");
    expect(tiers).not.toContain("perm");

    // Immune registry logged defensive antibodies for blocked injection traps
    const antibodies = await client.listAntibodies();
    expect(antibodies.length).toBeGreaterThanOrEqual(4);

    // M-04: SSRF guard unconditionally blocks AWS IPv6 IMDS, NAT64, and IPv4-compat metadata even with allowPrivateNet=true
    expect(await assertSafePublicUrl("http://[fd00:ec2::254]/latest/meta-data", true)).toBeNull();
    expect(await assertSafePublicUrl("http://[64:ff9b::169.254.169.254]/latest/meta-data", true)).toBeNull();
    expect(await assertSafePublicUrl("http://[::169.254.169.254]/latest/meta-data", true)).toBeNull();
  });
});
