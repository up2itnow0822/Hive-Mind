import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawn, ChildProcess } from "node:child_process";
import * as http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HiveClient } from "@hive-mind/sdk";
import { ForagerCoordinator } from "./coordinator.js";
import { assertSafePublicUrl, LiveHttpFetcher } from "./forager.js";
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

    // M-04/NEW-M2: SSRF guard unconditionally blocks AWS IPv6 IMDS, NAT64, IPv4-compat, and DNS hostnames
    // resolving to IMDS even with allowPrivateNet=true, and pins validated IP without a second DNS lookup
    expect(await assertSafePublicUrl("http://[fd00:ec2::254]/latest/meta-data", true)).toBeNull();
    expect(await assertSafePublicUrl("http://[64:ff9b::169.254.169.254]/latest/meta-data", true)).toBeNull();
    expect(await assertSafePublicUrl("http://[::169.254.169.254]/latest/meta-data", true)).toBeNull();
    expect(
      await assertSafePublicUrl("http://rebind-imds.example.test/latest/meta-data", true, async () => [
        { address: "169.254.169.254", family: 4 },
      ])
    ).toBeNull();
    expect(
      await assertSafePublicUrl("http://rebind-imds6.example.test/latest/meta-data", true, async () => [
        { address: "fd00:ec2::254", family: 6 },
      ])
    ).toBeNull();
    const okResolved = await assertSafePublicUrl("https://public.example.test./doc", false, async () => [
      { address: "93.184.216.34", family: 4 },
    ]);
    expect(okResolved).not.toBeNull();

    // Prove LiveHttpFetcher pins validated IP on the single lookup with zero second DNS lookup (NEW-M2)
    const srv = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html><head><title>Pinned OK</title></head><body>Verified pinned fetch</body></html>");
    });
    await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
    const port = (srv.address() as { port: number }).port;
    let lookupCalls = 0;
    try {
      const fetcher = new LiveHttpFetcher({
        allowPrivateNet: true,
        lookupFn: async () => {
          lookupCalls += 1;
          if (lookupCalls > 1) throw new Error("unexpected second DNS lookup!");
          return [{ address: "127.0.0.1", family: 4 }];
        },
      });
      const page = await fetcher.fetchPage(`http://rebind-check.example.test.:${port}/page`, 3000);
      expect(page).not.toBeNull();
      expect(page?.title).toBe("Pinned OK");
      expect(lookupCalls).toBe(1);
    } finally {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  });
});
