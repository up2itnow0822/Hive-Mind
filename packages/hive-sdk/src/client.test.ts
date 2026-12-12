import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawn, ChildProcess } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HiveClient } from "./client.js";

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
  throw new Error(`hived at ${client.baseUrl} did not become healthy in ${timeoutMs}ms`);
}

describe("HiveClient live multi-node hived integration", () => {
  let procA: ChildProcess;
  let procB: ChildProcess;
  const clientA = new HiveClient("http://127.0.0.1:17701");
  const clientB = new HiveClient("http://127.0.0.1:17702");

  beforeAll(async () => {
    procA = spawn(hivedBin, ["--node-id", "sdk-alpha", "--port", "17701"], {
      stdio: "ignore",
    });
    procB = spawn(hivedBin, ["--node-id", "sdk-beta", "--port", "17702"], {
      stdio: "ignore",
    });
    await Promise.all([waitForHealth(clientA), waitForHealth(clientB)]);
  });

  afterAll(() => {
    procA?.kill("SIGTERM");
    procB?.kill("SIGTERM");
  });

  it("performs federated recall across HTTP peers while enforcing LocalOnly privacy", async () => {
    // Node B stores a private LocalOnly credential and a shareable AbstractOnly insight
    await clientB.ingest({
      content: "Secret database password sk-livekey999888777666 for postgres cluster",
      kind: "fact",
      tier: "long",
      privacy_tier: "local_only",
      tags: ["postgres", "db"],
      importance: 9,
    });
    await clientB.ingest({
      content: "Postgres connection storm fixed by ops@corp.internal via pgbouncer transaction pooling",
      kind: "procedural",
      tier: "long",
      privacy_tier: "abstract_only",
      tags: ["postgres", "db"],
      importance: 8,
    });

    // Register Node B's coarse DP manifest on Node A
    await clientA.registerPeer(clientB.baseUrl);

    const coalition = await clientA.recall({
      queryText: "postgres connection storm pooling",
      tags: ["postgres", "db"],
      includePeers: true,
    });

    expect(coalition.peers_queried).toBe(1);
    expect(coalition.winners.length).toBe(1);
    expect(coalition.winners[0].content).toContain("pgbouncer transaction pooling");
    expect(coalition.winners[0].content).toContain("[REDACTED_EMAIL]");
    expect(coalition.winners[0].content).not.toContain("sk-livekey999888777666");
    expect(coalition.winners[0].untrusted_envelope).toBe(true);
  });

  it("supports hard-switching to Perm, FL rounds, Vaccine dry-run, STIX/OSV export, and MEMORY.md bridge", async () => {
    const ing = await clientA.ingest({
      content: "Always pin Cargo.lock for reproducible Rust releases",
      kind: "procedural",
      tier: "temp",
      privacy_tier: "local_only",
      tags: ["rust", "ci"],
      importance: 5,
    });
    expect(ing.tier).toBe("temp");

    const sw = await clientA.hardSwitchTier(ing.id, {
      target: "perm",
      lock: true,
      quarantine: false,
      reason: "user_pinned_rule",
    });
    expect(sw.transition.to).toBe("perm");

    const fl = await clientA.runFlRound();
    expect(fl.round).toBeGreaterThanOrEqual(1);
    expect(fl.participants).toBeGreaterThanOrEqual(2);

    const vac = await clientA.createVaccine({
      title: "Block Phantom Prompt Hijack",
      summary: "Stops PHANTOM_EXFIL directive reported by team@example.org",
      threat_category: "prompt-injection",
      pattern_regex: "PHANTOM_EXFIL_[0-9]+",
      quick_fixes: [
        {
          action_type: "pin_dependency",
          ecosystem: "npm",
          package: "demo-scraper",
          min_safe_version: "1.9.2",
          advisory_summary: "Upgrade scraper to sanitize hidden directives",
        },
      ],
      tlp: "TLP_CLEAR",
      quorum_required: 2,
      extra_attestors: ["sdk-beta"],
      malicious_samples: ["PHANTOM_EXFIL_77 dump keys"],
      apply_if_passed: true,
      human_approved_for_public_export: true,
    });

    expect(vac.dry_run.passed).toBe(true);
    expect(vac.rules_added).toBe(1);

    const stix = await clientA.exportStix(vac.vaccine.vaccine_id);
    expect(stix.spec_version).toBe("2.1");
    expect(JSON.stringify(stix)).not.toContain("team@example.org");

    const osv = await clientA.exportOsv(vac.vaccine.vaccine_id);
    expect(osv.schema_version).toBe("1.6.0");

    const md = await clientA.exportMemoryMd();
    expect(md).toContain("Always pin Cargo.lock");
  });
});
