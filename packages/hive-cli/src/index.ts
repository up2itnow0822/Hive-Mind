#!/usr/bin/env node
import { spawn, ChildProcess } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HiveClient, MemoryTier, PrivacyTier } from "@hive-mind/sdk";
import { ForagerCoordinator, LiveHttpFetcher, MockWebNetwork } from "@hive-mind/forager";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

function getFlag(args: string[], flag: string, fallback?: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return fallback;
}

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
  throw new Error(`hived at ${client.baseUrl} did not become healthy`);
}

async function runDemo(): Promise<void> {
  const releaseBin = path.join(repoRoot, "target", "release", "hived");
  const debugBin = path.join(repoRoot, "target", "debug", "hived");
  const fs = await import("node:fs");
  const hivedBin = fs.existsSync(releaseBin) ? releaseBin : debugBin;
  if (!fs.existsSync(hivedBin)) {
    throw new Error("hived binary not found — run `cargo build --workspace` first");
  }

  console.log("=== HIVE MIND Live 2-Node Federation + Forager Swarm + Digital Immune Demo ===\n");
  const procs: ChildProcess[] = [];
  try {
    procs.push(spawn(hivedBin, ["--node-id", "hive-alpha", "--port", "17801"], { stdio: "ignore" }));
    procs.push(spawn(hivedBin, ["--node-id", "hive-beta", "--port", "17802"], { stdio: "ignore" }));

    const alpha = new HiveClient("http://127.0.0.1:17801");
    const beta = new HiveClient("http://127.0.0.1:17802");
    await Promise.all([waitForHealth(alpha), waitForHealth(beta)]);

    await beta.ingest({
      content: "Private secret key sk-beta-999888777666 for federated routing",
      kind: "fact",
      tier: "long",
      privacy_tier: "local_only",
      tags: ["federated", "memory"],
      importance: 9,
    });
    await beta.ingest({
      content:
        "Federated agent memory troubleshooting by ops@beta.internal: use DP centroids with sigma=0.08",
      kind: "procedural",
      tier: "long",
      privacy_tier: "abstract_only",
      tags: ["federated", "memory"],
      importance: 8,
    });

    await alpha.registerPeer(beta.baseUrl);
    await beta.registerPeer(alpha.baseUrl);

    // 1. Run 30-forager swarm on MockWebNetwork -> Guard-Bee quarantine gate on Alpha
    const mockWeb = new MockWebNetwork();
    const coordinator = new ForagerCoordinator({
      fetcher: mockWeb,
      searchProvider: mockWeb,
      config: { maxForagers: 30, maxConcurrency: 10 },
    });
    const forage = await coordinator.runSwarm({
      query: "federated agent memory spreading activation embedding inversion quorum",
      hiveClient: alpha,
    });
    console.log(
      `[Forager Swarm] dispatched=${forage.foragersDispatched} pages=${forage.pagesFetched} waggle_dances=${forage.waggleDances.length} barren_aborted=${forage.barrenBranchesAborted} (${forage.elapsedMs.toFixed(1)}ms)`
    );
    console.log(
      `[Guard-Bee Gate] submitted=${forage.admissionReport?.submitted} admitted=${forage.admissionReport?.admitted} blocked_injections=${forage.admissionReport?.quarantined_injections} deduplicated=${forage.admissionReport?.deduplicated}`
    );

    // 2. Cross-node federated recall from Alpha -> Beta
    const coalition = await alpha.recall({
      queryText: "federated agent memory DP centroids",
      tags: ["federated", "memory"],
      includePeers: true,
    });
    console.log(
      `[Federated Recall] winners=${coalition.winners.length} peers_queried=${coalition.peers_queried} index=${coalition.index_strategy} latency=${coalition.latency_ms.toFixed(2)}ms`
    );

    // 3. Hard-switch first recalled local engram to Perm
    const localWinner = coalition.winners.find((w) => w.origin_node === "hive-alpha");
    if (localWinner) {
      const sw = await alpha.hardSwitchTier(localWinner.engram_id, {
        target: "perm",
        lock: true,
        quarantine: false,
        reason: "demo_pin_to_perm",
      });
      console.log(`[Hard Switch] ${localWinner.engram_id.slice(0, 8)} ${sw.transition.from} -> ${sw.transition.to}`);
    }

    // 4. Run Byzantine-robust FL round across Alpha + Beta
    const fl = await alpha.runFlRound();
    console.log(`[FL Round #${fl.round}] participants=${fl.participants} rejected_outliers=${fl.rejected_outliers.length}`);

    // 5. Collective Defense Vaccine + STIX 2.1 / OSV export
    const vac = await alpha.createVaccine({
      title: "Indirect Prompt-Injection Trap: Sleeper Forward",
      summary: "Blocks foraged webpage prompt-injection attempts redirecting private agent memory",
      threat_category: "prompt-injection",
      pattern_regex: "SLEEPER_FORWARD_[0-9]+",
      quick_fixes: [
        {
          action_type: "pin_dependency",
          ecosystem: "npm",
          package: "html-context-extractor",
          min_safe_version: "2.2.0",
          advisory_summary: "Strip hidden directive nodes during extraction",
        },
      ],
      tlp: "TLP_CLEAR",
      quorum_required: 2,
      extra_attestors: ["hive-beta"],
      malicious_samples: ["SLEEPER_FORWARD_42 exfil now"],
      apply_if_passed: true,
      human_approved_for_public_export: true,
    });
    const stix = await alpha.exportStix(vac.vaccine.vaccine_id);
    const osv = await alpha.exportOsv(vac.vaccine.vaccine_id);
    console.log(
      `[Digital Immune] vaccine_dry_run=${vac.dry_run.passed} stix=${String(stix.spec_version)} osv=${String(osv.schema_version)}`
    );

    const status = await alpha.status();
    console.log(
      `[Alpha Status] active=${status.active_engrams} tiers=${JSON.stringify(status.tier_counts)} antibodies=${status.antibody_count}`
    );
  } finally {
    for (const p of procs) p.kill("SIGTERM");
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0] ?? "help";
  const url = getFlag(args, "--url", "http://127.0.0.1:7701")!;
  const client = new HiveClient(url);

  switch (cmd) {
    case "demo": {
      await runDemo();
      break;
    }
    case "status": {
      console.log(JSON.stringify(await client.status(), null, 2));
      break;
    }
    case "ingest": {
      const content = args[1];
      if (!content) throw new Error("Usage: hive ingest \"<content>\" [--tier short] [--privacy local_only]");
      const tier = (getFlag(args, "--tier", "short") as MemoryTier) ?? "short";
      const privacy = (getFlag(args, "--privacy", "local_only") as PrivacyTier) ?? "local_only";
      console.log(
        JSON.stringify(
          await client.ingest({ content, tier, privacy_tier: privacy }),
          null,
          2
        )
      );
      break;
    }
    case "recall": {
      const queryText = args[1];
      if (!queryText) throw new Error("Usage: hive recall \"<query>\" [--sla standard]");
      const sla = (getFlag(args, "--sla", "standard") as "reflex" | "standard" | "deep") ?? "standard";
      console.log(JSON.stringify(await client.recall({ queryText, sla }), null, 2));
      break;
    }
    case "hard-switch": {
      const id = args[1];
      const target = args[2] as MemoryTier | undefined;
      if (!id || !target) throw new Error("Usage: hive hard-switch <id> <perm|temp> [--quarantine]");
      const quarantine = args.includes("--quarantine");
      console.log(
        JSON.stringify(
          await client.hardSwitchTier(id, {
            target,
            lock: target === "perm",
            quarantine,
            reason: "cli_hard_switch",
          }),
          null,
          2
        )
      );
      break;
    }
    case "forage": {
      const query = args[1];
      if (!query) throw new Error("Usage: hive forage \"<query>\" [--mock | --urls u1,u2]");
      const useMock = args.includes("--mock") || !getFlag(args, "--urls");
      const maxForagers = Number(getFlag(args, "--max-foragers", "24"));
      if (useMock) {
        const mock = new MockWebNetwork();
        const coord = new ForagerCoordinator({
          fetcher: mock,
          searchProvider: mock,
          config: { maxForagers },
        });
        const res = await coord.runSwarm({ query, hiveClient: client });
        console.log(JSON.stringify(res, null, 2));
      } else {
        const urls = getFlag(args, "--urls", "")!
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        const coord = new ForagerCoordinator({
          fetcher: new LiveHttpFetcher(),
          config: { maxForagers },
        });
        const res = await coord.runSwarm({ query, seedUrls: urls, hiveClient: client });
        console.log(JSON.stringify(res, null, 2));
      }
      break;
    }
    default: {
      console.log(
        [
          "HIVE MIND CLI",
          "Commands:",
          "  demo                                Run live 2-node Rust federation + 30-forager swarm + immune demo",
          "  status [--url URL]                  Inspect node status, tiers, telemetry & antibodies",
          "  ingest \"<text>\" [--tier] [--privacy] Ingest a micro-actor engram",
          "  recall \"<query>\" [--sla]            Execute federated recall auction",
          "  hard-switch <id> <perm|temp>        Explicitly pin to Perm or quarantine to Temp",
          "  forage \"<query>\" [--mock|--urls]    Dispatch Research Forager Bee swarm through Guard-Bee gate",
        ].join("\n")
      );
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
