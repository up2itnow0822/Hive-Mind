#!/usr/bin/env node
import { spawn, ChildProcess } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HiveClient, MemoryTier, PrivacyTier } from "@hive-mind/sdk";
import { ForagerCoordinator, LiveHttpFetcher, MockWebNetwork } from "@hive-mind/forager";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

const VALUE_FLAGS = new Set(["--url", "--tier", "--privacy", "--sla", "--urls", "--max-foragers", "--kind"]);
const BOOL_FLAGS = new Set(["--quarantine", "--mock", "--help", "-h"]);
const VALID_TIERS = new Set(["archived", "temp", "short", "medium", "long", "perm"]);

interface ParsedCliArgs {
  positional: string[];
  flags: Map<string, string>;
  bools: Set<string>;
}

function parseCliArgs(args: string[]): ParsedCliArgs {
  const positional: string[] = [];
  const flags = new Map<string, string>();
  const bools = new Set<string>();

  for (let i = 0; i < args.length; i++) {
    const tok = args[i];
    if (VALUE_FLAGS.has(tok)) {
      const next = args[i + 1];
      if (!next || next.startsWith("--")) {
        throw new Error(`Flag '${tok}' requires a value.`);
      }
      flags.set(tok, next);
      i++;
    } else if (BOOL_FLAGS.has(tok)) {
      bools.add(tok);
    } else if (tok.startsWith("-")) {
      throw new Error(`Unknown flag '${tok}'. Run 'hive help' for usage.`);
    } else {
      positional.push(tok);
    }
  }
  return { positional, flags, bools };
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
      request_peer_quorum: true,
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
  const rawArgs = process.argv.slice(2);
  const cmd = rawArgs[0] && !rawArgs[0].startsWith("-") ? rawArgs[0] : "help";
  const parsed = parseCliArgs(cmd === "help" && rawArgs[0]?.startsWith("-") ? rawArgs : rawArgs.slice(1));
  const url = parsed.flags.get("--url") ?? "http://127.0.0.1:7701";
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
      const content = parsed.positional[0];
      if (!content) {
        throw new Error(
          'Missing required <content>. Usage: hive ingest "<content>" [--tier short] [--privacy local_only] [--url URL]'
        );
      }
      const tierRaw = parsed.flags.get("--tier") ?? "short";
      if (!VALID_TIERS.has(tierRaw)) {
        throw new Error(`Invalid --tier '${tierRaw}'. Expected one of: temp, short, medium, long, perm.`);
      }
      const tier = tierRaw as MemoryTier;
      const privacy = (parsed.flags.get("--privacy") as PrivacyTier | undefined) ?? "local_only";
      const res = await client.ingest({ content, tier, privacy_tier: privacy });
      if (res.warning) {
        console.error(`Warning: ${res.warning}`);
      }
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "recall": {
      const queryText = parsed.positional[0];
      if (!queryText) {
        throw new Error('Missing required <query>. Usage: hive recall "<query>" [--sla standard] [--url URL]');
      }
      const sla = (parsed.flags.get("--sla") as "reflex" | "standard" | "deep" | undefined) ?? "standard";
      console.log(JSON.stringify(await client.recall({ queryText, sla }), null, 2));
      break;
    }
    case "hard-switch": {
      const id = parsed.positional[0];
      const target = parsed.positional[1];
      if (!id || !target) {
        throw new Error(
          "Missing required <engram_id> and <target>. Usage: hive hard-switch <engram_id> <perm|temp|short|medium|long|archived> [--quarantine] [--url URL]"
        );
      }
      if (!VALID_TIERS.has(target)) {
        throw new Error(
          `Invalid target tier '${target}'. Expected one of: archived, temp, short, medium, long, perm.`
        );
      }
      const quarantine = parsed.bools.has("--quarantine");
      console.log(
        JSON.stringify(
          await client.hardSwitchTier(id, {
            target: target as MemoryTier,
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
      const query = parsed.positional[0];
      if (!query) {
        throw new Error('Missing required <query>. Usage: hive forage "<query>" [--mock | --urls u1,u2] [--url URL]');
      }
      const urlsFlag = parsed.flags.get("--urls");
      const useMock = parsed.bools.has("--mock") || !urlsFlag;
      const maxForagers = Number(parsed.flags.get("--max-foragers") ?? "24");
      if (!Number.isFinite(maxForagers) || maxForagers < 1 || maxForagers > 50) {
        throw new Error("--max-foragers must be an integer between 1 and 50.");
      }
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
        const urls = urlsFlag!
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
          "  ingest \"<text>\" [--tier] [--privacy] Ingest a micro-actor engram (note: temp/short cap privacy to local_only)",
          "  recall \"<query>\" [--sla]            Execute federated recall auction",
          "  hard-switch <id> <perm|temp>        Explicitly pin to Perm or quarantine to Temp",
          "  forage \"<query>\" [--mock|--urls]    Dispatch Research Forager Bee swarm through Guard-Bee gate",
        ].join("\n")
      );
    }
  }
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`Error: ${msg}`);
  if (process.env.DEBUG) {
    console.error(err);
  }
  process.exit(1);
});
