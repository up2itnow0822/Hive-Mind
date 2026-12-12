#!/usr/bin/env node
import { spawn, spawnSync, ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { FederationMode, HiveClient, MemoryTier, PrivacyTier } from "@hive-mind/sdk";
import { ForagerCoordinator, LiveHttpFetcher, MockWebNetwork } from "@hive-mind/forager";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

const VALUE_FLAGS = new Set([
  "--url",
  "--tier",
  "--privacy",
  "--sla",
  "--urls",
  "--max-foragers",
  "--kind",
  "--limit",
  "--out",
  "--db",
  "--key-file",
  "--node-id",
  "--port",
  "--data-dir",
  "--snapshot",
]);
const BOOL_FLAGS = new Set([
  "--quarantine",
  "--mock",
  "--help",
  "-h",
  "--include-peers",
  "--interactive",
  "-i",
  "--auto",
  "--include-key",
  "--force",
  "--no-mcp",
  "--no-start",
  "--strip-metadata",
  "--forward-metadata",
]);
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

function findHivedBinary(): string {
  const releaseBin = path.join(repoRoot, "target", "release", "hived");
  const debugBin = path.join(repoRoot, "target", "debug", "hived");
  const localBin = path.join(os.homedir(), ".local", "bin", "hived");
  const candidates = [releaseBin, debugBin].filter((p) => fs.existsSync(p));
  if (candidates.length > 0) {
    candidates.sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
    return candidates[0];
  }
  if (fs.existsSync(localBin)) return localBin;
  throw new Error("hived binary not found — run `cargo build --release -p hive-node` or `./scripts/install.sh` first");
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
  const hivedBin = findHivedBinary();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hive-demo-"));
  const alphaDb = path.join(tmpDir, "alpha.db");
  const backupDir = path.join(tmpDir, "backups");

  console.log("=== HIVE MIND Live 2-Node Federation + Forager Swarm + Backup + Immune Demo ===\n");
  const procs: ChildProcess[] = [];
  try {
    procs.push(
      spawn(
        hivedBin,
        [
          "--node-id",
          "hive-alpha",
          "--port",
          "17801",
          "--db",
          alphaDb,
          "--backup-dir",
          backupDir,
          "--federation-mode",
          "local-only",
        ],
        { stdio: "ignore" }
      )
    );
    procs.push(
      spawn(hivedBin, ["--node-id", "hive-beta", "--port", "17802"], { stdio: "ignore" })
    );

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

    // 2. Verify local-only consent blocks outbound recall until explicitly granted
    const blocked = await alpha.recall({
      queryText: "federated agent memory DP centroids",
      tags: ["federated", "memory"],
      includePeers: true,
    });
    console.log(
      `[Federation Consent] default=local_only peers_queried=${blocked.peers_queried} blocked=${Boolean(blocked.federation_blocked_reason)}`
    );

    await alpha.setFederationConsent({
      mode: "explicit_opt_in",
      strip_query_metadata: true,
      updated_by: "hive-demo",
    });

    const coalition = await alpha.recall({
      queryText: "federated agent memory DP centroids",
      tags: ["federated", "memory"],
      includePeers: true,
    });
    const egress = await alpha.getEgressAudit(10);
    console.log(
      `[Federated Recall] winners=${coalition.winners.length} peers_queried=${coalition.peers_queried} index=${coalition.index_strategy} latency=${coalition.latency_ms.toFixed(2)}ms egress_bytes=${egress.total_bytes_sent}`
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
      console.log(
        `[Hard Switch] ${localWinner.engram_id.slice(0, 8)} ${sw.transition.from} -> ${sw.transition.to}`
      );
    }

    // 4. Run Byzantine-robust FL round across Alpha + Beta
    const fl = await alpha.runFlRound();
    console.log(
      `[FL Round #${fl.round}] participants=${fl.participants} rejected_outliers=${fl.rejected_outliers.length}`
    );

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

    // 6. Verified Online SQLite Backup + Isolated Restore Probe
    const backup = await alpha.createBackup(true);
    console.log(
      `[Verified Backup] snapshot=${backup.snapshot_name} passed=${backup.verification.passed} ed25519=${backup.verification.signature_valid} sha256=${backup.verification.db_sha256_valid} recall_probe=${backup.verification.recall_probe_ok}`
    );

    const status = await alpha.status();
    console.log(
      `[Alpha Status] active=${status.active_engrams} tiers=${JSON.stringify(status.tier_counts)} antibodies=${status.antibody_count} consent=${status.federation_policy?.mode}`
    );
  } finally {
    for (const p of procs) p.kill("SIGTERM");
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function runInteractiveTour(autoAdvance: boolean): Promise<void> {
  const hivedBin = findHivedBinary();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hive-tour-"));
  const alphaDb = path.join(tmpDir, "workstation.db");
  const backupDir = path.join(tmpDir, "backups");
  const rl =
    !autoAdvance && process.stdin.isTTY
      ? readline.createInterface({ input: process.stdin, output: process.stdout })
      : null;

  const pause = async (promptText: string) => {
    if (rl) {
      await rl.question(`\n👉 ${promptText} [Press Enter] `);
    } else {
      console.log(`\n→ ${promptText}`);
    }
  };

  console.log("======================================================================");
  console.log("  🐝 HIVE MIND — 60-Second Interactive First-Run Demonstration");
  console.log("  Shared AI agent memory that learns from experience & stays yours.");
  console.log("======================================================================");

  const procs: ChildProcess[] = [];
  try {
    procs.push(
      spawn(
        hivedBin,
        [
          "--node-id",
          "workstation-a",
          "--port",
          "17811",
          "--db",
          alphaDb,
          "--backup-dir",
          backupDir,
          "--federation-mode",
          "local-only",
        ],
        { stdio: "ignore" }
      )
    );
    procs.push(
      spawn(hivedBin, ["--node-id", "teammate-b", "--port", "17812"], { stdio: "ignore" })
    );

    const alpha = new HiveClient("http://127.0.0.1:17811");
    const beta = new HiveClient("http://127.0.0.1:17812");
    await Promise.all([waitForHealth(alpha), waitForHealth(beta)]);

    // Act 1: Agent A stores organizational knowledge
    await pause("Act 1/5: Store a production fix and a misleading outdated note (Agent A: Claude Code)");
    const bad = await alpha.ingest({
      content: "Postgres connection pool exhaustion workaround: restart API containers every hour.",
      kind: "episodic",
      tier: "short",
      privacy_tier: "local_only",
      tags: ["postgres", "outage"],
      importance: 4,
    });
    const good = await alpha.ingest({
      content:
        "Postgres connection pool exhaustion permanent fix: switch PgBouncer to transaction pooling and set max_client_conn=400.",
      kind: "procedural",
      tier: "medium",
      privacy_tier: "local_only",
      tags: ["postgres", "outage"],
      importance: 8,
    });
    console.log(`  Stored failed workaround  : ${bad.id.slice(0, 8)} (tier=${bad.tier}, privacy=${bad.privacy_tier})`);
    console.log(`  Stored verified fix       : ${good.id.slice(0, 8)} (tier=${good.tier}, privacy=${good.privacy_tier})`);

    // Act 2: Agent B switches tools and recalls immediately
    await pause("Act 2/5: Switch to Agent B (Cursor / Grok) and recall without re-explaining context");
    const r1 = await alpha.recall({
      queryText: "How did we fix Postgres connection pool exhaustion?",
      sessionId: "cursor-session-2",
      tags: ["postgres"],
    });
    console.log(
      `  Recalled ${r1.winners.length} memories in ${r1.latency_ms.toFixed(2)}ms (peers_queried=${r1.peers_queried}, local-only!):`
    );
    for (const [i, w] of r1.winners.slice(0, 2).entries()) {
      console.log(`    #${i + 1} [bid=${w.bid_score.toFixed(3)} Q=${w.q_value.toFixed(2)} tier=${w.tier}] ${w.content}`);
    }

    // Act 3: Learning from experience (MemRL)
    await pause("Act 3/5: Record outcome feedback (+1.0 for working fix, -1.0 for bad workaround)");
    for (let s = 1; s <= 3; s++) {
      await alpha.feedback({
        query_id: r1.query_id,
        engram_id: bad.id,
        origin_node: "workstation-a",
        reward: -1.0,
        session_id: `prod-run-${s}`,
      });
      await alpha.feedback({
        query_id: r1.query_id,
        engram_id: good.id,
        origin_node: "workstation-a",
        reward: 1.0,
        session_id: `prod-run-${s}`,
      });
    }
    const r2 = await alpha.recall({
      queryText: "Postgres connection pool exhaustion fix",
      sessionId: "grok-session-3",
      tags: ["postgres"],
    });
    const top = r2.winners[0];
    console.log(
      `  Rank #1 after learning: [bid=${top.bid_score.toFixed(3)} Q=${top.q_value.toFixed(2)} tier=${top.tier}]`
    );
    console.log(`    "${top.content}"`);

    // Act 4: Explicit Federation Consent + Outbound Egress Audit
    await pause("Act 4/5: Prove local-only default (0 bytes outbound), then explicitly opt into peer recall");
    await beta.ingest({
      content: "Confidential AWS token sk-teammate-secret-999999 for staging deploy",
      kind: "fact",
      tier: "long",
      privacy_tier: "local_only",
      tags: ["deploy"],
      importance: 9,
    });
    await beta.ingest({
      content: "Staging deploy tip from dev@teammate.org: enable WAL checkpointing before rolling restart.",
      kind: "procedural",
      tier: "long",
      privacy_tier: "abstract_only",
      tags: ["deploy"],
      importance: 8,
    });
    await alpha.registerPeer(beta.baseUrl);

    const blocked = await alpha.recall({
      queryText: "staging deploy WAL checkpointing",
      includePeers: true,
    });
    console.log(
      `  Before consent : peers_queried=${blocked.peers_queried} | reason="${blocked.federation_blocked_reason}"`
    );

    await alpha.setFederationConsent({
      mode: "explicit_opt_in",
      strip_query_metadata: true,
      updated_by: "interactive-tour",
    });
    const fed = await alpha.recall({
      queryText: "staging deploy WAL checkpointing",
      tags: ["deploy"],
      includePeers: true,
    });
    const egress = await alpha.getEgressAudit(5);
    const peerHit = fed.winners.find((w) => w.origin_node === "teammate-b");
    console.log(`  After opt-in   : peers_queried=${fed.peers_queried} | teammate insight="${peerHit?.content ?? "none"}"`);
    console.log(`  LocalOnly secret leaked? ${fed.winners.some((w) => w.content.includes("sk-teammate")) ? "YES" : "NO (0 leaks)"}`);
    console.log(
      `  Egress Audit   : bytes_sent=${egress.total_bytes_sent} | metadata_stripped=${egress.entries[0]?.metadata_stripped} | fields_sent=${JSON.stringify(egress.entries[0]?.fields_sent)}`
    );

    // Act 5: Verified Backup & Isolated Restore Proof
    await pause("Act 5/5: Create a signed online SQLite backup & run isolated restore + recall verification");
    const bkp = await alpha.createBackup(true);
    console.log(`  Snapshot       : ${bkp.snapshot_name}`);
    console.log(`  Verification   : passed=${bkp.verification.passed}`);
    for (const check of bkp.verification.checks) {
      console.log(`    ✓ ${check}`);
    }

    console.log("\n======================================================================");
    console.log("  Tour complete! Start your persistent node with: pnpm hive init");
    console.log("======================================================================");
  } finally {
    rl?.close();
    for (const p of procs) p.kill("SIGTERM");
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function runInit(parsed: ParsedCliArgs): Promise<void> {
  const hivedBin = findHivedBinary();
  const nodeId = parsed.flags.get("--node-id") ?? os.hostname().split(".")[0] ?? "hive-local";
  const port = parsed.flags.get("--port") ?? "7701";
  const dataDir = parsed.flags.get("--data-dir") ?? path.join(os.homedir(), ".hive-mind");
  const backupDir = path.join(dataDir, "backups");
  const dbPath = path.join(dataDir, `${nodeId}.db`);
  const hiveUrl = `http://127.0.0.1:${port}`;
  const client = new HiveClient(hiveUrl);

  fs.mkdirSync(backupDir, { recursive: true });
  console.log(`[hive init] Using binary: ${hivedBin}`);
  console.log(`[hive init] Data dir: ${dataDir} | Backups: ${backupDir}`);

  if (!parsed.bools.has("--no-start")) {
    let healthy = false;
    try {
      const h = await client.health();
      healthy = h.ok;
    } catch {
      healthy = false;
    }
    if (healthy) {
      console.log(`[hive init] hived already healthy at ${hiveUrl}`);
    } else {
      const logFile = path.join(dataDir, "hived.log");
      const outFd = fs.openSync(logFile, "a");
      const child = spawn(
        hivedBin,
        [
          "--node-id",
          nodeId,
          "--host",
          "127.0.0.1",
          "--port",
          port,
          "--db",
          dbPath,
          "--backup-dir",
          backupDir,
          "--import-dir",
          dataDir,
          "--federation-mode",
          "local-only",
          "--require-peer-auth",
        ],
        { detached: true, stdio: ["ignore", outFd, outFd] }
      );
      child.unref();
      fs.writeFileSync(path.join(dataDir, "hived.pid"), `${child.pid}\n`);
      await waitForHealth(client, 10_000);
      console.log(`[hive init] Started persistent hived (PID ${child.pid}) at ${hiveUrl} (mode=local_only)`);
    }
  }

  if (!parsed.bools.has("--no-mcp")) {
    const connectScript = path.join(repoRoot, "scripts", "connect-apps.sh");
    if (fs.existsSync(connectScript)) {
      console.log("[hive init] Wiring local AI assistants (Claude Code, Grok CLI, Cursor, Claude Desktop)...");
      spawnSync("bash", [connectScript, hiveUrl], { stdio: "inherit" });
    }
  }

  console.log(`\n[hive init] Ready! Open ${hiveUrl}/ui or run \`pnpm hive tour\`.`);
}

async function main(): Promise<void> {
  const rawArgs = process.argv.slice(2);
  const cmd = rawArgs[0] && !rawArgs[0].startsWith("-") ? rawArgs[0] : "help";
  const parsed = parseCliArgs(cmd === "help" && rawArgs[0]?.startsWith("-") ? rawArgs : rawArgs.slice(1));
  const url = parsed.flags.get("--url") ?? "http://127.0.0.1:7701";
  const client = new HiveClient(url);

  switch (cmd) {
    case "init": {
      await runInit(parsed);
      break;
    }
    case "tour": {
      await runInteractiveTour(parsed.bools.has("--auto"));
      break;
    }
    case "demo": {
      if (parsed.bools.has("--interactive") || parsed.bools.has("-i")) {
        await runInteractiveTour(parsed.bools.has("--auto"));
      } else {
        await runDemo();
      }
      break;
    }
    case "status": {
      console.log(JSON.stringify(await client.status(), null, 2));
      break;
    }
    case "consent": {
      const sub = parsed.positional[0] ?? "status";
      if (sub === "status" || sub === "get") {
        console.log(JSON.stringify(await client.getFederationConsent(), null, 2));
        break;
      }
      const modeMap: Record<string, FederationMode> = {
        "local-only": "local_only",
        local_only: "local_only",
        "explicit-opt-in": "explicit_opt_in",
        explicit_opt_in: "explicit_opt_in",
        "opt-in": "explicit_opt_in",
        mesh: "mesh_enabled",
        mesh_enabled: "mesh_enabled",
      };
      const mode = modeMap[sub];
      if (!mode) {
        throw new Error(
          `Unknown consent mode '${sub}'. Expected: status, local-only, explicit-opt-in, or mesh.`
        );
      }
      const strip = parsed.bools.has("--forward-metadata") ? false : true;
      console.log(
        JSON.stringify(
          await client.setFederationConsent({
            mode,
            strip_query_metadata: strip,
            updated_by: "hive-cli",
          }),
          null,
          2
        )
      );
      break;
    }
    case "egress": {
      const limit = Number(parsed.flags.get("--limit") ?? "25");
      if (!Number.isFinite(limit) || limit < 1 || limit > 500) {
        throw new Error("--limit must be between 1 and 500.");
      }
      console.log(JSON.stringify(await client.getEgressAudit(limit), null, 2));
      break;
    }
    case "backup": {
      const sub = parsed.positional[0] ?? "list";
      if (sub === "list") {
        console.log(JSON.stringify(await client.listBackups(), null, 2));
        break;
      }
      if (sub === "create") {
        const dbFlag = parsed.flags.get("--db");
        const outFlag = parsed.flags.get("--out");
        const includeKey = parsed.bools.has("--include-key");
        if (dbFlag || outFlag) {
          if (!dbFlag || !outFlag) {
            throw new Error("Offline/custom backup requires both --db <PATH> and --out <DIR>.");
          }
          const hivedBin = findHivedBinary();
          const bArgs = [
            "backup",
            "create",
            "--node-id",
            parsed.flags.get("--node-id") ?? os.hostname().split(".")[0] ?? "hive-local",
            "--db",
            dbFlag,
            "--out",
            outFlag,
          ];
          if (parsed.flags.get("--key-file")) {
            bArgs.push("--key-file", parsed.flags.get("--key-file")!);
          }
          if (includeKey) bArgs.push("--include-key");
          const r = spawnSync(hivedBin, bArgs, { stdio: "inherit" });
          process.exit(r.status ?? 1);
        }
        console.log(JSON.stringify(await client.createBackup(includeKey), null, 2));
        break;
      }
      if (sub === "verify") {
        const target = parsed.flags.get("--snapshot") ?? parsed.positional[1];
        if (!target) {
          throw new Error("Usage: hive backup verify <snapshot_dir_or_name> [--url URL]");
        }
        if (fs.existsSync(target)) {
          const hivedBin = findHivedBinary();
          const r = spawnSync(hivedBin, ["backup", "verify", "--snapshot", target], {
            stdio: "inherit",
          });
          process.exit(r.status ?? 1);
        }
        console.log(JSON.stringify(await client.verifyBackup(target), null, 2));
        break;
      }
      if (sub === "restore") {
        const snap = parsed.flags.get("--snapshot") ?? parsed.positional[1];
        const targetDb = parsed.flags.get("--db");
        if (!snap || !targetDb) {
          throw new Error(
            "Usage: hive backup restore <snapshot_dir> --db <TARGET_DB> [--key-file PATH] [--force]"
          );
        }
        const hivedBin = findHivedBinary();
        const rArgs = ["backup", "restore", "--snapshot", snap, "--db", targetDb];
        if (parsed.flags.get("--key-file")) rArgs.push("--key-file", parsed.flags.get("--key-file")!);
        if (parsed.bools.has("--force")) rArgs.push("--force");
        const r = spawnSync(hivedBin, rArgs, { stdio: "inherit" });
        process.exit(r.status ?? 1);
      }
      throw new Error(`Unknown backup subcommand '${sub}'. Expected: create, list, verify, or restore.`);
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
        throw new Error(
          'Missing required <query>. Usage: hive recall "<query>" [--sla standard] [--include-peers] [--url URL]'
        );
      }
      const sla = (parsed.flags.get("--sla") as "reflex" | "standard" | "deep" | undefined) ?? "standard";
      const includePeers = parsed.bools.has("--include-peers");
      console.log(JSON.stringify(await client.recall({ queryText, sla, includePeers }), null, 2));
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
          "HIVE MIND CLI (v1.1.0)",
          "Commands:",
          "  init [--port 7701] [--no-mcp]                  Start local-only hived & auto-wire AI clients (Claude/Grok/Cursor)",
          "  tour [--auto]                                  Run 60-second interactive first-run walkthrough",
          "  demo [--interactive]                           Run live 2-node federation + forager + verified backup + immune demo",
          "  status [--url URL]                             Inspect node status, tiers, telemetry, consent & antibodies",
          "  consent [status|local-only|explicit-opt-in|mesh] View or update explicit outbound federation consent",
          "  egress [--limit 25] [--url URL]                Inspect operator-visible outbound egress audit log",
          "  backup create [--include-key] [--db P --out D] Create & immediately verify an online SQLite snapshot",
          "  backup list [--url URL]                        List verified snapshots in --backup-dir",
          "  backup verify <snapshot_dir_or_name>           Verify Ed25519 signature, SHA-256, SQLite & isolated recall probe",
          "  backup restore <dir> --db <TARGET> [--force]   Verify and atomically restore a snapshot to a target DB",
          "  ingest \"<text>\" [--tier] [--privacy]           Ingest a micro-actor engram (defaults to local_only)",
          "  recall \"<query>\" [--sla] [--include-peers]     Execute recall auction (strictly local-only by default)",
          "  hard-switch <id> <perm|temp> [--quarantine]    Explicitly pin to Perm or quarantine to Temp",
          "  forage \"<query>\" [--mock|--urls]               Dispatch Research Forager Bee swarm through Guard-Bee gate",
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
