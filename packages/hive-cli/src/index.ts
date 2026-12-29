#!/usr/bin/env node
import { spawn, spawnSync, ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";
import {
  CanvasGroupBy,
  ContradictionAction,
  ContradictionStatus,
  FederationMode,
  HiveClient,
  InboxAction,
  InboxCategory,
  InboxStatus,
  JsonCanvas,
  MemoryTier,
  MigrationFormat,
  PrivacyTier,
  RecallFusionMode,
  SerendipityMode,
  SourceType,
  VaultBasesPreset,
  VaultSyncDirection,
} from "@hive-mind/sdk";
import { ForagerCoordinator, LiveHttpFetcher, MockWebNetwork } from "@hive-mind/forager";
import {
  assertConsentDiscoveryBlock,
  assertOperationEgressRecorded,
  assertRankPromotion,
  assertZeroEgressTelemetry,
} from "./demo-assertions.js";

async function terminateProcsAndCleanup(procs: ChildProcess[], tmpDir: string): Promise<void> {
  await Promise.all(
    procs.map(
      (p) =>
        new Promise<void>((resolve) => {
          if (p.exitCode !== null || p.killed) {
            resolve();
            return;
          }
          const timer = setTimeout(() => {
            try {
              p.kill("SIGKILL");
            } catch {
              // ignore
            }
            resolve();
          }, 2500);
          p.once("exit", () => {
            clearTimeout(timer);
            resolve();
          });
          try {
            p.kill("SIGTERM");
          } catch {
            clearTimeout(timer);
            resolve();
          }
        })
    )
  );
  fs.rmSync(tmpDir, { recursive: true, force: true });
  if (fs.existsSync(tmpDir)) {
    throw new Error(`Demo cleanup failed: temp directory still exists at ${tmpDir}`);
  }
}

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
  "--offset",
  "--out",
  "--db",
  "--key-file",
  "--node-id",
  "--port",
  "--data-dir",
  "--snapshot",
  "--expected-pubkey",
  "--q",
  "--source-id",
  "--source-type",
  "--location",
  "--format",
  "--file",
  "--action",
  "--winner",
  "--merged",
  "--reason",
  "--status",
  "--privacy-ceiling",
  "--job-id",
  "--tenant",
  "--id",
  "--name",
  "--role",
  "--label",
  "--ttl",
  "--key-id",
  "--k-min",
  "--top-k",
  "--fusion",
  "--rrf-k",
  "--ppr-damping",
  "--ppr-iterations",
  "--as-of",
  "--tag",
  "--iterations",
  "--theta",
  "--path",
  "--direction",
  "--group-by",
  "--preset",
  "--category",
  "--target-tier",
  "--snooze-secs",
  "--mode",
  "--min-score",
  "--anchors",
  "--min-distance",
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
  "--allow-fl",
  "--allow-gossip",
  "--no-discovery",
  "--dry-run",
  "--hard",
  "--include-deleted",
  "--csv",
  "--include-quarantined",
  "--no-layout",
  "--no-blood",
  "--no-canvas",
  "--no-bases",
  "--enqueue",
]);
const VALID_TIERS = new Set(["archived", "temp", "short", "medium", "long", "perm"]);

export interface ParsedCliArgs {
  positional: string[];
  flags: Map<string, string>;
  bools: Set<string>;
}

export function parseCliArgs(args: string[]): ParsedCliArgs {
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
    const betaDb = path.join(tmpDir, "beta.db");
    procs.push(
      spawn(
        hivedBin,
        ["--node-id", "hive-beta", "--port", "17802", "--db", betaDb, "--federation-mode", "local-only"],
        { stdio: "ignore" }
      )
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
    if (!forage.admissionReport || forage.admissionReport.admitted <= 0 || forage.admissionReport.quarantined_injections <= 0) {
      throw new Error("Demo assertion failed: expected Guard-Bee to admit clean fragments AND quarantine injections");
    }
    console.log(
      `[Forager Swarm] dispatched=${forage.foragersDispatched} pages=${forage.pagesFetched} waggle_dances=${forage.waggleDances.length} barren_aborted=${forage.barrenBranchesAborted} (${forage.elapsedMs.toFixed(1)}ms)`
    );
    console.log(
      `[Guard-Bee Gate] submitted=${forage.admissionReport?.submitted} admitted=${forage.admissionReport?.admitted} blocked_injections=${forage.admissionReport?.quarantined_injections} deduplicated=${forage.admissionReport?.deduplicated}`
    );

    // 2. Verify local-only consent blocks outbound recall & peer discovery until explicitly granted
    let demoDiscoveryDenied = false;
    try {
      await alpha.registerPeer(beta.baseUrl);
    } catch (err) {
      assertConsentDiscoveryBlock(err);
      demoDiscoveryDenied = true;
    }
    if (!demoDiscoveryDenied) {
      throw new Error("Demo assertion failed: registerPeer succeeded under local_only!");
    }
    const blocked = await alpha.recall({
      queryText: "federated agent memory DP centroids",
      tags: ["federated", "memory"],
      includePeers: true,
    });
    const egressBeforeConsent = await alpha.getEgressAudit(10);
    assertZeroEgressTelemetry(egressBeforeConsent, "demo pre-consent");
    if (blocked.peers_queried !== 0 || !blocked.federation_blocked_reason) {
      throw new Error("Demo assertion failed: local_only consent did not block outbound recall!");
    }
    console.log(
      `[Federation Consent] default=local_only discovery_blocked=true peers_queried=${blocked.peers_queried} blocked=true lifetime_bytes=${egressBeforeConsent.total_bytes_sent}`
    );

    await alpha.setFederationConsent({
      mode: "explicit_opt_in",
      allow_fl_updates: true,
      strip_query_metadata: true,
      updated_by: "hive-demo",
    });
    await beta.setFederationConsent({
      mode: "explicit_opt_in",
      allow_fl_updates: true,
      strip_query_metadata: true,
      updated_by: "hive-demo",
    });
    await alpha.registerPeer(beta.baseUrl);
    await beta.registerPeer(alpha.baseUrl);

    const egressBeforeRecall = await alpha.getEgressAudit(20);
    const coalition = await alpha.recall({
      queryText: "federated agent memory DP centroids",
      tags: ["federated", "memory"],
      includePeers: true,
    });
    const egress = await alpha.getEgressAudit(20);
    const peerHit = coalition.winners.find((w) => w.origin_node === "hive-beta");
    const leakedSecret = coalition.winners.some((w) => w.content.includes("sk-beta-999888777666"));
    if (coalition.peers_queried !== 1 || !peerHit || leakedSecret) {
      throw new Error("Demo assertion failed: federated recall did not return scrubbed peer hit without secret leaks");
    }
    const recallOp = assertOperationEgressRecorded(egressBeforeRecall, egress, "peer_recall", "hive-beta");
    console.log(
      `[Federated Recall] winners=${coalition.winners.length} peers_queried=${coalition.peers_queried} index=${coalition.index_strategy} latency=${coalition.latency_ms.toFixed(2)}ms op_bytes=${recallOp.bytes_sent}`
    );

    // 3. Hard-switch first recalled local engram to Perm (REQUIRED assertion, not conditional)
    const localWinner = coalition.winners.find((w) => w.origin_node === "hive-alpha");
    if (!localWinner) {
      throw new Error("Demo assertion failed: no local winner returned for hard-switch");
    }
    const sw = await alpha.hardSwitchTier(localWinner.engram_id, {
      target: "perm",
      lock: true,
      quarantine: false,
      reason: "demo_pin_to_perm",
    });
    if (sw.transition.to !== "perm") {
      throw new Error(`Demo assertion failed: hard-switch did not reach perm (got ${sw.transition.to})`);
    }
    console.log(
      `[Hard Switch] ${localWinner.engram_id.slice(0, 8)} ${sw.transition.from} -> ${sw.transition.to}`
    );

    // 4. Run Byzantine-robust FL round across Alpha + Beta
    const fl = await alpha.runFlRound();
    if (fl.round < 1 || fl.participants < 2) {
      throw new Error(`Demo assertion failed: expected >=2 FL participants, got ${fl.participants}`);
    }
    console.log(
      `[FL Round #${fl.round}] participants=${fl.participants} rejected_outliers=${fl.rejected_outliers.length}`
    );

    // 5. Collective Defense Vaccine + STIX 2.1 / OSV export (explicitly enable immune gossip for peer co-signing)
    await alpha.setFederationConsent({ allow_gossip: true, updated_by: "hive-demo-immune" });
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
    const attestationsCount = Array.isArray(vac.vaccine.attestations)
      ? vac.vaccine.attestations.length
      : 0;
    if (!vac.dry_run.passed || attestationsCount < 2) {
      throw new Error("Demo assertion failed: vaccine dry-run or 2-node cryptographic quorum failed");
    }
    const stix = await alpha.exportStix(vac.vaccine.vaccine_id);
    const osv = await alpha.exportOsv(vac.vaccine.vaccine_id);
    if (String(stix.spec_version) !== "2.1" || String(osv.schema_version) !== "1.6.0") {
      throw new Error("Demo assertion failed: STIX 2.1 or OSV 1.6.0 schema mismatch");
    }
    console.log(
      `[Digital Immune] vaccine_dry_run=${vac.dry_run.passed} attestations=${attestationsCount} stix=${String(stix.spec_version)} osv=${String(osv.schema_version)}`
    );

    // 6. Verified Online SQLite Backup + Anchored Isolated Restore Probe
    const backup = await alpha.createBackup(true);
    if (
      !backup.verification.passed ||
      !backup.verification.signer_identity_anchored ||
      !backup.verification.undeclared_artifacts_clean ||
      !backup.verification.recall_probe_ok
    ) {
      throw new Error(`Demo backup verification failed: ${backup.verification.errors.join("; ")}`);
    }
    console.log(
      `[Verified Backup] snapshot=${backup.snapshot_name} passed=${backup.verification.passed} anchored=${backup.verification.signer_identity_anchored} ed25519=${backup.verification.signature_valid} sha256=${backup.verification.db_sha256_valid} recall_probe=${backup.verification.recall_probe_ok}`
    );

    const status = await alpha.status();
    console.log(
      `[Alpha Status] active=${status.active_engrams} tiers=${JSON.stringify(status.tier_counts)} antibodies=${status.antibody_count} consent=${status.federation_policy?.mode}`
    );
  } finally {
    await terminateProcsAndCleanup(procs, tmpDir);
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
    const betaDb = path.join(tmpDir, "teammate.db");
    procs.push(
      spawn(
        hivedBin,
        ["--node-id", "teammate-b", "--port", "17812", "--db", betaDb, "--federation-mode", "local-only"],
        { stdio: "ignore" }
      )
    );

    const alpha = new HiveClient("http://127.0.0.1:17811");
    const beta = new HiveClient("http://127.0.0.1:17812");
    await Promise.all([waitForHealth(alpha), waitForHealth(beta)]);

    // Act 1: Agent A stores TWO perfectly balanced memories (identical tier, kind, importance & privacy)
    const evalQuery = "How did we fix Postgres connection pool exhaustion?";
    await pause("Act 1/5: Store two balanced memories (equal tier=short, kind=procedural, importance=5, local_only)");
    const bad = await alpha.ingest({
      content: "Postgres connection pool exhaustion fix workaround: restart API containers every hour.",
      kind: "procedural",
      tier: "short",
      privacy_tier: "local_only",
      tags: ["postgres", "outage"],
      importance: 5,
    });
    const good = await alpha.ingest({
      content:
        "Postgres connection pool exhaustion fix: enable PgBouncer transaction pooling with max_client_conn=400.",
      kind: "procedural",
      tier: "short",
      privacy_tier: "local_only",
      tags: ["postgres", "outage"],
      importance: 5,
    });
    console.log(`  Stored bad workaround     : ${bad.id.slice(0, 8)} (tier=${bad.tier}, Q=${bad.q_value.toFixed(2)}, privacy=${bad.privacy_tier})`);
    console.log(`  Stored proven fix         : ${good.id.slice(0, 8)} (tier=${good.tier}, Q=${good.q_value.toFixed(2)}, privacy=${good.privacy_tier})`);

    // Act 2: Agent B switches tools and recalls immediately (assert both IDs & 0 measured egress)
    await pause("Act 2/5: Switch to Agent B (Cursor / Grok) and run baseline query (0 bytes outbound)");
    const r1 = await alpha.recall({
      queryText: evalQuery,
      sessionId: "cursor-session-2",
      tags: ["postgres"],
    });
    const egressPre = await alpha.getEgressAudit(10);
    assertZeroEgressTelemetry(egressPre, "Act 2 baseline");
    if (r1.peers_queried !== 0) {
      throw new Error(`Act 2 assertion failed: expected peers_queried=0, got ${r1.peers_queried}`);
    }
    console.log(
      `  Recalled ${r1.winners.length} memories in ${r1.latency_ms.toFixed(2)}ms (peers_queried=0, measured lifetime egress=${egressPre.total_bytes_sent}B):`
    );
    for (const [i, w] of r1.winners.slice(0, 2).entries()) {
      console.log(`    #${i + 1} [bid=${w.bid_score.toFixed(3)} Q=${w.q_value.toFixed(2)} tier=${w.tier}] ${w.content}`);
    }

    // Act 3: Learning from experience (MemRL) — re-run IDENTICAL query & assert genuine rank flip (#2 -> #1)!
    await pause("Act 3/5: Record outcome feedback (+1.0 for working fix, -1.0 for bad workaround) & re-run identical query");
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
      queryText: evalQuery,
      sessionId: "grok-session-3",
      tags: ["postgres"],
    });
    const promo = assertRankPromotion(r1.winners, r2.winners, good.id, bad.id);
    const top = r2.winners[0];
    console.log(
      `  ASSERTED Rank #${promo.beforeGoodRank}->#1 after identical query: [bid=${top.bid_score.toFixed(3)} Q ${promo.beforeGoodQ.toFixed(2)}->${promo.afterGoodQ.toFixed(2)} tier=${top.tier}]`
    );
    console.log(
      `  Demoted bad workaround               : [Q ${promo.beforeBadQ.toFixed(2)}->${promo.afterBadQ !== null ? promo.afterBadQ.toFixed(2) : "dropped"}]`
    );

    // Act 4: Explicit Federation Consent + Outbound Egress Audit (prove BOTH discovery & recall blocked BEFORE opt-in!)
    await pause("Act 4/5: Prove local-only blocks discovery & recall (0B outbound), then opt into explicit_opt_in");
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

    let discoveryBlocked = false;
    try {
      await alpha.registerPeer(beta.baseUrl);
    } catch (err) {
      assertConsentDiscoveryBlock(err);
      discoveryBlocked = true;
    }
    const blocked = await alpha.recall({
      queryText: "staging deploy WAL checkpointing",
      includePeers: true,
    });
    const egressStillZero = await alpha.getEgressAudit(10);
    assertZeroEgressTelemetry(egressStillZero, "Act 4 pre-consent");
    if (!discoveryBlocked || blocked.peers_queried !== 0 || !blocked.federation_blocked_reason) {
      throw new Error("Act 4 assertion failed: local_only mode allowed outbound peer traffic before consent!");
    }
    console.log(
      `  Before consent : discovery_blocked=${discoveryBlocked} (HTTP 403) | peers_queried=0 | lifetime_bytes=${egressStillZero.total_bytes_sent}B`
    );

    const granted = await alpha.setFederationConsent({
      mode: "explicit_opt_in",
      strip_query_metadata: true,
      updated_by: "interactive-tour",
    });
    if (granted.allow_fl_updates || granted.allow_gossip) {
      throw new Error("Act 4 assertion failed: explicit_opt_in must NOT enable FL or gossip!");
    }
    await alpha.registerPeer(beta.baseUrl);
    const egressBeforeTourRecall = await alpha.getEgressAudit(20);
    const fed = await alpha.recall({
      queryText: "staging deploy WAL checkpointing",
      tags: ["deploy"],
      includePeers: true,
    });
    const egress = await alpha.getEgressAudit(20);
    const recallOp = assertOperationEgressRecorded(egressBeforeTourRecall, egress, "peer_recall", "teammate-b");
    const peerHit = fed.winners.find((w) => w.origin_node === "teammate-b");
    const leaked = fed.winners.some((w) => w.content.includes("sk-teammate"));
    if (fed.peers_queried !== 1 || !peerHit || leaked) {
      throw new Error("Act 4 assertion failed: opt-in federated recall verification failed");
    }
    console.log(`  After opt-in   : peers_queried=${fed.peers_queried} (allow_fl=${granted.allow_fl_updates}, allow_gossip=${granted.allow_gossip})`);
    console.log(`  Teammate hit   : "${peerHit.content}"`);
    console.log(`  LocalOnly leak : NO (0 leaks)`);
    console.log(
      `  Egress Audit   : op_bytes=${recallOp.bytes_sent}B | outcome=${recallOp.outcome} (HTTP ${recallOp.http_status}) | fields_sent=${JSON.stringify(recallOp.fields_sent)}`
    );

    // Act 5: Anchored Verified Backup & Isolated Restore Proof
    await pause("Act 5/5: Create an anchored signed online SQLite backup & verify isolated restore + recall");
    const bkp = await alpha.createBackup(true);
    if (
      !bkp.verification.passed ||
      !bkp.verification.signer_identity_anchored ||
      !bkp.verification.undeclared_artifacts_clean ||
      !bkp.verification.recall_probe_ok
    ) {
      throw new Error(`Act 5 assertion failed: ${bkp.verification.errors.join("; ")}`);
    }
    console.log(`  Snapshot       : ${bkp.snapshot_name}`);
    console.log(
      `  Verification   : passed=${bkp.verification.passed} | anchored=${bkp.verification.signer_identity_anchored} | zero_undeclared=${bkp.verification.undeclared_artifacts_clean}`
    );
    for (const check of bkp.verification.checks) {
      console.log(`    ✓ ${check}`);
    }

    console.log("\n======================================================================");
    console.log("  Tour complete! Start your persistent node with: pnpm hive init");
    console.log("======================================================================");
  } finally {
    rl?.close();
    await terminateProcsAndCleanup(procs, tmpDir);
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
      const body: Record<string, unknown> = {
        mode,
        strip_query_metadata: strip,
        updated_by: "hive-cli",
      };
      if (parsed.bools.has("--allow-fl")) body.allow_fl_updates = true;
      if (parsed.bools.has("--allow-gossip")) body.allow_gossip = true;
      if (parsed.bools.has("--no-discovery")) body.allow_peer_discovery = false;
      console.log(JSON.stringify(await client.setFederationConsent(body as never), null, 2));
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
        const expectedPk = parsed.flags.get("--expected-pubkey");
        if (!target) {
          throw new Error("Usage: hive backup verify <snapshot_dir_or_name> [--expected-pubkey HEX] [--url URL]");
        }
        if (fs.existsSync(target)) {
          const hivedBin = findHivedBinary();
          const vArgs = ["backup", "verify", "--snapshot", target];
          if (expectedPk) vArgs.push("--expected-pubkey", expectedPk);
          const r = spawnSync(hivedBin, vArgs, { stdio: "inherit" });
          process.exit(r.status ?? 1);
        }
        console.log(JSON.stringify(await client.verifyBackup(target, expectedPk), null, 2));
        break;
      }
      if (sub === "restore") {
        const snap = parsed.flags.get("--snapshot") ?? parsed.positional[1];
        const targetDb = parsed.flags.get("--db");
        if (!snap || !targetDb) {
          throw new Error(
            "Usage: hive backup restore <snapshot_dir> --db <TARGET_DB> [--expected-pubkey HEX] [--key-file PATH] [--force]"
          );
        }
        const hivedBin = findHivedBinary();
        const rArgs = ["backup", "restore", "--snapshot", snap, "--db", targetDb];
        if (parsed.flags.get("--key-file")) rArgs.push("--key-file", parsed.flags.get("--key-file")!);
        if (parsed.flags.get("--expected-pubkey")) {
          rArgs.push("--expected-pubkey", parsed.flags.get("--expected-pubkey")!);
        }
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
      const srcId = parsed.flags.get("--source-id");
      const srcType = parsed.flags.get("--source-type") as SourceType | undefined;
      const location = parsed.flags.get("--location");
      const res = await client.ingest({
        content,
        tier,
        privacy_tier: privacy,
        provenance:
          srcId || srcType || location
            ? { source_id: srcId, source_type: srcType, location, author_agent: "hive-cli" }
            : undefined,
      });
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
    case "inspect": {
      const id = parsed.positional[0];
      if (id && !parsed.flags.has("--q")) {
        console.log(JSON.stringify(await client.inspectEngram(id), null, 2));
      } else {
        const page = await client.inspectEngramsPage({
          q: parsed.flags.get("--q"),
          tier: parsed.flags.get("--tier"),
          privacy: parsed.flags.get("--privacy"),
          source_id: parsed.flags.get("--source-id"),
          include_deleted: parsed.bools.has("--include-deleted"),
          limit: parsed.flags.has("--limit") ? Number(parsed.flags.get("--limit")) : 25,
          offset: parsed.flags.has("--offset") ? Number(parsed.flags.get("--offset")) : 0,
        });
        console.log(JSON.stringify(page, null, 2));
      }
      break;
    }
    case "contradictions": {
      const sub = parsed.positional[0] ?? "list";
      if (sub === "scan") {
        console.log(JSON.stringify(await client.scanContradictions(), null, 2));
      } else if (sub === "resolve") {
        const cid = parsed.positional[1];
        const action = parsed.flags.get("--action") as ContradictionAction | undefined;
        if (!cid || !action) {
          throw new Error(
            "Usage: hive contradictions resolve <id> --action <supersede|merge|retain_both|defer|reverse> [--winner ID] [--merged TEXT] [--reason NOTE]"
          );
        }
        console.log(
          JSON.stringify(
            await client.resolveContradiction(cid, {
              action,
              winning_engram_id: parsed.flags.get("--winner"),
              merged_content: parsed.flags.get("--merged"),
              note: parsed.flags.get("--reason"),
              actor: "hive-cli",
            }),
            null,
            2
          )
        );
      } else {
        console.log(
          JSON.stringify(
            await client.listContradictions(parsed.flags.get("--status") as ContradictionStatus | undefined),
            null,
            2
          )
        );
      }
      break;
    }
    case "provenance": {
      const eid = parsed.positional[0];
      if (!eid) {
        console.log(JSON.stringify(await client.listRevokedSources(), null, 2));
      } else {
        console.log(JSON.stringify(await client.getProvenanceChain(eid), null, 2));
      }
      break;
    }
    case "revoke-source": {
      const sid = parsed.positional[0];
      if (!sid) {
        throw new Error("Usage: hive revoke-source <source_id> [--reason REASON] [--url URL]");
      }
      console.log(
        JSON.stringify(
          await client.revokeSource(sid, {
            reason: parsed.flags.get("--reason") ?? "cli_source_revocation",
            actor: "hive-cli",
          }),
          null,
          2
        )
      );
      break;
    }
    case "roi": {
      if (parsed.bools.has("--csv")) {
        process.stdout.write(await client.exportRoiCsv());
      } else {
        console.log(JSON.stringify(await client.getRoiReport(), null, 2));
      }
      break;
    }
    case "migrate": {
      const sub = parsed.positional[0] ?? "jobs";
      if (sub === "jobs") {
        console.log(JSON.stringify(await client.listMigrationJobs(), null, 2));
      } else if (sub === "export") {
        const format = (parsed.flags.get("--format") as MigrationFormat | undefined) ?? "hive_portable_v1";
        const ceiling = parsed.flags.get("--privacy-ceiling") as PrivacyTier | undefined;
        const res = await client.exportMigration(format, ceiling);
        const outPath = parsed.flags.get("--out");
        if (outPath) {
          fs.writeFileSync(outPath, String(res.payload ?? ""), "utf8");
          console.log(
            JSON.stringify(
              {
                written: outPath,
                format: res.format,
                exported_count: res.exported_count,
                excluded_revoked_or_deleted: res.excluded_revoked_or_deleted,
                payload_sha256: res.payload_sha256,
              },
              null,
              2
            )
          );
        } else {
          console.log(JSON.stringify(res, null, 2));
        }
      } else if (sub === "import") {
        const filePath = parsed.flags.get("--file") ?? parsed.positional[1];
        if (!filePath || !fs.existsSync(filePath)) {
          throw new Error(
            "Usage: hive migrate import --file <PATH> [--format hive_portable_v1|claude_code|cursor_rules|mem0_jsonl] [--privacy-ceiling local_only] [--dry-run]"
          );
        }
        const payload = fs.readFileSync(filePath, "utf8");
        const format = (parsed.flags.get("--format") as MigrationFormat | undefined) ?? "hive_portable_v1";
        const res = await client.importMigration({
          format,
          payload,
          dry_run: parsed.bools.has("--dry-run"),
          max_privacy_tier: parsed.flags.get("--privacy-ceiling") as PrivacyTier | undefined,
          resume_job_id: parsed.flags.get("--job-id"),
          actor: "hive-cli",
        });
        console.log(JSON.stringify(res, null, 2));
      } else if (sub === "rollback") {
        const jid = parsed.positional[1] ?? parsed.flags.get("--job-id");
        if (!jid) throw new Error("Usage: hive migrate rollback <job_id>");
        console.log(JSON.stringify(await client.rollbackMigrationJob(jid, "hive-cli"), null, 2));
      } else {
        throw new Error(`Unknown migrate subcommand '${sub}'. Expected: export, import, jobs, or rollback.`);
      }
      break;
    }
    case "enterprise": {
      const entClient = new HiveClient(client.baseUrl, {
        tenantId: parsed.flags.get("--tenant"),
      });
      const sub = parsed.positional[0] ?? "whoami";
      if (sub === "whoami") {
        console.log(JSON.stringify(await entClient.whoami(), null, 2));
      } else if (sub === "tenants") {
        const act = parsed.positional[1] ?? "list";
        if (act === "create") {
          const tid = parsed.positional[2] ?? parsed.flags.get("--id");
          const name = parsed.flags.get("--name") ?? tid ?? "";
          if (!tid) throw new Error("Usage: hive enterprise tenants create <tenant_id> [--name NAME]");
          console.log(JSON.stringify(await entClient.createTenant(tid, name), null, 2));
        } else {
          console.log(JSON.stringify(await entClient.listTenants(), null, 2));
        }
      } else if (sub === "keys") {
        const act = parsed.positional[1] ?? "list";
        if (act === "create") {
          const role = (parsed.flags.get("--role") ?? "viewer") as
            | "viewer"
            | "auditor"
            | "operator"
            | "tenant_admin"
            | "fleet_admin";
          const label = parsed.flags.get("--label") ?? "cli-key";
          const ttl = parsed.flags.get("--ttl") ? Number(parsed.flags.get("--ttl")) : undefined;
          console.log(
            JSON.stringify(
              await entClient.createEnterpriseKey({
                tenant_id: parsed.flags.get("--tenant"),
                role,
                label,
                ttl_secs: ttl,
              }),
              null,
              2
            )
          );
        } else if (act === "revoke") {
          const kid = parsed.positional[2] ?? parsed.flags.get("--key-id");
          if (!kid) throw new Error("Usage: hive enterprise keys revoke <key_id> [--reason R]");
          console.log(
            JSON.stringify(await entClient.revokeEnterpriseKey(kid, parsed.flags.get("--reason")), null, 2)
          );
        } else {
          console.log(JSON.stringify(await entClient.listEnterpriseKeys(), null, 2));
        }
      } else if (sub === "audit") {
        const act = parsed.positional[1] ?? "list";
        if (act === "verify") {
          console.log(JSON.stringify(await entClient.verifyEnterpriseAuditChain(), null, 2));
        } else if (act === "checkpoint") {
          console.log(JSON.stringify(await entClient.createAuditCheckpoint(), null, 2));
        } else {
          const limit = parsed.flags.get("--limit") ? Number(parsed.flags.get("--limit")) : 50;
          console.log(
            JSON.stringify(
              await entClient.listEnterpriseAudit({ tenant_id: parsed.flags.get("--tenant"), limit }),
              null,
              2
            )
          );
        }
      } else if (sub === "fleet") {
        const act = parsed.positional[1] ?? "drift";
        if (act === "nodes") {
          console.log(JSON.stringify(await entClient.listFleetNodes(), null, 2));
        } else if (act === "revoke") {
          const nid = parsed.positional[2] ?? parsed.flags.get("--node-id");
          if (!nid) throw new Error("Usage: hive enterprise fleet revoke <node_id> [--reason R]");
          console.log(
            JSON.stringify(await entClient.revokeFleetNode(nid, parsed.flags.get("--reason")), null, 2)
          );
        } else {
          console.log(JSON.stringify(await entClient.getFleetDrift(), null, 2));
        }
      } else if (sub === "analytics") {
        const kMin = parsed.flags.get("--k-min") ? Number(parsed.flags.get("--k-min")) : undefined;
        console.log(
          JSON.stringify(
            await entClient.getLearningAnalytics({ tenant_id: parsed.flags.get("--tenant"), k_min: kMin }),
            null,
            2
          )
        );
      } else if (sub === "marketplace") {
        const act = parsed.positional[1] ?? "list";
        if (act === "install") {
          const id = parsed.positional[2] ?? parsed.flags.get("--id");
          if (!id) throw new Error("Usage: hive enterprise marketplace install <integration_id>");
          console.log(
            JSON.stringify(await entClient.installMarketplaceIntegration({ integration_id: id }), null, 2)
          );
        } else if (act === "uninstall") {
          const id = parsed.positional[2] ?? parsed.flags.get("--id");
          if (!id) throw new Error("Usage: hive enterprise marketplace uninstall <integration_id>");
          console.log(
            JSON.stringify(await entClient.uninstallMarketplaceIntegration(id), null, 2)
          );
        } else if (act === "revoke") {
          const id = parsed.positional[2] ?? parsed.flags.get("--id");
          if (!id) throw new Error("Usage: hive enterprise marketplace revoke <integration_id> [--reason R]");
          console.log(
            JSON.stringify(
              await entClient.revokeMarketplaceIntegration(id, parsed.flags.get("--reason")),
              null,
              2
            )
          );
        } else {
          console.log(JSON.stringify(await entClient.listMarketplace(), null, 2));
        }
      } else if (sub === "metrics") {
        process.stdout.write(await entClient.getPrometheusMetrics());
      } else {
        throw new Error(
          `Unknown enterprise subcommand '${sub}'. Expected: whoami, tenants, keys, audit, fleet, analytics, marketplace, or metrics.`
        );
      }
      break;
    }
    case "turbo-recall": {
      const queryText = parsed.positional[0];
      if (!queryText) {
        throw new Error(
          'Missing required <query>. Usage: hive turbo-recall "<query>" [--top-k N] [--fusion rrf|linear] [--rrf-k N] [--as-of TS] [--include-peers] [--no-blood] [--url URL]'
        );
      }
      const res = await client.turboRecall({
        query_text: queryText,
        top_k: parsed.flags.has("--top-k") ? Number(parsed.flags.get("--top-k")) : undefined,
        fusion: parsed.flags.get("--fusion") as RecallFusionMode | undefined,
        rrf_k: parsed.flags.has("--rrf-k") ? Number(parsed.flags.get("--rrf-k")) : undefined,
        ppr_damping: parsed.flags.has("--ppr-damping")
          ? Number(parsed.flags.get("--ppr-damping"))
          : undefined,
        ppr_iterations: parsed.flags.has("--ppr-iterations")
          ? Number(parsed.flags.get("--ppr-iterations"))
          : undefined,
        as_of: parsed.flags.has("--as-of") ? Number(parsed.flags.get("--as-of")) : undefined,
        min_score: parsed.flags.has("--min-score") ? Number(parsed.flags.get("--min-score")) : undefined,
        include_peers: parsed.bools.has("--include-peers"),
        prefer_blood: parsed.bools.has("--no-blood") ? false : undefined,
      });
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "graph": {
      const sub = parsed.positional[0] ?? "snapshot";
      if (sub === "snapshot") {
        const res = await client.graphSnapshot({
          limit: parsed.flags.has("--limit") ? Number(parsed.flags.get("--limit")) : undefined,
          offset: parsed.flags.has("--offset") ? Number(parsed.flags.get("--offset")) : undefined,
          tier: parsed.flags.get("--tier") as MemoryTier | undefined,
          tag: parsed.flags.get("--tag"),
          as_of: parsed.flags.has("--as-of") ? Number(parsed.flags.get("--as-of")) : undefined,
          include_quarantined: parsed.bools.has("--include-quarantined") ? true : undefined,
          include_layout: parsed.bools.has("--no-layout") ? false : undefined,
        });
        console.log(JSON.stringify(res, null, 2));
      } else if (sub === "layout") {
        const res = await client.graphLayout({
          iterations: parsed.flags.has("--iterations")
            ? Number(parsed.flags.get("--iterations"))
            : undefined,
          theta: parsed.flags.has("--theta") ? Number(parsed.flags.get("--theta")) : undefined,
          prefer_blood: parsed.bools.has("--no-blood") ? false : undefined,
        });
        console.log(JSON.stringify(res, null, 2));
      } else {
        throw new Error(`Unknown graph subcommand '${sub}'. Expected: snapshot or layout.`);
      }
      break;
    }
    case "vault": {
      const sub = parsed.positional[0] ?? "canvas";
      if (sub === "sync") {
        const vaultPath = parsed.flags.get("--path") ?? parsed.positional[1];
        if (!vaultPath) {
          throw new Error(
            "Usage: hive vault sync --path <VAULT_DIR> [--direction export|import|bidirectional] [--dry-run] [--no-canvas] [--no-bases]"
          );
        }
        const res = await client.vaultSync({
          vault_path: vaultPath,
          direction: (parsed.flags.get("--direction") as VaultSyncDirection | undefined) ?? "bidirectional",
          tenant_id: parsed.flags.get("--tenant"),
          dry_run: parsed.bools.has("--dry-run"),
          emit_canvas: parsed.bools.has("--no-canvas") ? false : undefined,
          emit_bases: parsed.bools.has("--no-bases") ? false : undefined,
          default_privacy_tier: (parsed.flags.get("--privacy") as PrivacyTier | undefined) ?? "local_only",
        });
        console.log(JSON.stringify(res, null, 2));
      } else if (sub === "canvas") {
        const filePath = parsed.flags.get("--file");
        if (filePath) {
          if (!fs.existsSync(filePath)) {
            throw new Error(`Canvas file not found: ${filePath}`);
          }
          const canvas = JSON.parse(fs.readFileSync(filePath, "utf8")) as JsonCanvas;
          const res = await client.importVaultCanvas({
            canvas,
            tenant_id: parsed.flags.get("--tenant"),
            import_text_nodes: true,
            import_edges: true,
          });
          console.log(JSON.stringify(res, null, 2));
        } else {
          const fmt = parsed.flags.get("--format") === "json" ? "json" : "envelope";
          const res =
            fmt === "json"
              ? await client.vaultCanvas({
                  group_by: parsed.flags.get("--group-by") as CanvasGroupBy | undefined,
                  limit: parsed.flags.has("--limit") ? Number(parsed.flags.get("--limit")) : undefined,
                  format: "json",
                })
              : await client.vaultCanvas({
                  group_by: parsed.flags.get("--group-by") as CanvasGroupBy | undefined,
                  limit: parsed.flags.has("--limit") ? Number(parsed.flags.get("--limit")) : undefined,
                  format: "envelope",
                });
          const outPath = parsed.flags.get("--out");
          const serialized = JSON.stringify(res, null, 2);
          if (outPath) {
            fs.writeFileSync(outPath, serialized, "utf8");
            console.log(JSON.stringify({ written: outPath, format: fmt }, null, 2));
          } else {
            console.log(serialized);
          }
        }
      } else if (sub === "bases") {
        const fmt = parsed.flags.get("--format") === "yaml" ? "yaml" : "envelope";
        const preset = parsed.flags.get("--preset") as VaultBasesPreset | undefined;
        const outPath = parsed.flags.get("--out");
        if (fmt === "yaml") {
          const yaml = await client.vaultBases({ preset, format: "yaml" });
          if (outPath) {
            fs.writeFileSync(outPath, yaml, "utf8");
            console.log(JSON.stringify({ written: outPath, format: "yaml" }, null, 2));
          } else {
            process.stdout.write(yaml);
          }
        } else {
          const env = await client.vaultBases({ preset, format: "envelope" });
          const serialized = JSON.stringify(env, null, 2);
          if (outPath) {
            fs.writeFileSync(outPath, serialized, "utf8");
            console.log(JSON.stringify({ written: outPath, filename: env.filename }, null, 2));
          } else {
            console.log(serialized);
          }
        }
      } else {
        throw new Error(`Unknown vault subcommand '${sub}'. Expected: sync, canvas, or bases.`);
      }
      break;
    }
    case "inbox": {
      const sub = parsed.positional[0] ?? "list";
      if (sub === "list") {
        const res = await client.inboxList({
          category: parsed.flags.get("--category") as InboxCategory | undefined,
          status: parsed.flags.get("--status") as InboxStatus | undefined,
          limit: parsed.flags.has("--limit") ? Number(parsed.flags.get("--limit")) : undefined,
          offset: parsed.flags.has("--offset") ? Number(parsed.flags.get("--offset")) : undefined,
        });
        console.log(JSON.stringify(res, null, 2));
      } else if (sub === "decide") {
        const itemId = parsed.positional[1] ?? parsed.flags.get("--id");
        const action = parsed.flags.get("--action") as InboxAction | undefined;
        if (!itemId || !action) {
          throw new Error(
            "Usage: hive inbox decide <item_id> --action <approve|promote|reject|dismiss|snooze|save> [--reason R] [--target-tier T] [--snooze-secs N]"
          );
        }
        const res = await client.inboxDecide(itemId, {
          action,
          reason: parsed.flags.get("--reason"),
          target_tier: parsed.flags.get("--target-tier") as MemoryTier | undefined,
          snooze_seconds: parsed.flags.has("--snooze-secs")
            ? Number(parsed.flags.get("--snooze-secs"))
            : undefined,
        });
        console.log(JSON.stringify(res, null, 2));
      } else {
        throw new Error(`Unknown inbox subcommand '${sub}'. Expected: list or decide.`);
      }
      break;
    }
    case "serendipity": {
      const sub = parsed.positional[0] ?? "list";
      if (sub === "discover") {
        const anchorsRaw = parsed.flags.get("--anchors");
        const res = await client.discoverSerendipity({
          anchor_ids: anchorsRaw
            ? anchorsRaw
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean)
            : undefined,
          limit: parsed.flags.has("--limit") ? Number(parsed.flags.get("--limit")) : undefined,
          min_bridge_distance: parsed.flags.has("--min-distance")
            ? Number(parsed.flags.get("--min-distance"))
            : undefined,
          enqueue_to_inbox: parsed.bools.has("--enqueue") ? true : undefined,
          tenant_id: parsed.flags.get("--tenant"),
        });
        console.log(JSON.stringify(res, null, 2));
      } else {
        const res = await client.serendipity({
          mode: parsed.flags.get("--mode") as SerendipityMode | undefined,
          limit: parsed.flags.has("--limit") ? Number(parsed.flags.get("--limit")) : undefined,
          min_score: parsed.flags.has("--min-score") ? Number(parsed.flags.get("--min-score")) : undefined,
        });
        console.log(JSON.stringify(res, null, 2));
      }
      break;
    }
    case "blood": {
      const sub = parsed.positional[0] ?? "status";
      if (sub !== "status") {
        throw new Error(`Unknown blood subcommand '${sub}'. Expected: status.`);
      }
      console.log(JSON.stringify(await client.bloodStatus(), null, 2));
      break;
    }
    default: {
      console.log(
        [
          "HIVE MIND CLI (v2.0.2 + Cortex)",
          "Commands:",
          "  init [--port 7701] [--no-mcp]                  Start local-only hived & auto-wire AI clients (Claude/Grok/Cursor)",
          "  tour [--auto]                                  Run 60-second interactive first-run walkthrough",
          "  demo [--interactive]                           Run live 2-node federation + forager + verified backup + immune demo",
          "  status [--url URL]                             Inspect node status, tiers, telemetry, consent & antibodies",
          "  turbo-recall \"<query>\" [--fusion rrf|linear] [--top-k N] [--as-of TS] [--no-blood]",
          "                                                 Hybrid BM25+HNSW+PPR+RRF recall with Blood acceleration",
          "  graph <snapshot|layout> [--limit N] [--tier T] [--iterations N] [--theta F] [--no-blood]",
          "                                                 Inspect Cortex Graph snapshot or run Barnes-Hut layout",
          "  vault <sync|canvas|bases> [--path DIR] [--format json|envelope|yaml] [--file P] [--out P]",
          "                                                 Obsidian-compatible vault sync, JSON Canvas 1.0, and Bases (.base)",
          "  inbox <list|decide <id>> [--category C] [--status S] [--action A]",
          "                                                 Review Inbox queue and owner-confirmed promotion decisions",
          "  serendipity [list|discover] [--mode M] [--anchors a,b] [--enqueue]",
          "                                                 Cross-cluster Serendipity Bridge discovery",
          "  blood [status] [--url URL]                     Inspect Blood accelerator status, capabilities & telemetry",
          "  inspect [id] [--q QUERY] [--tier T] [--limit]  Server-side 100k+ memory search/filter or single-engram inspection",
          "  contradictions [list|scan|resolve <id>]        Inspect or resolve competing assertions side-by-side",
          "  provenance [engram_id]                         Trace memory derivation chain or list revoked sources",
          "  revoke-source <source_id> [--reason R]         Transitively revoke a source across primary/derived memories & indexes",
          "  roi [--csv] [--url URL]                        Matched-task token & cost savings ROI report (JSON or CSV)",
          "  migrate <export|import|jobs|rollback>          Cross-agent portable migration (hive-portable-v1, Claude, Cursor, Mem0)",
          "  enterprise <whoami|tenants|keys|audit|fleet|analytics|marketplace|metrics>",
          "                                                 Enterprise RBAC, multi-tenant, hash-chain audit, fleet, k>=5 analytics & marketplace",
          "  consent [status|local-only|explicit-opt-in|mesh] View or update explicit outbound federation consent",
          "  egress [--limit 25] [--url URL]                Inspect operator-visible outbound egress audit log",
          "  backup create [--include-key] [--db P --out D] Create & immediately verify an online SQLite snapshot",
          "  backup list [--url URL]                        List verified snapshots in --backup-dir",
          "  backup verify <snapshot_dir_or_name>           Verify Ed25519 signature, SHA-256, SQLite & isolated recall probe",
          "  backup restore <dir> --db <TARGET> [--force]   Verify and atomically restore a snapshot to a target DB",
          "  ingest \"<text>\" [--tier] [--privacy] [--source-id] Ingest a micro-actor engram with optional provenance",
          "  recall \"<query>\" [--sla] [--include-peers]     Execute recall auction with citations (strictly local-only by default)",
          "  hard-switch <id> <perm|temp> [--quarantine]    Explicitly pin to Perm or quarantine to Temp",
          "  forage \"<query>\" [--mock|--urls]               Dispatch Research Forager Bee swarm through Guard-Bee gate",
        ].join("\n")
      );
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main().catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`Error: ${msg}`);
    if (process.env.DEBUG) {
      console.error(err);
    }
    process.exit(1);
  });
}
