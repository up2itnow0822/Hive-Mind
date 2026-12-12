import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawn, ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { HiveClient } from "./client.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const debugBin = path.join(repoRoot, "target", "debug", "hived");
const releaseBin = path.join(repoRoot, "target", "release", "hived");
const hivedBin = (() => {
  const hasD = fs.existsSync(debugBin);
  const hasR = fs.existsSync(releaseBin);
  if (hasD && hasR) {
    return fs.statSync(releaseBin).mtimeMs >= fs.statSync(debugBin).mtimeMs ? releaseBin : debugBin;
  }
  return hasR ? releaseBin : debugBin;
})();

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
  let tmpDir: string;
  const clientA = new HiveClient("http://127.0.0.1:17701");
  const clientB = new HiveClient("http://127.0.0.1:17702");

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hive-sdk-test-"));
    procA = spawn(
      hivedBin,
      [
        "--node-id",
        "sdk-alpha",
        "--port",
        "17701",
        "--db",
        path.join(tmpDir, "alpha.db"),
        "--backup-dir",
        path.join(tmpDir, "backups"),
      ],
      { stdio: "ignore" }
    );
    procB = spawn(
      hivedBin,
      ["--node-id", "sdk-beta", "--port", "17702", "--db", path.join(tmpDir, "beta.db")],
      { stdio: "ignore" }
    );
    await Promise.all([waitForHealth(clientA), waitForHealth(clientB)]);
  });

  afterAll(() => {
    procA?.kill("SIGTERM");
    procB?.kill("SIGTERM");
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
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

    // 1. Default local-only consent blocks BOTH outbound peer discovery AND outbound peer recall!
    const consentBefore = await clientA.getFederationConsent();
    expect(consentBefore.mode).toBe("local_only");
    expect(consentBefore.allow_peer_recall).toBe(false);
    expect(consentBefore.allow_fl_updates).toBe(false);
    expect(consentBefore.allow_peer_discovery).toBe(false);

    await expect(clientA.registerPeer(clientB.baseUrl)).rejects.toThrow(/403/);

    const blocked = await clientA.recall({
      queryText: "postgres connection storm pooling",
      tags: ["postgres", "db"],
      includePeers: true,
    });
    expect(blocked.peers_queried).toBe(0);
    expect(blocked.federation_blocked_reason).toBeTruthy();

    // 2. Grant explicit opt-in consent (peer recall + discovery ONLY; FL stays false!)
    const consentAfter = await clientA.setFederationConsent({
      mode: "explicit_opt_in",
      strip_query_metadata: true,
      updated_by: "sdk-test",
    });
    expect(consentAfter.allow_peer_recall).toBe(true);
    expect(consentAfter.allow_fl_updates).toBe(false);
    expect(consentAfter.allow_gossip).toBe(false);
    expect(consentAfter.allow_peer_discovery).toBe(true);
    expect(consentAfter.strip_query_metadata).toBe(true);

    // Register Node B's coarse DP manifest on Node A now that discovery consent is granted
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

    const audit = await clientA.getEgressAudit(10);
    expect(audit.blocked_count).toBeGreaterThanOrEqual(2);
    expect(audit.total_bytes_sent).toBeGreaterThan(0);
    expect(audit.lifetime?.total_bytes_sent).toBe(audit.total_bytes_sent);
    expect(audit.entries[0].allowed).toBe(true);
    expect(audit.entries[0].outcome).toBe("sent");
    expect(audit.entries[0].http_status).toBe(200);
    expect(audit.entries[0].metadata_stripped).toBe(true);
    expect(audit.entries[0].fields_sent).toContain("query_id");
    expect(audit.entries[0].fields_sent).toContain("caller_zone");
    expect(audit.entries[0].fields_sent).toContain("tags(empty)");
    expect(audit.entries[0].fields_sent).toContain("session_id(redacted)");
    expect(audit.entries[0].fields_sent).not.toContain("tags");
    expect(audit.entries[0].fields_sent).not.toContain("session_id");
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

    // Explicitly enable FL updates & immune gossip for multi-node FL + quorum vaccine test
    await clientA.setFederationConsent({
      allow_fl_updates: true,
      allow_gossip: true,
      updated_by: "sdk-test-fl",
    });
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
      request_peer_quorum: true,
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

    // Verified online SQLite snapshot + anchored isolated restore verification via SDK
    const backup = await clientA.createBackup(true);
    expect(backup.verification.passed).toBe(true);
    expect(backup.verification.signer_identity_anchored).toBe(true);
    expect(backup.verification.undeclared_artifacts_clean).toBe(true);
    expect(backup.verification.signature_valid).toBe(true);
    expect(backup.verification.db_sha256_valid).toBe(true);
    expect(backup.verification.recall_probe_ok).toBe(true);

    const listed = await clientA.listBackups();
    expect(listed.length).toBeGreaterThanOrEqual(1);
    const reverified = await clientA.verifyBackup(backup.snapshot_name);
    expect(reverified.passed).toBe(true);
    expect(reverified.signer_identity_anchored).toBe(true);

    // Wrong expected pubkey MUST fail anchored verification
    const wrongAnchored = await clientA.verifyBackup(backup.snapshot_name, "0000deadbeef");
    expect(wrongAnchored.passed).toBe(false);
    expect(wrongAnchored.signer_identity_anchored).toBe(false);
  });
});
