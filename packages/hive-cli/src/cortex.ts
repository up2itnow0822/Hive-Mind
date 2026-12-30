import fs from "node:fs";
import {
  CanvasGroupBy,
  HiveClient,
  InboxAction,
  InboxCategory,
  InboxStatus,
  JsonCanvas,
  MemoryTier,
  PrivacyTier,
  RecallFusionMode,
  SerendipityMode,
  VaultBasesPreset,
  VaultSyncDirection,
} from "@hive-mind/sdk";

export interface CliParsedLike {
  positional: string[];
  flags: Map<string, string>;
  bools: Set<string>;
}

export const CORTEX_VALUE_FLAGS = [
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
  "--level",
  "--action-kind",
  "--cost-cap-usd",
  "--note",
  "--tasks",
] as const;

export const CORTEX_BOOL_FLAGS = [
  "--include-quarantined",
  "--no-layout",
  "--no-blood",
  "--no-canvas",
  "--no-bases",
  "--enqueue",
  "--no-psi",
  "--no-rsi",
  "--explicit-go",
] as const;

export const CORTEX_HELP_LINES = [
  "  turbo-recall \"<query>\" [--fusion rrf|linear] [--top-k N] [--as-of TS] [--no-blood]",
  "                                                 Hybrid BM25++HNSW+PPR+RRF recall with Blood acceleration",
  "  graph <snapshot|layout> [--limit N] [--tier T] [--iterations N] [--theta F] [--no-blood]",
  "                                                 Inspect Cortex Graph snapshot or run Barnes-Hut layout",
  "  vault <sync|canvas|bases> [--path DIR] [--format json|envelope|yaml] [--file P] [--out P]",
  "                                                 Obsidian-compatible vault sync, JSON Canvas 1.0, and Bases (.base)",
  "  inbox <list|decide <id>> [--category C] [--status S] [--action A]",
  "                                                 Review Inbox queue and owner-confirmed promotion decisions",
  "  serendipity [list|discover] [--mode M] [--anchors a,b] [--enqueue]",
  "                                                 Cross-cluster Serendipity Bridge discovery",
  "  blood [status] [--url URL]                     Inspect Blood accelerator status, capabilities & telemetry",
  "  self-improve <status|cycle|archive|restore <id>> [--no-psi] [--no-rsi] [--level 1|2] [--action-kind K] [--explicit-go] [--cost-cap-usd N]",
  "                                                 PSI-first + governed L1-L2 RSI status, cycle, archive & restore",
];

function numFlag(flags: Map<string, string>, name: string): number | undefined {
  return flags.has(name) ? Number(flags.get(name)) : undefined;
}

function writeOut(outPath: string | undefined, content: string, summary: Record<string, unknown>): void {
  if (outPath) {
    fs.writeFileSync(outPath, content, "utf8");
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log(content);
  }
}

async function handleVault(client: HiveClient, parsed: CliParsedLike): Promise<void> {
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
    return;
  }
  if (sub === "canvas") {
    const filePath = parsed.flags.get("--file");
    if (filePath) {
      if (!fs.existsSync(filePath)) throw new Error(`Canvas file not found: ${filePath}`);
      const canvas = JSON.parse(fs.readFileSync(filePath, "utf8")) as JsonCanvas;
      const res = await client.importVaultCanvas({
        canvas,
        tenant_id: parsed.flags.get("--tenant"),
        import_text_nodes: true,
        import_edges: true,
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    const fmt = parsed.flags.get("--format") === "json" ? "json" : "envelope";
    const opts = {
      group_by: parsed.flags.get("--group-by") as CanvasGroupBy | undefined,
      limit: numFlag(parsed.flags, "--limit"),
    };
    const res = fmt === "json"
      ? await client.vaultCanvas({ ...opts, format: "json" })
      : await client.vaultCanvas({ ...opts, format: "envelope" });
    const outPath = parsed.flags.get("--out");
    writeOut(outPath, JSON.stringify(res, null, 2), { written: outPath, format: fmt });
    return;
  }
  if (sub === "bases") {
    const fmt = parsed.flags.get("--format") === "yaml" ? "yaml" : "envelope";
    const preset = parsed.flags.get("--preset") as VaultBasesPreset | undefined;
    const outPath = parsed.flags.get("--out");
    if (fmt === "yaml") {
      const yaml = await client.vaultBases({ preset, format: "yaml" });
      if (outPath) writeOut(outPath, yaml, { written: outPath, format: "yaml" });
      else process.stdout.write(yaml);
      return;
    }
    const env = await client.vaultBases({ preset, format: "envelope" });
    writeOut(outPath, JSON.stringify(env, null, 2), { written: outPath, filename: env.filename });
    return;
  }
  throw new Error(`Unknown vault subcommand '${sub}'. Expected: sync, canvas, or bases.`);
}

async function handleSelfImprove(client: HiveClient, parsed: CliParsedLike): Promise<void> {
  const sub = parsed.positional[0] ?? "status";
  if (sub === "status") {
    console.log(JSON.stringify(await client.selfImproveStatus(), null, 2));
    return;
  }
  if (sub === "cycle") {
    const tasksRaw = parsed.flags.get("--tasks");
    const res = await client.selfImproveCycle({
      run_psi: parsed.bools.has("--no-psi") ? false : undefined,
      run_rsi: parsed.bools.has("--no-rsi") ? false : undefined,
      rsi_level: numFlag(parsed.flags, "--level"),
      action_kind: parsed.flags.get("--action-kind"),
      explicit_go: parsed.bools.has("--explicit-go") ? true : undefined,
      cost_cap_usd: numFlag(parsed.flags, "--cost-cap-usd"),
      observed_tasks: tasksRaw ? tasksRaw.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
      note: parsed.flags.get("--note"),
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }
  if (sub === "archive") {
    console.log(JSON.stringify(await client.selfImproveArchive(), null, 2));
    return;
  }
  if (sub === "restore") {
    const id = parsed.positional[1] ?? parsed.flags.get("--id");
    if (!id) throw new Error("Usage: hive self-improve restore <archive_id>");
    console.log(JSON.stringify(await client.selfImproveRestore(id), null, 2));
    return;
  }
  throw new Error(`Unknown self-improve subcommand '${sub}'. Expected: status, cycle, archive, or restore.`);
}

export async function dispatchCortexCommand(
  cmd: string,
  client: HiveClient,
  parsed: CliParsedLike
): Promise<boolean> {
  switch (cmd) {
    case "turbo-recall": {
      const queryText = parsed.positional[0];
      if (!queryText) {
        throw new Error(
          'Missing required <query>. Usage: hive turbo-recall "<query>" [--top-k N] [--fusion rrf|linear] [--rrf-k N] [--as-of TS] [--include-peers] [--no-blood] [--url URL]'
        );
      }
      const res = await client.turboRecall({
        query_text: queryText,
        top_k: numFlag(parsed.flags, "--top-k"),
        fusion: parsed.flags.get("--fusion") as RecallFusionMode | undefined,
        rrf_k: numFlag(parsed.flags, "--rrf-k"),
        ppr_damping: numFlag(parsed.flags, "--ppr-damping"),
        ppr_iterations: numFlag(parsed.flags, "--ppr-iterations"),
        as_of: numFlag(parsed.flags, "--as-of"),
        min_score: numFlag(parsed.flags, "--min-score"),
        include_peers: parsed.bools.has("--include-peers"),
        prefer_blood: parsed.bools.has("--no-blood") ? false : undefined,
      });
      console.log(JSON.stringify(res, null, 2));
      return true;
    }
    case "graph": {
      const sub = parsed.positional[0] ?? "snapshot";
      if (sub === "snapshot") {
        console.log(
          JSON.stringify(
            await client.graphSnapshot({
              limit: numFlag(parsed.flags, "--limit"),
              offset: numFlag(parsed.flags, "--offset"),
              tier: parsed.flags.get("--tier") as MemoryTier | undefined,
              tag: parsed.flags.get("--tag"),
              as_of: numFlag(parsed.flags, "--as-of"),
              include_quarantined: parsed.bools.has("--include-quarantined") ? true : undefined,
              include_layout: parsed.bools.has("--no-layout") ? false : undefined,
            }),
            null,
            2
          )
        );
        return true;
      }
      if (sub === "layout") {
        console.log(
          JSON.stringify(
            await client.graphLayout({
              iterations: numFlag(parsed.flags, "--iterations"),
              theta: numFlag(parsed.flags, "--theta"),
              prefer_blood: parsed.bools.has("--no-blood") ? false : undefined,
            }),
            null,
            2
          )
        );
        return true;
      }
      throw new Error(`Unknown graph subcommand '${sub}'. Expected: snapshot or layout.`);
    }
    case "vault":
      await handleVault(client, parsed);
      return true;
    case "inbox": {
      const sub = parsed.positional[0] ?? "list";
      if (sub === "list") {
        console.log(
          JSON.stringify(
            await client.inboxList({
              category: parsed.flags.get("--category") as InboxCategory | undefined,
              status: parsed.flags.get("--status") as InboxStatus | undefined,
              limit: numFlag(parsed.flags, "--limit"),
              offset: numFlag(parsed.flags, "--offset"),
            }),
            null,
            2
          )
        );
        return true;
      }
      if (sub === "decide") {
        const itemId = parsed.positional[1] ?? parsed.flags.get("--id");
        const action = parsed.flags.get("--action") as InboxAction | undefined;
        if (!itemId || !action) {
          throw new Error(
            "Usage: hive inbox decide <item_id> --action <approve|promote|reject|dismiss|snooze|save> [--reason R] [--target-tier T] [--snooze-secs N]"
          );
        }
        console.log(
          JSON.stringify(
            await client.inboxDecide(itemId, {
              action,
              reason: parsed.flags.get("--reason"),
              target_tier: parsed.flags.get("--target-tier") as MemoryTier | undefined,
              snooze_seconds: numFlag(parsed.flags, "--snooze-secs"),
            }),
            null,
            2
          )
        );
        return true;
      }
      throw new Error(`Unknown inbox subcommand '${sub}'. Expected: list or decide.`);
    }
    case "serendipity": {
      const sub = parsed.positional[0] ?? "list";
      if (sub === "discover") {
        const anchorsRaw = parsed.flags.get("--anchors");
        console.log(
          JSON.stringify(
            await client.discoverSerendipity({
              anchor_ids: anchorsRaw ? anchorsRaw.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
              limit: numFlag(parsed.flags, "--limit"),
              min_bridge_distance: numFlag(parsed.flags, "--min-distance"),
              enqueue_to_inbox: parsed.bools.has("--enqueue") ? true : undefined,
              tenant_id: parsed.flags.get("--tenant"),
            }),
            null,
            2
          )
        );
        return true;
      }
      console.log(
        JSON.stringify(
          await client.serendipity({
            mode: parsed.flags.get("--mode") as SerendipityMode | undefined,
            limit: numFlag(parsed.flags, "--limit"),
            min_score: numFlag(parsed.flags, "--min-score"),
          }),
          null,
          2
        )
      );
      return true;
    }
    case "blood": {
      const sub = parsed.positional[0] ?? "status";
      if (sub !== "status") throw new Error(`Unknown blood subcommand '${sub}'. Expected: status.`);
      console.log(JSON.stringify(await client.bloodStatus(), null, 2));
      return true;
    }
    case "self-improve":
      await handleSelfImprove(client, parsed);
      return true;
    default:
      return false;
  }
}
