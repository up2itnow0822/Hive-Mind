import fs from "node:fs";
import {
  ConversationExtractorMode,
  ConversationTurn,
  HiveClient,
  PrivacyTier,
} from "@hive-mind/sdk";
import { CliParsedLike } from "./cortex.js";

export const SOTA_VALUE_FLAGS = [
  "--session",
  "--extractor",
  "--content",
  "--max-chars",
  "--expected-version",
  "--token-budget",
  "--blocks",
  "--message",
  "--budget",
  "--tool",
  "--args",
  "--response",
  "--service",
  "--desc",
  "--key-ref",
  "--go-token",
] as const;

export const SOTA_BOOL_FLAGS = ["--no-preflight"] as const;

export const SOTA_HELP_LINES = [
  "  ingest-conversation --session S --file <turns.json> [--extractor auto|deterministic|ollama] [--dry-run]",
  "                                                 Extract facts/entities/temporal transitions (ADD/UPDATE/SUPERSEDE/NOOP)",
  "  core-memory <list|get|put|history> [block] [--content C] [--expected-version V] [--reason R]",
  "                                                 Manage versioned Core Memory Blocks",
  "  context-pack \"<query>\" [--token-budget N] [--blocks a,b] [--no-preflight] [--as-of TS] [--top-k N]",
  "                                                 Compile token-budgeted prompt context",
  "  preflight <route|check|record|inventory> [--session S] [--message M] [--tool T] [--file P]",
  "                                                 Route, check (PF-1..PF-10), record, or inspect/put Preflight inventory",
];

function numFlag(flags: Map<string, string>, name: string): number | undefined {
  return flags.has(name) ? Number(flags.get(name)) : undefined;
}

function parseJsonObject(raw: string | undefined, label: string): Record<string, unknown> {
  if (!raw) return {};
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return parsed as Record<string, unknown>;
}

async function handleCoreMemory(client: HiveClient, parsed: CliParsedLike): Promise<void> {
  const sub = parsed.positional[0] ?? "list";
  if (sub === "list") {
    console.log(JSON.stringify(await client.coreMemoryList(), null, 2));
    return;
  }
  const block = parsed.positional[1];
  if (!block) throw new Error(`Usage: hive core-memory ${sub} <block>`);
  if (sub === "get") {
    console.log(JSON.stringify(await client.coreMemoryGet(block), null, 2));
    return;
  }
  if (sub === "history") {
    console.log(JSON.stringify(await client.coreMemoryHistory(block), null, 2));
    return;
  }
  if (sub === "put") {
    const filePath = parsed.flags.get("--file");
    const content = filePath ? fs.readFileSync(filePath, "utf8") : parsed.flags.get("--content");
    if (content === undefined) {
      throw new Error("Usage: hive core-memory put <block> (--content TEXT | --file PATH) [--expected-version N]");
    }
    const res = await client.coreMemoryPut(block, {
      content,
      max_chars: numFlag(parsed.flags, "--max-chars"),
      reason: parsed.flags.get("--reason"),
      expected_version: numFlag(parsed.flags, "--expected-version"),
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }
  throw new Error(`Unknown core-memory subcommand '${sub}'. Expected: list, get, put, or history.`);
}

async function handlePreflight(client: HiveClient, parsed: CliParsedLike): Promise<void> {
  const sub = parsed.positional[0] ?? "inventory";
  if (sub === "inventory") {
    const filePath = parsed.flags.get("--file");
    if (!filePath) {
      console.log(JSON.stringify(await client.preflightInventoryGet(), null, 2));
      return;
    }
    if (!fs.existsSync(filePath)) throw new Error(`Inventory file not found: ${filePath}`);
    const raw = fs.readFileSync(filePath, "utf8");
    const isYaml = filePath.endsWith(".yaml") || filePath.endsWith(".yml");
    const req = isYaml
      ? { yaml: raw }
      : (JSON.parse(raw) as { assets?: Array<Record<string, unknown>>; rules?: Array<Record<string, unknown>> });
    console.log(JSON.stringify(await client.preflightInventoryPut(req), null, 2));
    return;
  }
  const sessionId = parsed.flags.get("--session") ?? "cli-session";
  if (sub === "route") {
    const message = parsed.flags.get("--message") ?? parsed.positional[1];
    if (!message) throw new Error("Usage: hive preflight route --message TEXT [--session S] [--budget N]");
    console.log(
      JSON.stringify(
        await client.preflightRoute({
          session_id: sessionId,
          message,
          budget: numFlag(parsed.flags, "--budget"),
        }),
        null,
        2
      )
    );
    return;
  }
  if (sub === "check") {
    const toolName = parsed.flags.get("--tool") ?? parsed.positional[1];
    if (!toolName) throw new Error("Usage: hive preflight check --tool NAME [--args JSON] [--session S]");
    console.log(
      JSON.stringify(
        await client.preflightCheck({
          session_id: sessionId,
          tool_name: toolName,
          arguments: parseJsonObject(parsed.flags.get("--args"), "--args"),
          user_message: parsed.flags.get("--message"),
          explicit_go_token: parsed.flags.get("--go-token"),
          cost_cap_usd: numFlag(parsed.flags, "--cost-cap-usd"),
        }),
        null,
        2
      )
    );
    return;
  }
  if (sub === "record") {
    const toolName = parsed.flags.get("--tool");
    const kind = parsed.flags.get("--kind");
    const name = parsed.flags.get("--name");
    const service = parsed.flags.get("--service");
    if (!toolName || !kind || !name || !service) {
      throw new Error(
        "Usage: hive preflight record --tool T --kind K --name N --service SVC [--desc D] [--key-ref op://...] [--args JSON] [--response JSON]"
      );
    }
    console.log(
      JSON.stringify(
        await client.preflightRecord({
          session_id: sessionId,
          tool_name: toolName,
          arguments: parseJsonObject(parsed.flags.get("--args"), "--args"),
          tool_response: parseJsonObject(parsed.flags.get("--response"), "--response"),
          kind,
          name,
          service,
          desc: parsed.flags.get("--desc") ?? "",
          key_ref: parsed.flags.get("--key-ref") ?? "",
        }),
        null,
        2
      )
    );
    return;
  }
  throw new Error(`Unknown preflight subcommand '${sub}'. Expected: route, check, record, or inventory.`);
}

export async function dispatchSotaCommand(
  cmd: string,
  client: HiveClient,
  parsed: CliParsedLike
): Promise<boolean> {
  if (cmd === "ingest-conversation") {
    const filePath = parsed.flags.get("--file") ?? parsed.positional[0];
    if (!filePath || !fs.existsSync(filePath)) {
      throw new Error("Usage: hive ingest-conversation --file <turns.json> [--session S] [--extractor auto|deterministic|ollama]");
    }
    const turns = JSON.parse(fs.readFileSync(filePath, "utf8")) as ConversationTurn[];
    const res = await client.ingestConversation({
      session_id: parsed.flags.get("--session") ?? "cli-session",
      tenant_id: parsed.flags.get("--tenant"),
      turns,
      extractor: (parsed.flags.get("--extractor") as ConversationExtractorMode | undefined) ?? "auto",
      privacy_tier: (parsed.flags.get("--privacy") as PrivacyTier | undefined) ?? "local_only",
      dry_run: parsed.bools.has("--dry-run"),
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "core-memory") {
    await handleCoreMemory(client, parsed);
    return true;
  }
  if (cmd === "context-pack") {
    const queryText = parsed.positional[0];
    if (!queryText) {
      throw new Error('Usage: hive context-pack "<query>" [--token-budget N] [--blocks a,b] [--no-preflight] [--as-of TS]');
    }
    const blocksRaw = parsed.flags.get("--blocks");
    const res = await client.contextPack({
      query_text: queryText,
      session_id: parsed.flags.get("--session"),
      token_budget: numFlag(parsed.flags, "--token-budget") ?? 4000,
      include_core_blocks: blocksRaw ? blocksRaw.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
      include_preflight: !parsed.bools.has("--no-preflight"),
      as_of: numFlag(parsed.flags, "--as-of"),
      top_k: numFlag(parsed.flags, "--top-k"),
    });
    console.log(JSON.stringify(res, null, 2));
    return true;
  }
  if (cmd === "preflight") {
    await handlePreflight(client, parsed);
    return true;
  }
  return false;
}
