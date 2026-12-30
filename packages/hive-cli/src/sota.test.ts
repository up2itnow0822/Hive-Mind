import http from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { HiveClient } from "@hive-mind/sdk";
import { parseCliArgs } from "./index.js";
import { dispatchSotaCommand } from "./sota.js";

describe("HIVE CLI Phase 2 SOTA commands & parser", () => {
  let server: http.Server;
  let client: HiveClient;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://127.0.0.1");
      res.writeHead(200, { "content-type": "application/json" });
      if (u.pathname === "/v1/core-memory") {
        res.end(JSON.stringify([{ tenant_id: "default", block: "persona", content: "HIVE", max_chars: 4000, version: 1, read_only: false, updated_by: "sys", updated_at: 1, content_sha256: "a".repeat(64) }]));
        return;
      }
      if (u.pathname === "/v1/context/pack") {
        res.end(JSON.stringify({ tenant_id: "default", token_budget: 1500, tokens_used: 120, sections: { preflight_tokens: 0, core_memory_tokens: 60, recalled_tokens: 60 }, included_engram_ids: [], omitted_engram_ids: [], compiled_prompt: "<hive-context/>" }));
        return;
      }
      if (u.pathname === "/v1/preflight/check") {
        res.end(JSON.stringify({ allowed: true, fail_closed: true, rule_id: null, reuse_asset: null, message: "ok" }));
        return;
      }
      res.end("{}");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    client = new HiveClient(`http://127.0.0.1:${addr.port}`);
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("parses every Phase 2 SOTA CLI flag cleanly", () => {
    const p1 = parseCliArgs(["--session", "s1", "--file", "turns.json", "--extractor", "deterministic", "--dry-run"]);
    expect(p1.flags.get("--session")).toBe("s1");
    expect(p1.flags.get("--extractor")).toBe("deterministic");
    expect(p1.bools.has("--dry-run")).toBe(true);

    const p2 = parseCliArgs(["put", "persona", "--content", "hello", "--max-chars", "2000", "--expected-version", "1"]);
    expect(p2.positional).toEqual(["put", "persona"]);
    expect(p2.flags.get("--expected-version")).toBe("1");

    const p3 = parseCliArgs(["deploy db", "--token-budget", "1500", "--blocks", "persona,rules", "--no-preflight", "--as-of", "1735564800"]);
    expect(p3.flags.get("--token-budget")).toBe("1500");
    expect(p3.bools.has("--no-preflight")).toBe(true);

    const p4 = parseCliArgs(["record", "--tool", "signup", "--kind", "account", "--name", "Fly", "--service", "fly", "--key-ref", "op://v/fly", "--go-token", "tok"]);
    expect(p4.flags.get("--key-ref")).toBe("op://v/fly");
  });

  it("dispatches core-memory, context-pack, and preflight check against local HTTP server", async () => {
    expect(await dispatchSotaCommand("core-memory", client, parseCliArgs(["list"]))).toBe(true);
    expect(await dispatchSotaCommand("context-pack", client, parseCliArgs(["deploy", "--token-budget", "1500"]))).toBe(true);
    expect(await dispatchSotaCommand("preflight", client, parseCliArgs(["check", "--tool", "read", "--session", "s1"]))).toBe(true);
    expect(await dispatchSotaCommand("unknown-cmd", client, parseCliArgs([]))).toBe(false);
  });
});
