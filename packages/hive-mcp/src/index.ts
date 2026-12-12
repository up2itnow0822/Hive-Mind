#!/usr/bin/env node
import { HiveMcpServer } from "./server.js";

export * from "./server.js";

// Start stdio transport when executed directly as an MCP binary
if (
  process.argv[1] &&
  (process.argv[1].endsWith("index.js") ||
    process.argv[1].endsWith("index.ts") ||
    process.argv[1].endsWith("hive-mcp"))
) {
  const urlFlagIdx = process.argv.indexOf("--url");
  const url =
    urlFlagIdx >= 0 && process.argv[urlFlagIdx + 1]
      ? process.argv[urlFlagIdx + 1]
      : process.env.HIVE_URL ?? "http://127.0.0.1:7701";
  const server = new HiveMcpServer(url);
  server.listenStdio();
}
