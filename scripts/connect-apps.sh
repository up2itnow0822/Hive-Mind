#!/usr/bin/env bash
# Connects local AI clients (Claude Code, Grok CLI) to the HIVE MIND MCP server.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HIVE_URL="${1:-http://127.0.0.1:7701}"
MCP_ENTRY="${REPO_DIR}/packages/hive-mcp/dist/index.js"

if [[ ! -f "$MCP_ENTRY" ]]; then
  echo "[connect-apps] Building @hive-mind/mcp first..."
  (cd "$REPO_DIR" && pnpm -r build)
fi

if command -v claude >/dev/null 2>&1; then
  echo "[connect-apps] Wiring hive-mind MCP into Claude Code..."
  claude mcp remove hive-mind 2>/dev/null || true
  claude mcp add -s user hive-mind -- node "$MCP_ENTRY" --url "$HIVE_URL"
else
  echo "[connect-apps] claude CLI not found (skipping)"
fi

if command -v grok >/dev/null 2>&1; then
  echo "[connect-apps] Wiring hive-mind MCP into Grok CLI..."
  grok mcp remove hive-mind 2>/dev/null || true
  grok mcp add hive-mind -- node "$MCP_ENTRY" --url "$HIVE_URL"
else
  echo "[connect-apps] grok CLI not found (skipping)"
fi

echo "[connect-apps] Done! MCP server points at ${HIVE_URL}."
