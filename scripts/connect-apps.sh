#!/usr/bin/env bash
# Safely connects local AI clients (Claude Code, Grok CLI, Cursor, Claude Desktop)
# to the HIVE MIND stdio MCP server, preserving timestamped .hive-mind.bak backups.
#
# Usage:
#   ./scripts/connect-apps.sh [http://127.0.0.1:7701] [--dry-run]
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HIVE_URL="http://127.0.0.1:7701"
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    http://*|https://*) HIVE_URL="$arg" ;;
    *) echo "Unknown arg: $arg" >&2; exit 1 ;;
  esac
done

MCP_ENTRY="${REPO_DIR}/packages/hive-mcp/dist/index.js"

if [[ ! -f "$MCP_ENTRY" ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[connect-apps] (dry-run) Would build @hive-mind/mcp at ${MCP_ENTRY}"
  else
    echo "[connect-apps] Building @hive-mind/mcp first..."
    (cd "$REPO_DIR" && pnpm -r build)
  fi
fi

wire_json_mcp() {
  local label="$1" config_path="$2"
  local parent_dir
  parent_dir="$(dirname "$config_path")"
  if [[ ! -d "$parent_dir" ]]; then
    echo "[connect-apps] ${label} directory not found (${parent_dir}; skipping)"
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[connect-apps] (dry-run) Would update ${label} config at ${config_path}"
    return 0
  fi
  if [[ -f "$config_path" ]]; then
    cp "$config_path" "${config_path}.hive-mind.bak"
  fi
  node -e '
    const fs = require("node:fs");
    const [cfgPath, mcpEntry, hiveUrl] = process.argv.slice(1);
    let data = {};
    if (fs.existsSync(cfgPath)) {
      const raw = fs.readFileSync(cfgPath, "utf8").trim();
      if (raw) data = JSON.parse(raw);
    }
    if (!data.mcpServers || typeof data.mcpServers !== "object") {
      data.mcpServers = {};
    }
    data.mcpServers["hive-mind"] = {
      command: "node",
      args: [mcpEntry, "--url", hiveUrl]
    };
    fs.writeFileSync(cfgPath, JSON.stringify(data, null, 2) + "\n");
  ' "$config_path" "$MCP_ENTRY" "$HIVE_URL"
  echo "[connect-apps] Wired hive-mind MCP into ${label} (${config_path}; backup at ${config_path}.hive-mind.bak)"
}

if command -v claude >/dev/null 2>&1; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[connect-apps] (dry-run) Would wire hive-mind MCP into Claude Code"
  else
    echo "[connect-apps] Wiring hive-mind MCP into Claude Code..."
    claude mcp remove hive-mind 2>/dev/null || true
    claude mcp add -s user hive-mind -- node "$MCP_ENTRY" --url "$HIVE_URL"
  fi
else
  echo "[connect-apps] claude CLI not found (skipping)"
fi

if command -v grok >/dev/null 2>&1; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[connect-apps] (dry-run) Would wire hive-mind MCP into Grok CLI"
  else
    echo "[connect-apps] Wiring hive-mind MCP into Grok CLI..."
    grok mcp remove hive-mind 2>/dev/null || true
    grok mcp add hive-mind -- node "$MCP_ENTRY" --url "$HIVE_URL"
  fi
else
  echo "[connect-apps] grok CLI not found (skipping)"
fi

wire_json_mcp "Cursor" "${HOME}/.cursor/mcp.json"

if [[ "$(uname -s)" == "Darwin" ]]; then
  wire_json_mcp "Claude Desktop" "${HOME}/Library/Application Support/Claude/claude_desktop_config.json"
else
  wire_json_mcp "Claude Desktop" "${HOME}/.config/Claude/claude_desktop_config.json"
fi

echo "[connect-apps] Done! Connected MCP clients point at ${HIVE_URL}."
