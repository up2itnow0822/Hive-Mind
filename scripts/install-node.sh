#!/usr/bin/env bash
# Turnkey installer for launching a sovereign HIVE MIND node on any macOS or Linux LAN/Tailscale host.
# Usage:
#   ./scripts/install-node.sh --node-id macbook-pro --port 7701 --peers http://100.98.179.54:7701
set -euo pipefail

NODE_ID="$(hostname -s)"
PORT="7701"
PEERS=""
DATA_DIR="${HOME}/.hive-mind"
CONSOLIDATOR="heuristic"
EMBEDDER="local"
INSTALL_DIR="${HOME}/hive-mind"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --node-id) NODE_ID="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --peers) PEERS="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --consolidator) CONSOLIDATOR="$2"; shift 2 ;;
    --embedder) EMBEDDER="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

mkdir -p "$DATA_DIR"

if [[ ! -d "$INSTALL_DIR/.git" ]]; then
  echo "[hive-install] Cloning SHA-256 repository into $INSTALL_DIR..."
  mkdir -p "$INSTALL_DIR"
  git -C "$INSTALL_DIR" init --object-format=sha256 -b main
  git -C "$INSTALL_DIR" remote add origin https://github.com/up2itnow0822/Hive-Mind.git
  git -C "$INSTALL_DIR" fetch --depth=1 origin main
  git -C "$INSTALL_DIR" checkout -b main FETCH_HEAD
else
  echo "[hive-install] Updating $INSTALL_DIR..."
  git -C "$INSTALL_DIR" pull --ff-only origin main
fi

echo "[hive-install] Building release hived..."
(cd "$INSTALL_DIR" && cargo build --release -p hive-node)

ADVERTISE_HOST="127.0.0.1"
if command -v tailscale >/dev/null 2>&1; then
  TS_IP="$(tailscale ip -4 2>/dev/null | head -n 1 || true)"
  if [[ -n "$TS_IP" ]]; then
    ADVERTISE_HOST="$TS_IP"
  fi
fi

AUTH_ARGS=(--require-peer-auth)
if [[ "$ADVERTISE_HOST" != "127.0.0.1" ]]; then
  TOKEN_FILE="${DATA_DIR}/${NODE_ID}.api_token"
  if [[ -n "${HIVE_API_TOKEN:-}" ]]; then
    API_TOKEN="$HIVE_API_TOKEN"
  elif [[ -f "$TOKEN_FILE" ]]; then
    API_TOKEN="$(cat "$TOKEN_FILE")"
  else
    API_TOKEN="$(openssl rand -hex 32 2>/dev/null || python3 -c 'import secrets; print(secrets.token_hex(32))')"
    umask 077
    printf '%s\n' "$API_TOKEN" > "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE"
    echo "[hive-install] Generated 0600 API bearer token for non-loopback host at ${TOKEN_FILE}"
  fi
  AUTH_ARGS+=(--api-token "$API_TOKEN")
fi

echo "[hive-install] Starting hived ($NODE_ID) bound to ${ADVERTISE_HOST}:${PORT} (UI: http://${ADVERTISE_HOST}:${PORT}/ui)"
exec "${INSTALL_DIR}/target/release/hived" \
  --node-id "$NODE_ID" \
  --host "$ADVERTISE_HOST" \
  --port "$PORT" \
  --advertise-url "http://${ADVERTISE_HOST}:${PORT}" \
  --db "${DATA_DIR}/${NODE_ID}.db" \
  --embedder "$EMBEDDER" \
  --consolidator "$CONSOLIDATOR" \
  --peers "$PEERS" \
  "${AUTH_ARGS[@]}"
