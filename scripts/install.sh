#!/usr/bin/env bash
# HIVE MIND — One-Command Local Installer (< 5 minutes)
#
# Quick start:
#   curl -fsSL https://raw.githubusercontent.com/up2itnow0822/Hive-Mind/main/scripts/install.sh | bash
#
# Options:
#   --version <vX.Y.Z|latest>   Release tag to install (default: latest)
#   --bin-dir <DIR>             Install directory for hived binary (default: ~/.local/bin)
#   --data-dir <DIR>            Data & backup root (default: ~/.hive-mind)
#   --install-dir <DIR>         Source checkout dir if building from source (default: ~/.hive-mind/src)
#   --node-id <ID>              Node identifier (default: short hostname)
#   --port <PORT>               Local daemon port (default: 7701)
#   --from-source               Skip prebuilt binary download and build from SHA-256 source
#   --no-start                  Install binary only; do not launch hived
#   --no-mcp                    Skip automatic AI client MCP wiring
set -euo pipefail

REPO="up2itnow0822/Hive-Mind"
VERSION="latest"
BIN_DIR="${HOME}/.local/bin"
DATA_DIR="${HOME}/.hive-mind"
INSTALL_DIR="${HOME}/.hive-mind/src"
NODE_ID="$(hostname -s 2>/dev/null || echo hive-local)"
PORT="7701"
FROM_SOURCE=0
NO_START=0
NO_MCP=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --node-id) NODE_ID="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --from-source) FROM_SOURCE=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --no-mcp) NO_MCP=1; shift ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *) echo "[hive-install] Unknown argument: $1" >&2; exit 1 ;;
  esac
done

log() { printf "\033[1;33m[hive-mind]\033[0m %s\n" "$*"; }
ok()  { printf "\033[1;32m[   ok    ]\033[0m %s\n" "$*"; }
warn(){ printf "\033[1;31m[  warn   ]\033[0m %s\n" "$*" >&2; }

detect_target() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "${os}-${arch}" in
    darwin-arm64|darwin-aarch64) echo "darwin-arm64" ;;
    darwin-x86_64)               echo "darwin-x86_64" ;;
    linux-x86_64|linux-amd64)    echo "linux-x86_64" ;;
    *)                           echo "unsupported" ;;
  esac
}

verify_sha256() {
  local file="$1" expected="$2" actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    warn "No sha256sum/shasum tool found; cannot verify archive checksum"
    return 1
  fi
  [[ "$actual" == "$expected" ]]
}

resolve_latest_tag() {
  if [[ "$VERSION" != "latest" ]]; then
    echo "$VERSION"
    return 0
  fi
  curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1
}

install_prebuilt() {
  local target tag base_url tmp_dir archive sums expected
  target="$(detect_target)"
  if [[ "$target" == "unsupported" ]]; then
    return 1
  fi
  tag="$(resolve_latest_tag || true)"
  if [[ -z "$tag" ]]; then
    return 1
  fi

  archive="hived-${tag}-${target}.tar.gz"
  base_url="https://github.com/${REPO}/releases/download/${tag}"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' RETURN

  log "Checking prebuilt release binary (${tag} / ${target})..."
  if ! curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmp_dir}/SHA256SUMS.txt" 2>/dev/null; then
    return 1
  fi
  expected="$(awk -v f="$archive" '$2 == f {print $1}' "${tmp_dir}/SHA256SUMS.txt" | head -n 1)"
  if [[ -z "$expected" ]]; then
    return 1
  fi
  if ! curl -fsSL "${base_url}/${archive}" -o "${tmp_dir}/${archive}" 2>/dev/null; then
    return 1
  fi
  if ! verify_sha256 "${tmp_dir}/${archive}" "$expected"; then
    warn "SHA-256 verification FAILED for ${archive}!"
    return 1
  fi
  tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir"
  mkdir -p "$BIN_DIR"
  install -m 755 "${tmp_dir}/hived" "${BIN_DIR}/hived"
  ok "Installed verified prebuilt binary: ${BIN_DIR}/hived ($("${BIN_DIR}/hived" --version))"
  return 0
}

install_from_source() {
  if ! command -v cargo >/dev/null 2>&1; then
    warn "Rust toolchain (cargo) is required for source fallback: https://rustup.rs"
    exit 1
  fi
  if [[ ! -d "${INSTALL_DIR}/.git" ]]; then
    log "Cloning SHA-256 repository into ${INSTALL_DIR}..."
    mkdir -p "$INSTALL_DIR"
    git -C "$INSTALL_DIR" init --object-format=sha256 -b main
    git -C "$INSTALL_DIR" remote add origin "https://github.com/${REPO}.git"
    git -C "$INSTALL_DIR" fetch --depth=1 origin main
    git -C "$INSTALL_DIR" checkout -b main FETCH_HEAD
  else
    log "Updating existing checkout at ${INSTALL_DIR}..."
    git -C "$INSTALL_DIR" pull --ff-only origin main || true
  fi
  log "Building release hived binary..."
  (cd "$INSTALL_DIR" && cargo build --release -p hive-node)
  mkdir -p "$BIN_DIR"
  install -m 755 "${INSTALL_DIR}/target/release/hived" "${BIN_DIR}/hived"
  ok "Installed source-built binary: ${BIN_DIR}/hived ($("${BIN_DIR}/hived" --version))"
}

mkdir -p "$BIN_DIR" "$DATA_DIR" "${DATA_DIR}/backups"

if [[ "$FROM_SOURCE" -eq 1 ]] || ! install_prebuilt; then
  log "Falling back to verified source build..."
  install_from_source
fi

if ! echo ":$PATH:" | grep -q ":${BIN_DIR}:"; then
  warn "${BIN_DIR} is not on your PATH. Add: export PATH=\"${BIN_DIR}:\$PATH\""
fi

HIVE_URL="http://127.0.0.1:${PORT}"

if [[ "$NO_START" -eq 0 ]]; then
  if curl -fsS "${HIVE_URL}/health" >/dev/null 2>&1; then
    ok "hived is already running and healthy at ${HIVE_URL}"
  else
    LOG_FILE="${DATA_DIR}/hived.log"
    PID_FILE="${DATA_DIR}/hived.pid"
    log "Starting persistent sovereign hived (${NODE_ID}) in strict local-only privacy mode..."
    nohup "${BIN_DIR}/hived" \
      --node-id "$NODE_ID" \
      --host "127.0.0.1" \
      --port "$PORT" \
      --db "${DATA_DIR}/${NODE_ID}.db" \
      --backup-dir "${DATA_DIR}/backups" \
      --import-dir "$DATA_DIR" \
      --federation-mode local-only \
      --require-peer-auth \
      >"$LOG_FILE" 2>&1 &
    echo $! > "$PID_FILE"

    ready=0
    for _ in $(seq 1 40); do
      if curl -fsS "${HIVE_URL}/health" >/dev/null 2>&1; then
        ready=1
        break
      fi
      sleep 0.2
    done
    if [[ "$ready" -ne 1 ]]; then
      warn "hived did not pass /health in time. Inspect logs: ${LOG_FILE}"
      exit 1
    fi
    ok "hived healthy at ${HIVE_URL} (PID $(cat "$PID_FILE"), mode=local_only, logs=${LOG_FILE})"
  fi

  # Quick post-install verification: confirm local-only consent active
  CONSENT_JSON="$(curl -fsS "${HIVE_URL}/v1/federation/consent" 2>/dev/null || true)"
  if echo "$CONSENT_JSON" | grep -q '"mode":"local_only"'; then
    ok "Privacy check: federation_mode=local_only (0 outbound bytes by default)"
  fi
fi

if [[ "$NO_MCP" -eq 0 && -f "${INSTALL_DIR}/scripts/connect-apps.sh" ]]; then
  if command -v node >/dev/null 2>&1 && command -v pnpm >/dev/null 2>&1; then
    log "Auto-wiring local AI assistants (Claude Code, Grok CLI, Cursor, Claude Desktop)..."
    (cd "$INSTALL_DIR" && pnpm install --frozen-lockfile --silent && pnpm -r build >/dev/null) || true
    bash "${INSTALL_DIR}/scripts/connect-apps.sh" "$HIVE_URL" || true
  fi
fi

cat <<EOF

======================================================================
  HIVE MIND is ready!
======================================================================
  Live Dashboard & 60s Tour : ${HIVE_URL}/ui
  SQLite Memory Store       : ${DATA_DIR}/${NODE_ID}.db
  Verified Backups Folder   : ${DATA_DIR}/backups
  Privacy Default           : local_only (explicit consent required)

  Quick Commands:
    hived backup create --node-id ${NODE_ID} --db ${DATA_DIR}/${NODE_ID}.db --out ${DATA_DIR}/backups --include-key
    curl -s ${HIVE_URL}/v1/status | head -c 240
    # Or from repo checkout: pnpm hive tour
======================================================================
EOF
