#!/usr/bin/env bash
# HIVE MIND — Fail-Closed Deterministic Installer (v1.1.2)
#
# Recommended failure-propagating version-pinned install:
#   curl -fsSL https://github.com/up2itnow0822/Hive-Mind/releases/download/v1.1.2/install.sh -o install.sh \
#     && curl -fsSL https://github.com/up2itnow0822/Hive-Mind/releases/download/v1.1.2/SHA256SUMS.txt -o SHA256SUMS.txt \
#     && grep " install.sh$" SHA256SUMS.txt | (command -v sha256sum >/dev/null && sha256sum -c - || shasum -a 256 -c -) \
#     && bash install.sh --version v1.1.2
#
# Options:
#   --version <vX.Y.Z|latest>   Exact release tag to install (default: latest)
#   --bin-dir <DIR>             Install directory for hived binary (default: ~/.local/bin)
#   --data-dir <DIR>            Data & backup root (default: ~/.hive-mind)
#   --install-dir <DIR>         Source checkout dir if building from source (default: ~/.hive-mind/src)
#   --node-id <ID>              Node identifier (default: short hostname)
#   --port <PORT>               Local daemon port (default: 7701)
#   --from-source               Build explicitly from the pinned Git release tag
#   --allow-source-fallback     If no prebuilt archive exists for this platform, build from the exact tag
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
ALLOW_SOURCE_FALLBACK=0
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
    --allow-source-fallback) ALLOW_SOURCE_FALLBACK=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --no-mcp) NO_MCP=1; shift ;;
    -h|--help)
      sed -n '2,20p' "$0"
      exit 0
      ;;
    *) echo "[hive-install] Unknown argument: $1" >&2; exit 1 ;;
  esac
done

log()  { printf "\033[1;33m[hive-mind]\033[0m %s\n" "$*"; }
ok()   { printf "\033[1;32m[   ok    ]\033[0m %s\n" "$*"; }
fail() { printf "\033[1;31m[  ERROR  ]\033[0m %s\n" "$*" >&2; exit 1; }
warn() { printf "\033[1;31m[  warn   ]\033[0m %s\n" "$*" >&2; }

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

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    fail "Neither sha256sum nor shasum is installed; refusing unverified download."
  fi
}

resolve_release_tag() {
  if [[ "$VERSION" != "latest" ]]; then
    echo "$VERSION"
    return 0
  fi
  local tag
  tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
  if [[ -z "$tag" ]]; then
    fail "Unable to resolve latest release tag from GitHub API; pass --version vX.Y.Z explicitly."
  fi
  echo "$tag"
}

# Installs verified prebuilt binary for the resolved release tag.
# Exit behavior:
#   - Hard-fails immediately (exit 1) on SHA-256 mismatch, missing checksum, extraction failure, or install failure.
#   - Sets PREBUILT_INSTALLED=0 ONLY when the platform itself is unsupported (no published binary for arch).
PREBUILT_INSTALLED=0
install_prebuilt_verified() {
  local tag="$1" target base_url tmp_dir archive expected actual
  target="$(detect_target)"
  if [[ "$target" == "unsupported" ]]; then
    warn "No prebuilt archive published for $(uname -s)/$(uname -m)."
    PREBUILT_INSTALLED=0
    return 0
  fi

  archive="hived-${tag}-${target}.tar.gz"
  base_url="${HIVE_RELEASE_BASE_URL:-https://github.com/${REPO}/releases/download/${tag}}"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' RETURN

  log "Downloading SHA256SUMS.txt and ${archive} (${tag})..."
  curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmp_dir}/SHA256SUMS.txt" \
    || fail "Failed to download ${base_url}/SHA256SUMS.txt (verify tag '${tag}' exists)."

  expected="$(awk -v f="$archive" '$2 == f {print $1}' "${tmp_dir}/SHA256SUMS.txt" | head -n 1)"
  if [[ -z "$expected" ]]; then
    fail "Archive '${archive}' is missing from ${tag} SHA256SUMS.txt; refusing unverified installation."
  fi

  curl -fsSL "${base_url}/${archive}" -o "${tmp_dir}/${archive}" \
    || fail "Failed to download ${base_url}/${archive}."

  actual="$(compute_sha256 "${tmp_dir}/${archive}")"
  if [[ "$actual" != "$expected" ]]; then
    fail "SHA-256 INTEGRITY MISMATCH for ${archive}! expected=${expected} actual=${actual}. Aborting (will NOT fall back)."
  fi

  tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir" \
    || fail "Failed to extract ${archive}."
  [[ -f "${tmp_dir}/hived" ]] \
    || fail "Archive ${archive} did not contain expected 'hived' binary."

  mkdir -p "$BIN_DIR"
  install -m 755 "${tmp_dir}/hived" "${BIN_DIR}/hived" \
    || fail "Failed to install hived into ${BIN_DIR}."

  local ver_out expected_ver
  expected_ver="${tag#v}"
  ver_out="$("${BIN_DIR}/hived" --version)" \
    || fail "Installed binary failed --version smoke test."
  if ! echo "$ver_out" | grep -q "$expected_ver"; then
    fail "Installed binary version mismatch: expected '${expected_ver}', got '${ver_out}'."
  fi
  ok "Installed SHA-256 verified binary: ${BIN_DIR}/hived (${ver_out})"
  PREBUILT_INSTALLED=1
}

install_from_pinned_tag() {
  local tag="$1"
  command -v cargo >/dev/null 2>&1 \
    || fail "Rust toolchain (cargo) is required for source builds: https://rustup.rs"
  command -v git >/dev/null 2>&1 \
    || fail "git 2.42+ (with SHA-256 object-format support) is required for source builds."

  log "Fetching exact pinned release tag '${tag}' into ${INSTALL_DIR}..."
  if [[ ! -d "${INSTALL_DIR}/.git" ]]; then
    mkdir -p "$INSTALL_DIR"
    git -C "$INSTALL_DIR" init --object-format=sha256 -b main
    git -C "$INSTALL_DIR" remote add origin "https://github.com/${REPO}.git"
  fi
  git -C "$INSTALL_DIR" fetch --depth=1 origin "refs/tags/${tag}:refs/tags/${tag}" \
    || fail "Failed to fetch exact tag '${tag}' from https://github.com/${REPO}.git."
  git -C "$INSTALL_DIR" checkout --detach "refs/tags/${tag}" \
    || fail "Failed to check out exact tag '${tag}'."

  log "Building release hived from pinned tag ${tag}..."
  (cd "$INSTALL_DIR" && cargo build --release -p hive-node) \
    || fail "cargo build --release -p hive-node failed."

  mkdir -p "$BIN_DIR"
  install -m 755 "${INSTALL_DIR}/target/release/hived" "${BIN_DIR}/hived" \
    || fail "Failed to install source-built hived into ${BIN_DIR}."

  local ver_out
  ver_out="$("${BIN_DIR}/hived" --version)" \
    || fail "Source-built binary failed --version smoke test."
  ok "Installed source-built binary from ${tag}: ${BIN_DIR}/hived (${ver_out})"
}

mkdir -p "$BIN_DIR" "$DATA_DIR" "${DATA_DIR}/backups"
RESOLVED_TAG="$(resolve_release_tag)"
EXPECTED_SEMVER="${RESOLVED_TAG#v}"

if [[ "$FROM_SOURCE" -eq 1 ]]; then
  install_from_pinned_tag "$RESOLVED_TAG"
else
  install_prebuilt_verified "$RESOLVED_TAG"
  if [[ "$PREBUILT_INSTALLED" -ne 1 ]]; then
    if [[ "$ALLOW_SOURCE_FALLBACK" -eq 1 ]]; then
      install_from_pinned_tag "$RESOLVED_TAG"
    else
      fail "No prebuilt archive for this platform. Re-run with --allow-source-fallback (or --from-source) to compile tag ${RESOLVED_TAG}."
    fi
  fi
fi

if ! echo ":$PATH:" | grep -q ":${BIN_DIR}:"; then
  warn "${BIN_DIR} is not on your PATH. Add: export PATH=\"${BIN_DIR}:\$PATH\""
fi

HIVE_URL="http://127.0.0.1:${PORT}"

if [[ "$NO_START" -eq 0 ]]; then
  EXISTING_HEALTH="$(curl -fsS "${HIVE_URL}/health" 2>/dev/null || true)"
  if [[ -n "$EXISTING_HEALTH" ]]; then
    if ! echo "$EXISTING_HEALTH" | grep -q '"service"[[:space:]]*:[[:space:]]*"hived"'; then
      fail "Port ${PORT} is already occupied by a non-hived service (${EXISTING_HEALTH}). Choose another --port."
    fi
    if ! echo "$EXISTING_HEALTH" | grep -q "\"version\"[[:space:]]*:[[:space:]]*\"${EXPECTED_SEMVER}\""; then
      fail "Existing hived on ${HIVE_URL} is running a different version (${EXISTING_HEALTH}); stop/restart it with ${BIN_DIR}/hived to activate ${EXPECTED_SEMVER} before reporting ready."
    else
      ok "Verified running hived ${EXPECTED_SEMVER} at ${HIVE_URL}"
    fi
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

    HEALTH_JSON=""
    for _ in $(seq 1 40); do
      HEALTH_JSON="$(curl -fsS "${HIVE_URL}/health" 2>/dev/null || true)"
      if echo "$HEALTH_JSON" | grep -q '"service"[[:space:]]*:[[:space:]]*"hived"'; then
        break
      fi
      sleep 0.2
    done
    if ! echo "$HEALTH_JSON" | grep -q '"service"[[:space:]]*:[[:space:]]*"hived"'; then
      fail "hived did not pass /health identity check on ${HIVE_URL}. Inspect logs: ${LOG_FILE}"
    fi
    if ! echo "$HEALTH_JSON" | grep -q "\"version\"[[:space:]]*:[[:space:]]*\"${EXPECTED_SEMVER}\""; then
      fail "hived version mismatch on ${HIVE_URL}: expected ${EXPECTED_SEMVER}, got ${HEALTH_JSON}"
    fi
    ok "hived ${EXPECTED_SEMVER} healthy at ${HIVE_URL} (PID $(cat "$PID_FILE"), mode=local_only, logs=${LOG_FILE})"
  fi

  CONSENT_JSON="$(curl -fsS "${HIVE_URL}/v1/federation/consent")" \
    || fail "Failed to verify federation consent endpoint at ${HIVE_URL}/v1/federation/consent"
  if ! echo "$CONSENT_JSON" | grep -q '"mode"[[:space:]]*:[[:space:]]*"local_only"'; then
    warn "Active node federation mode is not local_only: ${CONSENT_JSON}"
  else
    ok "Privacy check: federation_mode=local_only (all outbound peer traffic disabled)"
  fi
fi

if [[ "$NO_MCP" -eq 0 && -f "${INSTALL_DIR}/scripts/connect-apps.sh" ]]; then
  if command -v node >/dev/null 2>&1 && command -v pnpm >/dev/null 2>&1; then
    log "Building MCP server and wiring local AI assistants..."
    (cd "$INSTALL_DIR" && pnpm install --frozen-lockfile --silent && pnpm -r build >/dev/null) \
      || fail "MCP build failed in ${INSTALL_DIR}; re-run with --no-mcp or inspect pnpm output."
    bash "${INSTALL_DIR}/scripts/connect-apps.sh" "$HIVE_URL" \
      || fail "connect-apps.sh failed; inspect client config paths."
  fi
fi

cat <<EOF

======================================================================
  HIVE MIND ${RESOLVED_TAG} is ready!
======================================================================
  Live Dashboard & 60s Tour : ${HIVE_URL}/ui
  SQLite Memory Store       : ${DATA_DIR}/${NODE_ID}.db
  Verified Backups Folder   : ${DATA_DIR}/backups
  Privacy Default           : local_only (explicit consent required)

  Quick Commands:
    hived backup create --node-id ${NODE_ID} --db ${DATA_DIR}/${NODE_ID}.db --out ${DATA_DIR}/backups --include-key
    curl -s ${HIVE_URL}/health
======================================================================
EOF
