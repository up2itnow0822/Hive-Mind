#!/usr/bin/env bash
set -euo pipefail

BLOOD_VER="0.0.26"
BLOOD_SHA="48d8559540831112ae35d5699db990eec5176566eee8e3ac29505fd34e62c1e6"
BLOOD_URL=""
FROM_ARCHIVE=""
DEST=""
BIN_DIR=""

usage() {
  cat <<'EOF'
Usage: bash scripts/install-blood.sh [options]

Options:
  --version <ver>        Blood toolchain version (default: 0.0.26)
  --sha256 <hex>         Expected SHA-256 digest (fail-closed)
  --url <url>            Download URL (default: anomalyco/blood linux-x86_64 release)
  --from-archive <path>  Install from a local .tar.gz archive (offline mode)
  --dest <dir>           Toolchain destination dir (default: $HOME/.blood/toolchains/v<ver>)
  --bin-dir <dir>        Symlink bin dir (default: $HOME/.blood/bin)
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) BLOOD_VER="$2"; shift 2 ;;
    --sha256) BLOOD_SHA="$2"; shift 2 ;;
    --url) BLOOD_URL="$2"; shift 2 ;;
    --from-archive) FROM_ARCHIVE="$2"; shift 2 ;;
    --dest) DEST="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$BLOOD_URL" ]]; then
  BLOOD_URL="https://github.com/anomalyco/blood/releases/download/v${BLOOD_VER}/blood-${BLOOD_VER}-linux-x86_64.tar.gz"
fi
if [[ -z "$DEST" ]]; then
  DEST="${HOME}/.blood/toolchains/v${BLOOD_VER}"
fi
if [[ -z "$BIN_DIR" ]]; then
  BIN_DIR="${HOME}/.blood/bin"
fi

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  else
    shasum -a 256 "$file" | awk '{print $1}'
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ARCHIVE_PATH=""
if [[ -n "$FROM_ARCHIVE" ]]; then
  if [[ ! -f "$FROM_ARCHIVE" ]]; then
    echo "ERROR: Archive not found: $FROM_ARCHIVE" >&2
    exit 1
  fi
  ARCHIVE_PATH="$FROM_ARCHIVE"
else
  ARCHIVE_PATH="${TMP_DIR}/blood.tar.gz"
  curl --proto '=https' --tlsv1.2 -fsSL "$BLOOD_URL" -o "$ARCHIVE_PATH"
fi

ACTUAL_SHA="$(compute_sha256 "$ARCHIVE_PATH")"
if [[ "$ACTUAL_SHA" != "$BLOOD_SHA" ]]; then
  echo "ERROR: Blood archive SHA-256 mismatch: expected=${BLOOD_SHA} actual=${ACTUAL_SHA}" >&2
  exit 1
fi

STAGE_DIR="${TMP_DIR}/extract"
mkdir -p "$STAGE_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$STAGE_DIR"

FOUND_EXE="$(find "$STAGE_DIR" -maxdepth 3 -type f -name blood | head -n 1 || true)"
if [[ -z "$FOUND_EXE" ]]; then
  echo "ERROR: blood executable not found inside extracted archive:" >&2
  find "$STAGE_DIR" -maxdepth 3 >&2
  exit 1
fi

chmod +x "$FOUND_EXE"
REL_EXE="${FOUND_EXE#"${STAGE_DIR}/"}"

rm -rf "$DEST"
mkdir -p "$DEST" "$BIN_DIR"
cp -R "${STAGE_DIR}/." "$DEST/"

INSTALLED_EXE="${DEST}/${REL_EXE}"
INSTALLED_DIR="$(dirname "$INSTALLED_EXE")"
chmod +x "$INSTALLED_EXE"
ln -sf "$INSTALLED_EXE" "${BIN_DIR}/blood"

if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "$INSTALLED_DIR" >> "$GITHUB_PATH"
  echo "$BIN_DIR" >> "$GITHUB_PATH"
fi

"${BIN_DIR}/blood" --version
echo "[install-blood] Verified Blood v${BLOOD_VER} installed at ${INSTALLED_EXE} (symlink: ${BIN_DIR}/blood)"
