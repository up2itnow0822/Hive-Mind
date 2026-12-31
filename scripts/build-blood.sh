#!/bin/sh
set -eu

REPO_ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
BLOOD_PKG="$REPO_ROOT/blood/hive-blood-engine"
OUT_BIN="$BLOOD_PKG/target/hive-blood-engine"
OUT_LIB="$BLOOD_PKG/target/libhive_blood_engine.a"
OUT_HDR="$BLOOD_PKG/include/hive_blood.h"

MODE="release"
for arg in "$@"; do
  case "$arg" in
    --test) MODE="test" ;;
    --check) MODE="check" ;;
    --release) MODE="release" ;;
    -h|--help)
      echo "Usage: sh scripts/build-blood.sh [--release|--test|--check]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

BLOOD_BIN=""
if command -v blood >/dev/null 2>&1; then
  BLOOD_BIN=$(command -v blood)
elif [ -x "${HOME:-}/.blood/bin/blood" ]; then
  BLOOD_BIN="${HOME}/.blood/bin/blood"
fi

if [ -z "$BLOOD_BIN" ]; then
  echo "[hive-blood] Blood compiler not found on PATH or \$HOME/.blood/bin/blood."
  echo "[hive-blood] Continuing safely: HIVE MIND Cortex automatically uses its deterministic Rust fallback."
  exit 0
fi

if [ ! -f "$BLOOD_PKG/package.blood" ]; then
  echo "[hive-blood] Missing package.blood under $BLOOD_PKG" >&2
  exit 1
fi

cd "$BLOOD_PKG"
case "$MODE" in
  check)
    "$BLOOD_BIN" check
    "$BLOOD_BIN" lint
    ;;
  test)
    "$BLOOD_BIN" check
    "$BLOOD_BIN" lint
    "$BLOOD_BIN" test --release
    ;;
  release)
    mkdir -p "$BLOOD_PKG/target" "$BLOOD_PKG/include"
    "$BLOOD_BIN" build hive_blood_engine --release --emit staticlib --lto full --opt 3 \
      --rt-prefix hive_blood --emit-header "$OUT_HDR" -o "$OUT_LIB"
    "$BLOOD_BIN" build --release --opt 3 -o "$OUT_BIN"
    "$OUT_BIN" --version
    "$OUT_BIN" --health
    ;;
esac
