#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_SCRIPT="${REPO_ROOT}/scripts/install-blood.sh"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

make_fake_blood() {
  local out="$1"
  cat > "$out" <<'SH'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then
  echo "blood 0.0.26 (test-fixture)"
  exit 0
fi
exit 0
SH
  chmod +x "$out"
}

mkdir -p "${WORK}/flat_src"
make_fake_blood "${WORK}/flat_src/blood"
tar -czf "${WORK}/flat.tar.gz" -C "${WORK}/flat_src" blood
FLAT_SHA="$(sha256_file "${WORK}/flat.tar.gz")"
OUT_FLAT="$(bash "$INSTALL_SCRIPT" --version 0.0.26 --sha256 "$FLAT_SHA" --from-archive "${WORK}/flat.tar.gz" --dest "${WORK}/dest_flat" --bin-dir "${WORK}/bin_flat")"
[[ -x "${WORK}/bin_flat/blood" ]] || { echo "FAIL [1/4]: flat symlink missing" >&2; exit 1; }
[[ "$OUT_FLAT" == *"blood 0.0.26 (test-fixture)"* ]] || { echo "FAIL [1/4]: unexpected output: $OUT_FLAT" >&2; exit 1; }
echo "[1/4 PASS] Flat tarball installs and verifies --version"

mkdir -p "${WORK}/nested_src/blood-0.0.26-linux-x86_64/bin"
make_fake_blood "${WORK}/nested_src/blood-0.0.26-linux-x86_64/bin/blood"
tar -czf "${WORK}/nested.tar.gz" -C "${WORK}/nested_src" blood-0.0.26-linux-x86_64
NESTED_SHA="$(sha256_file "${WORK}/nested.tar.gz")"
OUT_NESTED="$(bash "$INSTALL_SCRIPT" --version 0.0.26 --sha256 "$NESTED_SHA" --from-archive "${WORK}/nested.tar.gz" --dest "${WORK}/dest_nested" --bin-dir "${WORK}/bin_nested")"
[[ -x "${WORK}/bin_nested/blood" ]] || { echo "FAIL [2/4]: nested symlink missing" >&2; exit 1; }
[[ "$OUT_NESTED" == *"blood 0.0.26 (test-fixture)"* ]] || { echo "FAIL [2/4]: unexpected output: $OUT_NESTED" >&2; exit 1; }
echo "[2/4 PASS] Nested tarball installs and verifies --version"

if bash "$INSTALL_SCRIPT" --version 0.0.26 --sha256 "0000000000000000000000000000000000000000000000000000000000000000" --from-archive "${WORK}/flat.tar.gz" --dest "${WORK}/dest_badsha" --bin-dir "${WORK}/bin_badsha" >/dev/null 2>&1; then
  echo "FAIL [3/4]: corrupted SHA-256 unexpectedly succeeded" >&2
  exit 1
fi
[[ ! -e "${WORK}/bin_badsha/blood" ]] || { echo "FAIL [3/4]: bad-sha run left binary behind" >&2; exit 1; }
echo "[3/4 PASS] Corrupted SHA-256 rejected fail-closed with zero binary installed"

mkdir -p "${WORK}/empty_src"
echo "not-a-compiler" > "${WORK}/empty_src/README.txt"
tar -czf "${WORK}/empty.tar.gz" -C "${WORK}/empty_src" README.txt
EMPTY_SHA="$(sha256_file "${WORK}/empty.tar.gz")"
if bash "$INSTALL_SCRIPT" --version 0.0.26 --sha256 "$EMPTY_SHA" --from-archive "${WORK}/empty.tar.gz" --dest "${WORK}/dest_empty" --bin-dir "${WORK}/bin_empty" >/dev/null 2>&1; then
  echo "FAIL [4/4]: missing blood executable unexpectedly succeeded" >&2
  exit 1
fi
[[ ! -e "${WORK}/bin_empty/blood" ]] || { echo "FAIL [4/4]: missing-binary run left binary behind" >&2; exit 1; }
echo "[4/4 PASS] Missing blood executable rejected fail-closed with zero binary installed"

echo "ALL 4 BLOOD INSTALLER TESTS PASSED!"
