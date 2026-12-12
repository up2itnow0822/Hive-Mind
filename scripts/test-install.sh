#!/usr/bin/env bash
# Deterministic 7-case positive + negative acceptance test suite for scripts/install.sh.
# Usage: bash scripts/test-install.sh [path-to-hived-binary]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HIVED_BIN="${1:-${REPO_ROOT}/target/release/hived}"
INSTALL_SH="${REPO_ROOT}/scripts/install.sh"

if [[ ! -x "$HIVED_BIN" ]]; then
  echo "ERROR: hived binary not found or not executable at: $HIVED_BIN" >&2
  exit 1
fi

bash -n "$INSTALL_SH"

python3 - "$HIVED_BIN" "$INSTALL_SH" <<'PY'
import hashlib, http.server, json, os, platform, signal, socket, subprocess, sys, tarfile, tempfile, threading

hived_bin = sys.argv[1]
install_sh = sys.argv[2]

ver_out = subprocess.check_output([hived_bin, "--version"], text=True).strip()
semver = ver_out.split()[-1]
tag = f"v{semver}"

os_name = platform.system().lower()
mach = platform.machine().lower()
if os_name == "darwin" and mach in ("arm64", "aarch64"):
    target = "darwin-arm64"
elif os_name == "darwin" and mach == "x86_64":
    target = "darwin-x86_64"
elif os_name == "linux" and mach in ("x86_64", "amd64"):
    target = "linux-x86_64"
else:
    print(f"Unsupported test target: {os_name}-{mach}", file=sys.stderr)
    sys.exit(1)

archive_name = f"hived-{tag}-{target}.tar.gz"

def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

with tempfile.TemporaryDirectory(prefix="hive-install-matrix-") as td:
    srv_dir = os.path.join(td, "release")
    os.makedirs(srv_dir)
    tar_path = os.path.join(srv_dir, archive_name)
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(hived_bin, arcname="hived")
    real_sha = hashlib.sha256(open(tar_path, "rb").read()).hexdigest()

    class FileHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=srv_dir, **kwargs)
        def log_message(self, *args):
            pass

    file_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FileHandler)
    file_port = file_srv.server_address[1]
    threading.Thread(target=file_srv.serve_forever, daemon=True).start()

    # Helper mock health server for wrong-service & wrong-version negative tests
    def start_mock_health(payload_dict):
        class MockHealth(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps(payload_dict).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHealth)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, s.server_address[1]

    env = os.environ.copy()
    env["HIVE_RELEASE_BASE_URL"] = f"http://127.0.0.1:{file_port}"
    running_pids = []

    try:
        # 1. Corrupted SHA-256 checksum -> MUST hard-fail, zero binary installed
        with open(os.path.join(srv_dir, "SHA256SUMS.txt"), "w") as f:
            f.write(f"{'0'*64}  {archive_name}\n")
        b1, d1 = os.path.join(td, "b1"), os.path.join(td, "d1")
        r1 = subprocess.run(
            ["bash", install_sh, "--version", tag, "--bin-dir", b1, "--data-dir", d1, "--no-start", "--no-mcp"],
            env=env, capture_output=True, text=True
        )
        assert r1.returncode != 0 and "SHA-256 INTEGRITY MISMATCH" in r1.stderr, r1.stderr
        assert not os.path.exists(os.path.join(b1, "hived"))
        print("[1/7 PASS] Corrupted SHA-256 rejected fail-closed")

        # 2. Missing checksum entry -> MUST hard-fail, zero binary installed
        with open(os.path.join(srv_dir, "SHA256SUMS.txt"), "w") as f:
            f.write(f"{real_sha}  some-other-file.tar.gz\n")
        b2, d2 = os.path.join(td, "b2"), os.path.join(td, "d2")
        r2 = subprocess.run(
            ["bash", install_sh, "--version", tag, "--bin-dir", b2, "--data-dir", d2, "--no-start", "--no-mcp"],
            env=env, capture_output=True, text=True
        )
        assert r2.returncode != 0 and "missing from" in r2.stderr, r2.stderr
        assert not os.path.exists(os.path.join(b2, "hived"))
        print("[2/7 PASS] Missing SHA-256 entry rejected fail-closed")

        # 3. Unavailable release (HTTP 404) -> MUST hard-fail
        b3, d3 = os.path.join(td, "b3"), os.path.join(td, "d3")
        env_404 = env.copy()
        env_404["HIVE_RELEASE_BASE_URL"] = f"http://127.0.0.1:{file_port}/nonexistent"
        r3 = subprocess.run(
            ["bash", install_sh, "--version", "v9.9.9", "--bin-dir", b3, "--data-dir", d3, "--no-start", "--no-mcp"],
            env=env_404, capture_output=True, text=True
        )
        assert r3.returncode != 0 and not os.path.exists(os.path.join(b3, "hived"))
        print("[3/7 PASS] Unavailable release rejected fail-closed")

        # Restore valid SHA256SUMS.txt for tests 4-7
        with open(os.path.join(srv_dir, "SHA256SUMS.txt"), "w") as f:
            f.write(f"{real_sha}  {archive_name}\n")

        # 4. Wrong service occupying target port -> MUST hard-fail
        ws_srv, ws_port = start_mock_health({"ok": True, "service": "not-hived", "version": semver})
        try:
            b4, d4 = os.path.join(td, "b4"), os.path.join(td, "d4")
            r4 = subprocess.run(
                ["bash", install_sh, "--version", tag, "--bin-dir", b4, "--data-dir", d4, "--port", str(ws_port), "--no-mcp"],
                env=env, capture_output=True, text=True
            )
            assert r4.returncode != 0 and "non-hived service" in r4.stderr, r4.stderr
            print("[4/7 PASS] Wrong service on target port rejected fail-closed")
        finally:
            ws_srv.shutdown()

        # 5. Existing wrong-version hived on target port -> MUST hard-fail (never warn-and-succeed!)
        wv_srv, wv_port = start_mock_health({"ok": True, "service": "hived", "version": "0.0.1-stale"})
        try:
            b5, d5 = os.path.join(td, "b5"), os.path.join(td, "d5")
            r5 = subprocess.run(
                ["bash", install_sh, "--version", tag, "--bin-dir", b5, "--data-dir", d5, "--port", str(wv_port), "--no-mcp"],
                env=env, capture_output=True, text=True
            )
            assert r5.returncode != 0 and "running a different version" in r5.stderr, r5.stderr
            print("[5/7 PASS] Existing wrong-version hived rejected fail-closed")
        finally:
            wv_srv.shutdown()

        # 6. Clean install + daemon startup + matching /health & local_only consent -> MUST pass
        clean_port = free_port()
        b6, d6 = os.path.join(td, "b6"), os.path.join(td, "d6")
        r6 = subprocess.run(
            ["bash", install_sh, "--version", tag, "--bin-dir", b6, "--data-dir", d6, "--port", str(clean_port), "--node-id", "install-clean", "--no-mcp"],
            env=env, capture_output=True, text=True
        )
        pid_file = os.path.join(d6, "hived.pid")
        if os.path.exists(pid_file):
            running_pids.append(int(open(pid_file).read().strip()))
        assert r6.returncode == 0, f"STDOUT:\n{r6.stdout}\nSTDERR:\n{r6.stderr}"
        assert f"hived {semver} healthy" in r6.stdout, r6.stdout
        assert "federation_mode=local_only" in r6.stdout, r6.stdout
        print("[6/7 PASS] Clean install + SHA-256 + matching version + local_only verified")

        # 7. Idempotent re-run against already-running matching-version hived -> MUST pass
        r7 = subprocess.run(
            ["bash", install_sh, "--version", tag, "--bin-dir", b6, "--data-dir", d6, "--port", str(clean_port), "--node-id", "install-clean", "--no-mcp"],
            env=env, capture_output=True, text=True
        )
        assert r7.returncode == 0 and f"Verified running hived {semver}" in r7.stdout, f"{r7.stdout}\n{r7.stderr}"
        print("[7/7 PASS] Matching-version running daemon accepted cleanly")

    finally:
        for pid in running_pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
        file_srv.shutdown()

print("ALL 7 INSTALLER MATRIX TESTS PASSED!")
PY
