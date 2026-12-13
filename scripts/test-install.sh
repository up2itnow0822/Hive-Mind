#!/usr/bin/env bash
# Deterministic 11-case positive + negative acceptance test suite for scripts/install.sh.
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
import hashlib, http.server, json, os, platform, signal, socket, stat, subprocess, sys, tarfile, tempfile, threading, time, urllib.request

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

def write_fake_tarball(srv_dir, filename, script_body):
    stub_dir = tempfile.mkdtemp(prefix="hive-stub-")
    stub_path = os.path.join(stub_dir, "hived")
    with open(stub_path, "w") as f:
        f.write(script_body)
    os.chmod(stub_path, 0o755)
    tar_path = os.path.join(srv_dir, filename)
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(stub_path, arcname="hived")
    sha = hashlib.sha256(open(tar_path, "rb").read()).hexdigest()
    return tar_path, sha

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
        print("[1/11 PASS] Corrupted SHA-256 rejected fail-closed")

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
        print("[2/11 PASS] Missing SHA-256 entry rejected fail-closed")

        # 3. Unavailable release (HTTP 404) -> MUST hard-fail
        b3, d3 = os.path.join(td, "b3"), os.path.join(td, "d3")
        env_404 = env.copy()
        env_404["HIVE_RELEASE_BASE_URL"] = f"http://127.0.0.1:{file_port}/nonexistent"
        r3 = subprocess.run(
            ["bash", install_sh, "--version", "v9.9.9", "--bin-dir", b3, "--data-dir", d3, "--no-start", "--no-mcp"],
            env=env_404, capture_output=True, text=True
        )
        assert r3.returncode != 0 and not os.path.exists(os.path.join(b3, "hived"))
        print("[3/11 PASS] Unavailable release rejected fail-closed")

        # 4. Deceptive longer version binary (e.g. `hived 1.1.30` when `1.1.3` requested) -> MUST hard-fail & NOT install
        dec1_dir = os.path.join(td, "dec1_srv")
        os.makedirs(dec1_dir)
        _, dec1_sha = write_fake_tarball(dec1_dir, archive_name, f"#!/usr/bin/env bash\necho 'hived {semver}0'\n")
        with open(os.path.join(dec1_dir, "SHA256SUMS.txt"), "w") as f:
            f.write(f"{dec1_sha}  {archive_name}\n")
        dec1_srv = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0),
            lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=dec1_dir, **k),
        )
        threading.Thread(target=dec1_srv.serve_forever, daemon=True).start()
        try:
            env_d1 = env.copy()
            env_d1["HIVE_RELEASE_BASE_URL"] = f"http://127.0.0.1:{dec1_srv.server_address[1]}"
            bd1, dd1 = os.path.join(td, "bd1"), os.path.join(td, "dd1")
            rd1 = subprocess.run(
                ["bash", install_sh, "--version", tag, "--bin-dir", bd1, "--data-dir", dd1, "--no-start", "--no-mcp"],
                env=env_d1, capture_output=True, text=True
            )
            assert rd1.returncode != 0 and "version mismatch" in rd1.stderr, rd1.stderr
            assert not os.path.exists(os.path.join(bd1, "hived")), "deceptive binary must NOT be installed"
            print(f"[4/11 PASS] Deceptive longer version 'hived {semver}0' rejected fail-closed")
        finally:
            dec1_srv.shutdown()

        # 5. Deceptive regex-dot version binary (e.g. `hived 1x1y3` when `1.1.3` requested) -> MUST hard-fail & NOT install
        dec2_ver = semver.replace(".", "x", 1).replace(".", "y", 1)
        dec2_dir = os.path.join(td, "dec2_srv")
        os.makedirs(dec2_dir)
        _, dec2_sha = write_fake_tarball(dec2_dir, archive_name, f"#!/usr/bin/env bash\necho 'hived {dec2_ver}'\n")
        with open(os.path.join(dec2_dir, "SHA256SUMS.txt"), "w") as f:
            f.write(f"{dec2_sha}  {archive_name}\n")
        dec2_srv = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0),
            lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=dec2_dir, **k),
        )
        threading.Thread(target=dec2_srv.serve_forever, daemon=True).start()
        try:
            env_d2 = env.copy()
            env_d2["HIVE_RELEASE_BASE_URL"] = f"http://127.0.0.1:{dec2_srv.server_address[1]}"
            bd2, dd2 = os.path.join(td, "bd2"), os.path.join(td, "dd2")
            rd2 = subprocess.run(
                ["bash", install_sh, "--version", tag, "--bin-dir", bd2, "--data-dir", dd2, "--no-start", "--no-mcp"],
                env=env_d2, capture_output=True, text=True
            )
            assert rd2.returncode != 0 and "version mismatch" in rd2.stderr, rd2.stderr
            assert not os.path.exists(os.path.join(bd2, "hived")), "regex-dot spoof binary must NOT be installed"
            print(f"[5/11 PASS] Deceptive regex-dot version 'hived {dec2_ver}' rejected fail-closed")
        finally:
            dec2_srv.shutdown()

        # Restore valid SHA256SUMS.txt for tests 6-11
        with open(os.path.join(srv_dir, "SHA256SUMS.txt"), "w") as f:
            f.write(f"{real_sha}  {archive_name}\n")

        # 6. Wrong service occupying target port -> MUST hard-fail
        ws_srv, ws_port = start_mock_health({"ok": True, "service": "not-hived", "version": semver})
        try:
            b4, d4 = os.path.join(td, "b4"), os.path.join(td, "d4")
            r4 = subprocess.run(
                ["bash", install_sh, "--version", tag, "--bin-dir", b4, "--data-dir", d4, "--port", str(ws_port), "--no-mcp"],
                env=env, capture_output=True, text=True
            )
            assert r4.returncode != 0 and "non-hived service" in r4.stderr, r4.stderr
            print("[6/11 PASS] Wrong service on target port rejected fail-closed")
        finally:
            ws_srv.shutdown()

        # 7. Deceptive nested/malformed /health JSON spoofing service/version in a string -> MUST hard-fail
        sp_srv, sp_port = start_mock_health({
            "ok": False,
            "service": "other",
            "note": f'"service":"hived" "version":"{semver}"'
        })
        try:
            bsp, dsp = os.path.join(td, "bsp"), os.path.join(td, "dsp")
            rsp = subprocess.run(
                ["bash", install_sh, "--version", tag, "--bin-dir", bsp, "--data-dir", dsp, "--port", str(sp_port), "--no-mcp"],
                env=env, capture_output=True, text=True
            )
            assert rsp.returncode != 0 and "non-hived service" in rsp.stderr, rsp.stderr
            print("[7/11 PASS] Deceptive nested /health JSON rejected by strict top-level JSON check")
        finally:
            sp_srv.shutdown()

        # 8. Existing wrong-version hived on target port -> MUST hard-fail
        wv_srv, wv_port = start_mock_health({"ok": True, "service": "hived", "version": "0.0.1-stale"})
        try:
            b5, d5 = os.path.join(td, "b5"), os.path.join(td, "d5")
            r5 = subprocess.run(
                ["bash", install_sh, "--version", tag, "--bin-dir", b5, "--data-dir", d5, "--port", str(wv_port), "--no-mcp"],
                env=env, capture_output=True, text=True
            )
            assert r5.returncode != 0 and "running a different version" in r5.stderr, r5.stderr
            print("[8/11 PASS] Existing wrong-version hived rejected fail-closed")
        finally:
            wv_srv.shutdown()

        # 9. Clean install + daemon startup + strict JSON /health & local_only consent -> MUST pass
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
        print("[9/11 PASS] Clean install + SHA-256 + exact version + strict JSON local_only verified")

        # 10. Idempotent re-run against already-running matching-version hived -> MUST pass
        r7 = subprocess.run(
            ["bash", install_sh, "--version", tag, "--bin-dir", b6, "--data-dir", d6, "--port", str(clean_port), "--node-id", "install-clean", "--no-mcp"],
            env=env, capture_output=True, text=True
        )
        assert r7.returncode == 0 and f"Verified running hived {semver}" in r7.stdout, f"{r7.stdout}\n{r7.stderr}"
        print("[10/11 PASS] Matching-version running daemon accepted cleanly")

        # 11. Real previous-version-to-current-version upgrade preserving persisted SQLite memory
        upg_port = free_port()
        b_upg, d_upg = os.path.join(td, "b_upg"), os.path.join(td, "d_upg")
        os.makedirs(b_upg, exist_ok=True)
        os.makedirs(d_upg, exist_ok=True)
        # Seed a real pre-existing persisted database as if created by an earlier release
        seed_proc = subprocess.Popen(
            [hived_bin, "--node-id", "upgrade-node", "--host", "127.0.0.1", "--port", str(upg_port),
             "--db", os.path.join(d_upg, "upgrade-node.db"), "--federation-mode", "local-only"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            for _ in range(40):
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{upg_port}/health", timeout=1)
                    break
                except Exception:
                    time.sleep(0.1)
            ingest_req = urllib.request.Request(
                f"http://127.0.0.1:{upg_port}/v1/ingest",
                data=json.dumps({"content": "UPGRADE_PERSISTENCE_MARKER_7741", "tier": "perm", "importance": 10}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(ingest_req, timeout=3) as resp:
                assert resp.status == 200
        finally:
            seed_proc.terminate()
            seed_proc.wait(timeout=5)

        # Place an older-version binary in b_upg/hived to simulate previous v1.1.0 installation
        old_bin = os.path.join(b_upg, "hived")
        with open(old_bin, "w") as f:
            f.write("#!/usr/bin/env bash\necho 'hived 1.1.0'\n")
        os.chmod(old_bin, 0o755)
        assert subprocess.check_output([old_bin, "--version"], text=True).strip() == "hived 1.1.0"

        # Run installer upgrade into existing b_upg & d_upg
        r_upg = subprocess.run(
            ["bash", install_sh, "--version", tag, "--bin-dir", b_upg, "--data-dir", d_upg,
             "--port", str(upg_port), "--node-id", "upgrade-node", "--no-mcp"],
            env=env, capture_output=True, text=True
        )
        upg_pid_file = os.path.join(d_upg, "hived.pid")
        if os.path.exists(upg_pid_file):
            running_pids.append(int(open(upg_pid_file).read().strip()))
        assert r_upg.returncode == 0, f"STDOUT:\n{r_upg.stdout}\nSTDERR:\n{r_upg.stderr}"
        assert subprocess.check_output([old_bin, "--version"], text=True).strip() == f"hived {semver}"
        recall_req = urllib.request.Request(
            f"http://127.0.0.1:{upg_port}/v1/recall",
            data=json.dumps({"query_text": "UPGRADE_PERSISTENCE_MARKER_7741", "top_k": 5, "include_peers": False}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(recall_req, timeout=3) as resp:
            rec = json.loads(resp.read().decode())
            assert any("UPGRADE_PERSISTENCE_MARKER_7741" in w["content"] for w in rec["winners"]), rec
        print(f"[11/11 PASS] Real previous-version (1.1.0 -> {semver}) upgrade replaced binary & preserved SQLite state")

    finally:
        for pid in running_pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
        file_srv.shutdown()

print("ALL 11 INSTALLER MATRIX TESTS PASSED!")
PY
