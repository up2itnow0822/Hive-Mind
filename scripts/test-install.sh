#!/usr/bin/env bash
# Deterministic 11-case positive + negative acceptance test suite for scripts/install.sh.
# Case 11 downloads & SHA-256-verifies the AUTHENTIC published v1.1.0 hived binary, boots it to
# create a genuine v1.1.0 SQLite database, stops it, upgrades via scripts/install.sh to the
# candidate binary, and verifies live recall + schema migration!
#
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
import hashlib, http.server, json, os, platform, signal, socket, subprocess, sys, tarfile, tempfile, threading, time, urllib.request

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

# Pinned SHA-256 digests of the authentic published v1.1.0 release archives (from GitHub Release v1.1.0 SHA256SUMS.txt)
V110_ARCHIVES = {
    "darwin-arm64": (
        "https://github.com/up2itnow0822/Hive-Mind/releases/download/v1.1.0/hived-v1.1.0-darwin-arm64.tar.gz",
        "e9df329978f6b758b56bc6f9c6106745748ff9ceadfac125cd75989721265fb1",
    ),
    "darwin-x86_64": (
        "https://github.com/up2itnow0822/Hive-Mind/releases/download/v1.1.0/hived-v1.1.0-darwin-x86_64.tar.gz",
        "954bb1fd6bbf822b39bb8afdfef2a3cbeb64b7288a8ef87a83c5352a22154b97",
    ),
    "linux-x86_64": (
        "https://github.com/up2itnow0822/Hive-Mind/releases/download/v1.1.0/hived-v1.1.0-linux-x86_64.tar.gz",
        "19d41a0034401253b0a5f81bb8a0109b01cae8fb23013c8c8b0b2d6582a8b37d",
    ),
}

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

def fetch_authentic_v110_binary(dest_bin_path):
    override = os.environ.get("HIVE_HISTORICAL_V110_BIN")
    if override and os.path.isfile(override):
        import shutil
        shutil.copy2(override, dest_bin_path)
        os.chmod(dest_bin_path, 0o755)
        return
    url, expected_sha = V110_ARCHIVES[target]
    cache_dir = os.path.join(tempfile.gettempdir(), "hive-mind-v110-cache")
    os.makedirs(cache_dir, exist_ok=True)
    cached_tar = os.path.join(cache_dir, f"hived-v1.1.0-{target}.tar.gz")
    if not os.path.isfile(cached_tar) or hashlib.sha256(open(cached_tar, "rb").read()).hexdigest() != expected_sha:
        req = urllib.request.Request(url, headers={"User-Agent": "hive-mind-test-install"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            blob = resp.read()
        actual_sha = hashlib.sha256(blob).hexdigest()
        assert actual_sha == expected_sha, f"v1.1.0 archive SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
        with open(cached_tar, "wb") as f:
            f.write(blob)
    with tarfile.open(cached_tar, "r:gz") as tf:
        member = tf.getmember("hived")
        with tf.extractfile(member) as src, open(dest_bin_path, "wb") as dst:
            dst.write(src.read())
    os.chmod(dest_bin_path, 0o755)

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

        # 4. Deceptive longer version binary -> MUST hard-fail & NOT install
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
            assert not os.path.exists(os.path.join(bd1, "hived"))
            print(f"[4/11 PASS] Deceptive longer version 'hived {semver}0' rejected fail-closed")
        finally:
            dec1_srv.shutdown()

        # 5. Deceptive regex-dot version binary -> MUST hard-fail & NOT install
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
            assert not os.path.exists(os.path.join(bd2, "hived"))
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

        # 7. Deceptive nested/malformed /health JSON -> MUST hard-fail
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

        # 11. GENUINE historical upgrade: download & SHA-256-verify AUTHENTIC v1.1.0 executable,
        # boot it to create a genuine v1.1.0 SQLite DB (pre-confirmed_bytes_sent / pre-outcome schema),
        # ingest memory + record legacy egress audit row, stop v1.1.0, upgrade via install.sh,
        # and verify schema migration + memory survival under the candidate binary!
        upg_port = free_port()
        b_upg, d_upg = os.path.join(td, "b_upg"), os.path.join(td, "d_upg")
        os.makedirs(b_upg, exist_ok=True)
        os.makedirs(d_upg, exist_ok=True)
        old_bin = os.path.join(b_upg, "hived")
        fetch_authentic_v110_binary(old_bin)
        old_ver_str = subprocess.check_output([old_bin, "--version"], text=True).strip()
        assert old_ver_str == "hived 1.1.0", f"expected authentic v1.1.0 binary, got '{old_ver_str}'"

        v110_proc = subprocess.Popen(
            [old_bin, "--node-id", "upgrade-node", "--host", "127.0.0.1", "--port", str(upg_port),
             "--db", os.path.join(d_upg, "upgrade-node.db"), "--federation-mode", "local-only"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            v110_ready = False
            for _ in range(60):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{upg_port}/health", timeout=1) as resp:
                        h = json.loads(resp.read().decode())
                        # Authentic v1.1.0 /health returned {"ok":true,"service":"hived"} (version field added in v1.1.1)
                        if h.get("ok") is True and h.get("service") == "hived":
                            v110_ready = True
                            break
                except Exception:
                    time.sleep(0.1)
            assert v110_ready, "authentic v1.1.0 hived failed to start and report healthy"

            # Ingest a permanent memory using authentic v1.1.0
            ingest_req = urllib.request.Request(
                f"http://127.0.0.1:{upg_port}/v1/ingest",
                data=json.dumps({"content": "AUTHENTIC_V110_UPGRADE_MARKER_9912", "tier": "perm", "importance": 10}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(ingest_req, timeout=3) as resp:
                assert resp.status == 200

            # Trigger blocked peer recall under v1.1.0 so v1.1.0 writes to its legacy egress_audit schema
            blk_req = urllib.request.Request(
                f"http://127.0.0.1:{upg_port}/v1/recall",
                data=json.dumps({"query_text": "legacy v1.1.0 blocked peer test", "include_peers": True}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(blk_req, timeout=3) as resp:
                assert resp.status == 200
        finally:
            v110_proc.terminate()
            v110_proc.wait(timeout=10)

        # Verify authentic v1.1.0 DB genuinely lacks v1.1.4 schema columns before upgrade!
        import sqlite3
        pre_conn = sqlite3.connect(os.path.join(d_upg, "upgrade-node.db"))
        pre_cols = {r[1] for r in pre_conn.execute("PRAGMA table_info(egress_audit)").fetchall()}
        pre_tables = {r[0] for r in pre_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        pre_conn.close()
        assert "outcome" not in pre_cols, f"v1.1.0 DB should not already have v1.1.4 outcome column: {pre_cols}"
        assert "egress_lifetime_stats" not in pre_tables, f"v1.1.0 DB should not already have egress_lifetime_stats: {pre_tables}"

        # Now run scripts/install.sh to upgrade authentic v1.1.0 -> candidate release on the exact same DB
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

        # Verify migrated SQLite DB serves live recall + migrated egress ledger cleanly!
        recall_req = urllib.request.Request(
            f"http://127.0.0.1:{upg_port}/v1/recall",
            data=json.dumps({"query_text": "AUTHENTIC_V110_UPGRADE_MARKER_9912", "top_k": 5, "include_peers": False}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(recall_req, timeout=3) as resp:
            rec = json.loads(resp.read().decode())
            assert any("AUTHENTIC_V110_UPGRADE_MARKER_9912" in w["content"] for w in rec["winners"]), rec
        with urllib.request.urlopen(f"http://127.0.0.1:{upg_port}/v1/audit/egress?limit=10", timeout=3) as resp:
            eg = json.loads(resp.read().decode())
            assert eg["durable_audit_store"] is True and eg["audit_degraded"] is False, eg
            assert isinstance(eg["confirmed_bytes_sent"], int), eg
            assert eg["lifetime"]["total_events"] >= 1 and eg["blocked_count"] >= 1, f"expected migrated v1.1.0 blocked audit row to survive upgrade, got {eg}"
            assert any(e.get("allowed") is False and e.get("outcome") == "blocked" for e in eg["entries"]), f"expected migrated v1.1.0 blocked row to carry outcome='blocked', got {eg['entries']}"
        post_conn = sqlite3.connect(os.path.join(d_upg, "upgrade-node.db"))
        post_cols = {r[1] for r in post_conn.execute("PRAGMA table_info(egress_audit)").fetchall()}
        post_stats_cols = {r[1] for r in post_conn.execute("PRAGMA table_info(egress_lifetime_stats)").fetchall()}
        post_conn.close()
        assert "outcome" in post_cols, f"upgraded DB missing migrated outcome column: {post_cols}"
        assert "confirmed_bytes_sent" in post_stats_cols, f"upgraded DB missing migrated confirmed_bytes_sent: {post_stats_cols}"
        print(f"[11/11 PASS] Authentic v1.1.0 executable -> {semver} upgrade migrated SQLite schema & preserved memories + legacy audit")

    finally:
        for pid in running_pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
        file_srv.shutdown()

print("ALL 11 INSTALLER MATRIX TESTS PASSED!")
PY
