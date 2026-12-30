#!/usr/bin/env python3
"""Reusable read-only checkpoint verifier for HIVE MIND release candidates & published releases.

Independently executes:
1. Full SHA-256 verification of all corpora in benchmarks/MANIFEST.sha256 + on-disk corpus parsing.
2. Defined schema, retrieval-invariant, serial-timing polytope, and canonical-threshold validation of
   benchmarks/evidence-v<VER>.json.
3. All 170 shared malformed evidence mutations (CP2C–CP3D + deep v1.2.5 commercial semantic, domain, date,
   interleaved-ownership, ROI finiteness/pricing/sample-size/baseline & malformed-type mutations) plus 127 generated boundary/invariant/type-safety
   property checks executed IN-MEMORY directly against the REAL release evidence bundle.
4. Machine-verified verbatim reconciliation of README.md headline metrics against
   benchmarks/evidence-v<VER>.json.
5. Optional GitHub release verification (`--check-github-release`):
   - Exact tag -> commit equality & exact .github/workflows/ci.yml main-push CI chronology
     (CI completed strictly BEFORE release publishedAt).
   - Exact 6 required release asset filenames (no missing, no extra).
   - Downloads ALL 6 published release assets via `gh release download` into a temp directory,
     verifies `SHA256SUMS.txt` byte-for-byte on EVERY downloaded asset, verifies Mach-O/ELF
     platform binary headers across all 3 platforms, and executes the downloaded host-native
     `hived` binary (`--version`, live `/health`, live `local_only` `/v1/federation/consent`).
"""

import argparse
import hashlib
import http.client
import importlib.util
import json
import os
import platform
import socket
import subprocess
import tarfile
import tempfile
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(REPO_ROOT, rel_path))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


ve = load_module("validate_evidence", "scripts/validate-evidence.py")
tv = load_module("test_evidence_validator", "scripts/test-evidence-validator.py")
rr = load_module("check_readme_reconciliation", "scripts/check-readme-reconciliation.py")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def host_target() -> str:
    os_name = platform.system().lower()
    mach = platform.machine().lower()
    if os_name == "darwin" and mach in ("arm64", "aarch64"):
        return "darwin-arm64"
    if os_name == "darwin" and mach == "x86_64":
        return "darwin-x86_64"
    if os_name == "linux" and mach in ("x86_64", "amd64"):
        return "linux-x86_64"
    raise RuntimeError(f"Unsupported host platform: {os_name}-{mach}")


def _verify_asset_checksums(td: str, tag: str, expected_assets: set[str]) -> None:
    present = {f for f in os.listdir(td) if os.path.isfile(os.path.join(td, f)) and f in expected_assets}
    assert present == expected_assets, (
        f"Release directory asset mismatch: expected {sorted(expected_assets)}, got {sorted(present)}"
    )
    parsed_sums = {}
    with open(os.path.join(td, "SHA256SUMS.txt"), "r", encoding="utf-8") as f:
        for line in f:
            parts = line.strip().split()
            if len(parts) >= 2:
                parsed_sums[parts[1].lstrip("*")] = parts[0]
    expected_hashed = expected_assets - {"SHA256SUMS.txt"}
    assert set(parsed_sums.keys()) == expected_hashed, (
        f"SHA256SUMS.txt file list mismatch: {sorted(parsed_sums.keys())} != {sorted(expected_hashed)}"
    )
    for fname, exp_sha in sorted(parsed_sums.items()):
        got_sha = sha256_file(os.path.join(td, fname))
        assert got_sha == exp_sha, f"Asset '{fname}' SHA-256 mismatch: {got_sha} != {exp_sha}"
    assert sha256_file(os.path.join(td, "install.sh")) == sha256_file(os.path.join(REPO_ROOT, "scripts", "install.sh"))
    assert sha256_file(os.path.join(td, f"evidence-{tag}.json")) == sha256_file(
        os.path.join(REPO_ROOT, "benchmarks", f"evidence-{tag}.json")
    )


def _extract_and_check_platform_binaries(td: str, tag: str, work_dir: str, ht: str) -> str:
    expected_magic = {
        "darwin-arm64": ("Mach-O", "arm64"),
        "darwin-x86_64": ("Mach-O", "x86_64"),
        "linux-x86_64": ("ELF", "x86-64"),
    }
    host_bin_path = None
    for plat, (fmt_tok, arch_tok) in expected_magic.items():
        ext_dir = os.path.join(work_dir, f"extract-{plat}")
        os.makedirs(ext_dir)
        with tarfile.open(os.path.join(td, f"hived-{tag}-{plat}.tar.gz"), "r:gz") as tf:
            member = tf.getmember("hived")
            with tf.extractfile(member) as src, open(os.path.join(ext_dir, "hived"), "wb") as dst:
                dst.write(src.read())
        bpath = os.path.join(ext_dir, "hived")
        os.chmod(bpath, 0o700)
        f_out = subprocess.check_output(["file", bpath], text=True).strip()
        assert fmt_tok in f_out and arch_tok in f_out, f"Unexpected binary format for {plat}: {f_out}"
        if plat == ht:
            host_bin_path = bpath
    assert host_bin_path is not None
    return host_bin_path


def _http_get_json(port: int, path: str, timeout: float) -> dict:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return json.loads(resp.read().decode())
    finally:
        conn.close()


def _smoke_test_hived_binary(host_bin_path: str, work_dir: str, ver: str) -> None:
    ver_str = subprocess.check_output([host_bin_path, "--version"], text=True).strip()
    assert ver_str == f"hived {ver}", f"Downloaded binary reported '{ver_str}', expected 'hived {ver}'"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        [
            host_bin_path,
            "--node-id",
            "published-smoke",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--db",
            os.path.join(work_dir, "smoke.db"),
            "--federation-mode",
            "local-only",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        ready = False
        for _ in range(60):
            try:
                h = _http_get_json(port, "/health", 1.0)
                if h.get("ok") is True and h.get("service") == "hived" and h.get("version") == ver:
                    ready = True
                    break
            except Exception:
                time.sleep(0.1)
        assert ready, f"Published hived {ver} failed health check"
        c = _http_get_json(port, "/v1/federation/consent", 2.0)
        assert c["mode"] == "local_only" and c["allow_peer_recall"] is False, c
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def verify_release_directory(td: str, tag: str, ver: str, ci_done: str = "offline", pub_at: str = "offline"):
    expected_assets = {
        f"hived-{tag}-darwin-arm64.tar.gz",
        f"hived-{tag}-darwin-x86_64.tar.gz",
        f"hived-{tag}-linux-x86_64.tar.gz",
        "install.sh",
        f"evidence-{tag}.json",
        "SHA256SUMS.txt",
    }
    _verify_asset_checksums(td, tag, expected_assets)
    ht = host_target()
    with tempfile.TemporaryDirectory(prefix=f"hive-verify-bin-{tag}-") as work_dir:
        host_bin_path = _extract_and_check_platform_binaries(td, tag, work_dir, ht)
        _smoke_test_hived_binary(host_bin_path, work_dir, ver)
    print(
        f"[5/5 PASS] Release {tag} assets verified end-to-end (ci={ci_done}, pub={pub_at}): "
        f"exact 6 assets SHA-256 verified, 3 platform binaries verified, host binary ({ht}) executed live!"
    )


def verify_downloaded_release(tag: str, ver: str):
    expected_assets = {
        f"hived-{tag}-darwin-arm64.tar.gz",
        f"hived-{tag}-darwin-x86_64.tar.gz",
        f"hived-{tag}-linux-x86_64.tar.gz",
        "install.sh",
        f"evidence-{tag}.json",
        "SHA256SUMS.txt",
    }
    rel = json.loads(
        subprocess.check_output(
            ["gh", "release", "view", tag, "--json", "publishedAt,isDraft,isPrerelease,assets"],
            cwd=REPO_ROOT,
            text=True,
        )
    )
    assert rel["isDraft"] is False, "Release must not remain draft"
    assert rel["isPrerelease"] is False, "Release must not be prerelease"
    actual_assets = {a["name"] for a in rel["assets"]}
    assert actual_assets == expected_assets, (
        f"Release asset set mismatch: expected {sorted(expected_assets)}, got {sorted(actual_assets)}"
    )

    head = subprocess.check_output(["git", "-C", REPO_ROOT, "rev-parse", "HEAD"], text=True).strip()
    tag_sha = subprocess.check_output(["git", "-C", REPO_ROOT, "rev-parse", f"{tag}^{{commit}}"], text=True).strip()
    assert head == tag_sha, f"HEAD ({head}) != {tag}^{{commit}} ({tag_sha})"

    ci_runs = json.loads(
        subprocess.check_output(
            [
                "gh",
                "api",
                f"repos/up2itnow0822/Hive-Mind/actions/workflows/ci.yml/runs?head_sha={tag_sha}&branch=main&event=push&per_page=5",
            ],
            cwd=REPO_ROOT,
            text=True,
        )
    )["workflow_runs"]
    good_ci = [r for r in ci_runs if r["conclusion"] == "success" and r["status"] == "completed"]
    assert good_ci, f"No passing main-push CI run found for exact commit {tag_sha}"
    ci_done = good_ci[0]["updated_at"]
    pub_at = rel["publishedAt"]
    assert ci_done < pub_at, f"CI completed ({ci_done}) is NOT strictly before release published ({pub_at})!"

    with tempfile.TemporaryDirectory(prefix=f"hive-verify-rel-{tag}-") as td:
        subprocess.check_call(
            ["gh", "release", "download", tag, "--dir", td, "--repo", "up2itnow0822/Hive-Mind"],
            cwd=REPO_ROOT,
            stdout=subprocess.DEVNULL,
        )
        verify_release_directory(td, tag, ver, ci_done=ci_done, pub_at=pub_at)


def main():
    parser = argparse.ArgumentParser(description="Read-only checkpoint verifier for HIVE MIND releases")
    parser.add_argument("version", help="Release version (e.g. 1.1.7 or v1.1.7)")
    parser.add_argument("--check-github-release", action="store_true", help="Also verify & download published GitHub release assets")
    parser.add_argument("--offline-release-dir", default=None, help="Verify offline captured release directory (SHA256SUMS + 6 assets + binaries)")
    args = parser.parse_args()

    ver = args.version.lstrip("v")
    tag = f"v{ver}"

    benchmarks_dir = os.path.join(REPO_ROOT, "benchmarks")
    manifest_path = os.path.join(benchmarks_dir, "MANIFEST.sha256")
    manifest = ve.load_manifest(manifest_path)
    assert len(manifest) >= 2, "MANIFEST.sha256 must list both blind and holdout corpora"
    corpus_specs = ve.load_corpus_specs(benchmarks_dir, manifest)
    assert len(corpus_specs) >= 2, "Both blind and holdout corpus files must exist and verify on disk"
    print(f"[1/5 PASS] Frozen corpus MANIFEST.sha256 & ground-truth schemas verified on disk ({len(corpus_specs)} corpora)")

    ev_path = os.path.join(benchmarks_dir, f"evidence-{tag}.json")
    data = json.loads(open(ev_path, "r", encoding="utf-8").read())
    errs = ve.validate_evidence(data, ver, manifest, 100_000, corpus_specs=corpus_specs, expected_queries=200)
    assert errs == [], f"Release evidence failed validation: {errs}"
    print(f"[2/5 PASS] Release evidence {ev_path} passed defined schema, retrieval-invariant, serial-timing & canonical-threshold validation ({len(data['thresholds'])}/{len(data['thresholds'])})")

    mut_results = tv.run_all_adversarial_mutations(data, ver, manifest, corpus_specs)
    for name, m_errs in mut_results:
        assert len(m_errs) > 0, f"Adversarial mutation '{name}' on REAL release evidence WAS NOT REJECTED!"
    prop_count = tv.run_invariant_property_tests(data, ver, manifest, corpus_specs)
    print(
        f"[3/5 PASS] Real release evidence rejected {len(mut_results)}/{len(mut_results)} regression mutations "
        f"and passed {prop_count}/{prop_count} generated boundary & invariant property checks"
    )

    readme_path = os.path.join(REPO_ROOT, "README.md")
    readme_text = open(readme_path, "r", encoding="utf-8").read()
    readme_checks = rr.build_expected_snippets(data)
    readme_mismatches = [(lbl, snip) for (lbl, snip) in readme_checks if snip not in readme_text]
    assert not readme_mismatches, (
        f"README.md reconciliation failed ({len(readme_mismatches)}/{len(readme_checks)} mismatches): "
        + "; ".join(f"[{lbl}] expected {snip!r}" for lbl, snip in readme_mismatches)
    )
    print(f"[4/5 PASS] README.md reconciled verbatim against {os.path.basename(ev_path)} ({len(readme_checks)}/{len(readme_checks)} metrics matched)")

    if args.check_github_release:
        verify_downloaded_release(tag, ver)
    elif args.offline_release_dir:
        verify_release_directory(args.offline_release_dir, tag, ver)
    else:
        print("[5/5 SKIP] GitHub release download/chronology check skipped (pass --check-github-release or --offline-release-dir)")

    print("CHECKPOINT VERIFICATION PASSED!")


if __name__ == "__main__":
    main()
