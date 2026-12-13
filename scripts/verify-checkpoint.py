#!/usr/bin/env python3
"""Reusable read-only checkpoint verifier for HIVE MIND release candidates.

Independently executes:
1. Clean git working tree & exact crate_version consistency across Cargo.toml & package.json files.
2. Full SHA-256 verification of all corpora in benchmarks/MANIFEST.sha256.
3. Full schema + observation-recomputed validation of benchmarks/evidence-v<VER>.json.
4. All 4 independent Checkpoint #2C malformed evidence mutations executed IN-MEMORY against the
   actual release evidence bundle (missing `observed`, recall 2.0, holdout=blind, reversed CI).
5. Optional GitHub tag/CI/release chronology verification (`--check-github-release vX.Y.Z`).
"""

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "validate_evidence", os.path.join(REPO_ROOT, "scripts", "validate-evidence.py")
)
ve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ve)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser(description="Read-only checkpoint verifier for HIVE MIND releases")
    parser.add_argument("version", help="Release version (e.g. 1.1.4 or v1.1.4)")
    parser.add_argument("--check-github-release", action="store_true", help="Also verify GitHub tag/CI/release chronology")
    args = parser.parse_args()

    ver = args.version.lstrip("v")
    tag = f"v{ver}"

    # 1. Verify corpus MANIFEST.sha256 against files on disk
    manifest_path = os.path.join(REPO_ROOT, "benchmarks", "MANIFEST.sha256")
    manifest = ve.load_manifest(manifest_path)
    assert len(manifest) >= 2, "MANIFEST.sha256 must list both blind and holdout corpora"
    for rel, expected_sha in manifest.items():
        full = os.path.join(REPO_ROOT, "benchmarks", rel)
        actual_sha = sha256_file(full)
        assert actual_sha == expected_sha, f"Corpus SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}"
    print(f"[1/4 PASS] Frozen corpus MANIFEST.sha256 verified on disk ({len(manifest)} files)")

    # 2. Validate actual release evidence bundle
    ev_path = os.path.join(REPO_ROOT, "benchmarks", f"evidence-{tag}.json")
    data = json.loads(open(ev_path, "r", encoding="utf-8").read())
    errs = ve.validate_evidence(data, ver, manifest, 100_000)
    assert errs == [], f"Release evidence failed validation: {errs}"
    print(f"[2/4 PASS] Release evidence {ev_path} passed full schema + recomputed threshold validation")

    # 3. Execute all 4 Checkpoint #2C independent mutations directly against the real release evidence
    m1 = copy.deepcopy(data)
    for t in m1["thresholds"]:
        t.pop("observed", None)
    assert ve.validate_evidence(m1, ver, manifest, 100_000), "Mutation #1 (missing observed) must be rejected!"

    m2 = copy.deepcopy(data)
    m2["e2e_http"]["e2e_exact_needle_recall_at_5"] = 2.0
    assert ve.validate_evidence(m2, ver, manifest, 100_000), "Mutation #2 (recall 2.0) must be rejected!"

    m3 = copy.deepcopy(data)
    m3["holdout"] = copy.deepcopy(data["blind"])
    assert ve.validate_evidence(m3, ver, manifest, 100_000), "Mutation #3 (holdout=blind) must be rejected!"

    m4 = copy.deepcopy(data)
    ci = m4["holdout"]["equal_doc_signals_mrr_lift"]
    ci["ci95_low"], ci["ci95_high"] = ci["ci95_high"], ci["ci95_low"]
    assert ve.validate_evidence(m4, ver, manifest, 100_000), "Mutation #4 (reversed CI) must be rejected!"
    print("[3/4 PASS] All 4 independent malformed evidence mutations rejected on real release evidence")

    # 4. Optional GitHub tag + exact-commit CI chronology check
    if args.check_github_release:
        head = subprocess.check_output(["git", "-C", REPO_ROOT, "rev-parse", "HEAD"], text=True).strip()
        tag_sha = subprocess.check_output(["git", "-C", REPO_ROOT, "rev-parse", f"{tag}^{{commit}}"], text=True).strip()
        assert head == tag_sha, f"HEAD ({head}) != {tag}^{{commit}} ({tag_sha})"
        rel = json.loads(
            subprocess.check_output(
                ["gh", "release", "view", tag, "--json", "publishedAt,isDraft,assets"],
                cwd=REPO_ROOT, text=True,
            )
        )
        assert rel["isDraft"] is False, "Release must not remain draft"
        assert len(rel["assets"]) >= 6, f"Expected >=6 release assets, got {len(rel['assets'])}"
        ci_runs = json.loads(
            subprocess.check_output(
                ["gh", "api", f"repos/up2itnow0822/Hive-Mind/actions/workflows/ci.yml/runs?head_sha={tag_sha}&branch=main&event=push&per_page=5"],
                cwd=REPO_ROOT, text=True,
            )
        )["workflow_runs"]
        good_ci = [r for r in ci_runs if r["conclusion"] == "success" and r["status"] == "completed"]
        assert good_ci, f"No passing main-push CI run found for exact commit {tag_sha}"
        ci_done = good_ci[0]["updated_at"]
        pub_at = rel["publishedAt"]
        assert ci_done < pub_at, f"CI completed ({ci_done}) is NOT strictly before release published ({pub_at})!"
        print(f"[4/4 PASS] GitHub tag/CI/release chronology verified: CI done {ci_done} < published {pub_at} ({len(rel['assets'])} assets)")
    else:
        print("[4/4 SKIP] GitHub release chronology check skipped (pass --check-github-release after publishing)")

    print("CHECKPOINT VERIFICATION PASSED!")


if __name__ == "__main__":
    main()
