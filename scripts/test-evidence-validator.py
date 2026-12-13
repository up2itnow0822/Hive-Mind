#!/usr/bin/env python3
"""Positive + negative fixture tests for scripts/validate-evidence.py.

Proves that deliberately malformed, truncated, deceptive-summary, version-mismatched,
under-populated, or non-finite evidence artifacts are ALWAYS rejected fail-closed.
"""

import copy
import importlib.util
import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VALIDATOR_PATH = os.path.join(REPO_ROOT, "scripts", "validate-evidence.py")
spec = importlib.util.spec_from_file_location("validate_evidence", VALIDATOR_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def make_valid_fixture(manifest: dict, ver: str = "1.1.3") -> dict:
    arm = {"recall_at_1": 0.85, "recall_at_5": 0.95, "mrr_at_5": 0.88, "ndcg_at_5": 0.90}
    ci = {"mean": 0.065, "ci95_low": 0.031, "ci95_high": 0.102}

    def corpus(path_key):
        mkey = mod.normalize_manifest_key(path_key)
        return {
            "corpus_path": path_key,
            "corpus_sha256": manifest[mkey],
            "corpus_manifest_verified": True,
            "total_scenarios": 60,
            "bootstrap_resamples": 1000,
            "overall_flat_text_only": arm,
            "overall_hive_text_only": arm,
            "overall_flat_structured": arm,
            "overall_flat_equal_doc_signals": arm,
            "overall_hive_structured": arm,
            "text_only_mrr_lift": ci,
            "structured_mrr_lift": ci,
            "equal_doc_signals_mrr_lift": ci,
            "categories": [
                {"category": "multihop_causal", "scenarios": 10, "hive_structured": arm},
                {"category": "temporal_supersession", "scenarios": 10, "hive_structured": arm},
            ],
        }

    threshold_names = [
        "blind_corpus_sha256_manifest_verified",
        "blind_text_only_mrr_ci95_positive",
        "blind_structured_meta_mrr_ci95_positive",
        "blind_equal_doc_signals_mrr_ci95_positive",
        "blind_multihop_causal_recall_at_5",
        "holdout_corpus_sha256_manifest_verified",
        "holdout_text_only_mrr_ci95_positive",
        "holdout_structured_meta_mrr_ci95_positive",
        "holdout_equal_doc_signals_mrr_ci95_positive",
        "holdout_multihop_causal_recall_at_5",
        "scale_minimum_100k_enforced",
        "scale_100000_exact_needle_recall_at_5",
        "scale_100000_semantic_paraphrase_recall_at_5",
        "e2e_http_daemon_version_matches_release",
        "e2e_http_minimum_population",
        "e2e_http_100000_local_only_zero_egress",
        "e2e_http_100000_exact_needle_r5",
        "e2e_http_100000_semantic_paraphrase_r5",
        "e2e_http_100000_p95_latency_ms",
        "privacy_zero_controlled_leaks",
    ]
    return {
        "environment": {"crate_version": ver, "os": "macos", "arch": "aarch64", "logical_cpus": 18},
        "scale": [{
            "n": 100_000,
            "p50_ms": 2.5,
            "p95_ms": 4.2,
            "p99_ms": 5.1,
            "qps": 320.0,
            "exact_probe_count": 25,
            "semantic_probe_count": 50,
            "exact_id_needle_recall_at_5": 1.0,
            "semantic_paraphrase_recall_at_5": 0.88,
        }],
        "e2e_http": {
            "hived_version": ver,
            "persisted_engrams": 100_000,
            "startup_ms": 12000.0,
            "e2e_http_p50_ms": 2.7,
            "e2e_http_p95_ms": 3.1,
            "e2e_http_p99_ms": 3.4,
            "e2e_http_qps": 350.0,
            "exact_probe_count": 25,
            "semantic_probe_count": 50,
            "e2e_exact_needle_recall_at_5": 1.0,
            "e2e_semantic_paraphrase_recall_at_5": 0.86,
            "local_only_egress_bytes": 0,
        },
        "blind": corpus("benchmarks/corpus/blind_v1.1.1.json"),
        "holdout": corpus("benchmarks/corpus/holdout_v1.1.2.json"),
        "privacy": {"local_only_leaks": 0, "raw_pii_or_secret_leaks": 0, "egress_metadata_leaks": 0},
        "thresholds": [{"name": n, "passed": True, "observed": "ok", "threshold": "ok"} for n in threshold_names],
        "all_thresholds_passed": True,
    }


def main():
    manifest = mod.load_manifest(os.path.join(REPO_ROOT, "benchmarks", "MANIFEST.sha256"))
    base = make_valid_fixture(manifest, "1.1.3")

    # 1. Valid fixture MUST pass
    errs = mod.validate_evidence(base, "1.1.3", manifest, 100_000)
    assert errs == [], f"valid fixture failed: {errs}"
    print("[1/8 PASS] Valid complete evidence fixture accepted")

    # 2. Deceptive summary-only payload (`all_thresholds_passed=true` with missing sections) -> FAIL
    deceptive = {"environment": {"crate_version": "1.1.3"}, "all_thresholds_passed": True}
    assert mod.validate_evidence(deceptive, "1.1.3", manifest, 100_000), "deceptive summary must fail"
    print("[2/8 PASS] Deceptive summary-only JSON rejected")

    # 3. Missing multihop_causal category -> FAIL
    no_mh = copy.deepcopy(base)
    no_mh["holdout"]["categories"] = [c for c in no_mh["holdout"]["categories"] if c["category"] != "multihop_causal"]
    errs = mod.validate_evidence(no_mh, "1.1.3", manifest, 100_000)
    assert any("multihop_causal" in e for e in errs), errs
    print("[3/8 PASS] Missing multihop_causal category rejected")

    # 4. Unknown daemon version in e2e_http -> FAIL
    bad_ver = copy.deepcopy(base)
    bad_ver["e2e_http"]["hived_version"] = "unknown"
    errs = mod.validate_evidence(bad_ver, "1.1.3", manifest, 100_000)
    assert any("hived_version" in e for e in errs), errs
    print("[4/8 PASS] Unknown/mismatched e2e_http.hived_version rejected")

    # 5. Under-populated 10k E2E run masquerading as 100k release evidence -> FAIL
    small_e2e = copy.deepcopy(base)
    small_e2e["e2e_http"]["persisted_engrams"] = 10_000
    errs = mod.validate_evidence(small_e2e, "1.1.3", manifest, 100_000)
    assert any("persisted_engrams" in e for e in errs), errs
    print("[5/8 PASS] Under-populated 10k E2E evidence rejected for 100k release gate")

    # 6. Contradictory threshold entry (`passed=False` while `all_thresholds_passed=True`) -> FAIL
    bad_t = copy.deepcopy(base)
    bad_t["thresholds"][0]["passed"] = False
    errs = mod.validate_evidence(bad_t, "1.1.3", manifest, 100_000)
    assert any("failed" in e for e in errs), errs
    print("[6/8 PASS] Failing individual threshold with all_thresholds_passed=true rejected")

    # 7. Non-finite NaN metric -> FAIL
    nan_fix = copy.deepcopy(base)
    nan_fix["e2e_http"]["e2e_http_p95_ms"] = float("nan")
    errs = mod.validate_evidence(nan_fix, "1.1.3", manifest, 100_000)
    assert any("finite" in e for e in errs), errs
    print("[7/8 PASS] Non-finite NaN metric rejected")

    # 8. Tampered corpus SHA-256 -> FAIL
    bad_sha = copy.deepcopy(base)
    bad_sha["holdout"]["corpus_sha256"] = "0" * 64
    errs = mod.validate_evidence(bad_sha, "1.1.3", manifest, 100_000)
    assert any("MANIFEST.sha256" in e for e in errs), errs
    print("[8/8 PASS] Tampered corpus SHA-256 mismatch rejected")

    print("ALL 8 EVIDENCE VALIDATOR FIXTURE TESTS PASSED!")


if __name__ == "__main__":
    main()
