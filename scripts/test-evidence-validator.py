#!/usr/bin/env python3
"""Fixture suite for scripts/validate-evidence.py: 1 valid + 13 malformed fixtures (14 checks total).

Proves that ALL four independent Checkpoint #2C mutations (missing `observed`, recall 2.0,
holdout replaced with blind, reversed CI bounds) plus schema/version/threshold/NaN/hash/lift-tampering
are ALWAYS rejected fail-closed.
"""

import copy
import importlib.util
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VALIDATOR_PATH = os.path.join(REPO_ROOT, "scripts", "validate-evidence.py")
spec = importlib.util.spec_from_file_location("validate_evidence", VALIDATOR_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def make_valid_fixture(manifest: dict, ver: str = "1.1.4") -> dict:
    flat_txt = {"recall_at_1": 0.35, "recall_at_5": 0.60, "mrr_at_5": 0.450, "ndcg_at_5": 0.480}
    hive_txt = {"recall_at_1": 0.78, "recall_at_5": 0.98, "mrr_at_5": 0.840, "ndcg_at_5": 0.860}
    flat_str = {"recall_at_1": 0.72, "recall_at_5": 0.85, "mrr_at_5": 0.770, "ndcg_at_5": 0.790}
    flat_eq = {"recall_at_1": 0.80, "recall_at_5": 0.85, "mrr_at_5": 0.820, "ndcg_at_5": 0.835}
    hive_str = {"recall_at_1": 0.833, "recall_at_5": 1.00, "mrr_at_5": 0.885, "ndcg_at_5": 0.905}

    def corpus(path_key, n_scen):
        mkey = mod.normalize_manifest_key(path_key)
        return {
            "corpus_path": path_key,
            "corpus_sha256": manifest[mkey],
            "corpus_manifest_verified": True,
            "total_scenarios": n_scen,
            "bootstrap_resamples": 1000,
            "overall_flat_text_only": copy.deepcopy(flat_txt),
            "overall_hive_text_only": copy.deepcopy(hive_txt),
            "overall_flat_structured": copy.deepcopy(flat_str),
            "overall_flat_equal_doc_signals": copy.deepcopy(flat_eq),
            "overall_hive_structured": copy.deepcopy(hive_str),
            "text_only_mrr_lift": {"mean": 0.390, "ci95_low": 0.300, "ci95_high": 0.480},
            "text_only_r1_lift": {"mean": 0.430, "ci95_low": 0.320, "ci95_high": 0.540},
            "structured_mrr_lift": {"mean": 0.115, "ci95_low": 0.065, "ci95_high": 0.165},
            "structured_r1_lift": {"mean": 0.113, "ci95_low": 0.040, "ci95_high": 0.180},
            "equal_doc_signals_mrr_lift": {"mean": 0.065, "ci95_low": 0.031, "ci95_high": 0.102},
            "equal_doc_signals_r1_lift": {"mean": 0.033, "ci95_low": 0.0, "ci95_high": 0.083},
            "hive_metadata_ablation_mrr_delta": {"mean": 0.045, "ci95_low": 0.010, "ci95_high": 0.080},
            "categories": [
                {
                    "category": "multihop_causal",
                    "scenarios": 10,
                    "flat_text_only": copy.deepcopy(flat_txt),
                    "hive_text_only": copy.deepcopy(hive_txt),
                    "flat_structured": copy.deepcopy(flat_str),
                    "flat_equal_doc_signals": copy.deepcopy(flat_eq),
                    "hive_structured": copy.deepcopy(hive_str),
                },
                {
                    "category": "temporal_supersession",
                    "scenarios": 10,
                    "flat_text_only": copy.deepcopy(flat_txt),
                    "hive_text_only": copy.deepcopy(hive_txt),
                    "flat_structured": copy.deepcopy(flat_str),
                    "flat_equal_doc_signals": copy.deepcopy(flat_eq),
                    "hive_structured": copy.deepcopy(hive_str),
                },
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
        "blind": corpus("benchmarks/corpus/blind_v1.1.1.json", 120),
        "holdout": corpus("benchmarks/corpus/holdout_v1.1.2.json", 60),
        "privacy": {"local_only_leaks": 0, "raw_pii_or_secret_leaks": 0, "egress_metadata_leaks": 0},
        "thresholds": [{"name": n, "passed": True, "observed": "ok", "threshold": "ok"} for n in threshold_names],
        "all_thresholds_passed": True,
    }


def main():
    manifest = mod.load_manifest(os.path.join(REPO_ROOT, "benchmarks", "MANIFEST.sha256"))
    base = make_valid_fixture(manifest, "1.1.4")

    # 1. Valid fixture MUST pass
    errs = mod.validate_evidence(base, "1.1.4", manifest, 100_000)
    assert errs == [], f"valid fixture failed: {errs}"
    print("[1/14 PASS] Valid complete evidence fixture accepted")

    # 2. Deceptive summary-only payload -> FAIL
    deceptive = {"environment": {"crate_version": "1.1.4"}, "all_thresholds_passed": True}
    assert mod.validate_evidence(deceptive, "1.1.4", manifest, 100_000)
    print("[2/14 PASS] Malformed #1: Deceptive summary-only JSON rejected")

    # 3. Missing multihop_causal category -> FAIL
    no_mh = copy.deepcopy(base)
    no_mh["holdout"]["categories"] = [c for c in no_mh["holdout"]["categories"] if c["category"] != "multihop_causal"]
    errs = mod.validate_evidence(no_mh, "1.1.4", manifest, 100_000)
    assert any("multihop_causal" in e for e in errs), errs
    print("[3/14 PASS] Malformed #2: Missing multihop_causal category rejected")

    # 4. Unknown daemon version in e2e_http -> FAIL
    bad_ver = copy.deepcopy(base)
    bad_ver["e2e_http"]["hived_version"] = "unknown"
    errs = mod.validate_evidence(bad_ver, "1.1.4", manifest, 100_000)
    assert any("hived_version" in e for e in errs), errs
    print("[4/14 PASS] Malformed #3: Unknown/mismatched e2e_http.hived_version rejected")

    # 5. Under-populated 10k E2E run -> FAIL
    small_e2e = copy.deepcopy(base)
    small_e2e["e2e_http"]["persisted_engrams"] = 10_000
    errs = mod.validate_evidence(small_e2e, "1.1.4", manifest, 100_000)
    assert any("persisted_engrams" in e for e in errs), errs
    print("[5/14 PASS] Malformed #4: Under-populated 10k E2E evidence rejected for 100k gate")

    # 6. Contradictory threshold entry (`passed=False` while `all_thresholds_passed=True`) -> FAIL
    bad_t = copy.deepcopy(base)
    bad_t["thresholds"][0]["passed"] = False
    errs = mod.validate_evidence(bad_t, "1.1.4", manifest, 100_000)
    assert any("failed" in e for e in errs), errs
    print("[6/14 PASS] Malformed #5: Failing individual threshold rejected")

    # 7. Non-finite NaN metric -> FAIL
    nan_fix = copy.deepcopy(base)
    nan_fix["e2e_http"]["e2e_http_p95_ms"] = float("nan")
    errs = mod.validate_evidence(nan_fix, "1.1.4", manifest, 100_000)
    assert any("finite" in e for e in errs), errs
    print("[7/14 PASS] Malformed #6: Non-finite NaN metric rejected")

    # 8. Tampered corpus SHA-256 -> FAIL
    bad_sha = copy.deepcopy(base)
    bad_sha["holdout"]["corpus_sha256"] = "0" * 64
    errs = mod.validate_evidence(bad_sha, "1.1.4", manifest, 100_000)
    assert any("MANIFEST.sha256" in e for e in errs), errs
    print("[8/14 PASS] Malformed #7: Tampered corpus SHA-256 mismatch rejected")

    # 9. Checkpoint #2C Mutation #1: Remove every threshold's `observed` value -> FAIL
    no_obs = copy.deepcopy(base)
    for t in no_obs["thresholds"]:
        del t["observed"]
    errs = mod.validate_evidence(no_obs, "1.1.4", manifest, 100_000)
    assert any("observed" in e for e in errs), errs
    print("[9/14 PASS] Malformed #8: Thresholds missing 'observed' value rejected")

    # 10. Checkpoint #2C Mutation #2: Set exact-ID recall to 2.0 (200%) -> FAIL
    bad_rec = copy.deepcopy(base)
    bad_rec["scale"][0]["exact_id_needle_recall_at_5"] = 2.0
    bad_rec["e2e_http"]["e2e_exact_needle_recall_at_5"] = 2.0
    errs = mod.validate_evidence(bad_rec, "1.1.4", manifest, 100_000)
    assert any("[0, 1]" in e for e in errs), errs
    print("[10/14 PASS] Malformed #9: Out-of-bounds recall 2.0 (200%) rejected")

    # 11. Checkpoint #2C Mutation #3: Replace holdout results with blind results -> FAIL
    dup_holdout = copy.deepcopy(base)
    dup_holdout["holdout"] = copy.deepcopy(base["blind"])
    errs = mod.validate_evidence(dup_holdout, "1.1.4", manifest, 100_000)
    assert any("role mismatch" in e or "distinct" in e for e in errs), errs
    print("[11/14 PASS] Malformed #10: Holdout replaced with blind corpus rejected")

    # 12. Checkpoint #2C Mutation #4: Reverse confidence interval bounds -> FAIL
    rev_ci = copy.deepcopy(base)
    rev_ci["holdout"]["equal_doc_signals_mrr_lift"] = {"mean": 0.065, "ci95_low": 0.102, "ci95_high": 0.031}
    errs = mod.validate_evidence(rev_ci, "1.1.4", manifest, 100_000)
    assert any("reversed CI bounds" in e for e in errs), errs
    print("[12/14 PASS] Malformed #11: Reversed CI bounds (ci95_low > ci95_high) rejected")

    # 13. Substituted dummy threshold replacing an expected e2e threshold -> FAIL
    sub_thr = copy.deepcopy(base)
    sub_thr["thresholds"][-2]["name"] = "dummy_fabricated_threshold"
    errs = mod.validate_evidence(sub_thr, "1.1.4", manifest, 100_000)
    assert any("Missing mandatory" in e or "Unexpected" in e for e in errs), errs
    print("[13/14 PASS] Malformed #12: Substituted/unverified threshold entry rejected")

    # 14. Fabricated lift mean disagreeing with overall arm metrics -> FAIL
    bad_lift = copy.deepcopy(base)
    bad_lift["holdout"]["equal_doc_signals_mrr_lift"] = {"mean": 0.250, "ci95_low": 0.200, "ci95_high": 0.300}
    errs = mod.validate_evidence(bad_lift, "1.1.4", manifest, 100_000)
    assert any("disagrees with" in e for e in errs), errs
    print("[14/14 PASS] Malformed #13: Fabricated lift mean contradicting arm metrics rejected")

    print("ALL 14 EVIDENCE VALIDATOR FIXTURE CHECKS PASSED (1 valid + 13 malformed)!")


if __name__ == "__main__":
    main()
