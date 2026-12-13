#!/usr/bin/env python3
"""Comprehensive regression fixture suite for scripts/validate-evidence.py.

Tests 1 valid mathematically self-consistent evidence fixture + 29 malformed fixtures (30 checks total),
permanently locking in:
- All 13 prior fixtures (summary-only, missing multihop, unknown version, under-populated E2E,
  failing threshold, NaN, tampered SHA-256, missing observed, recall=2.0, holdout=blind,
  reversed CI, substituted threshold, fabricated lift mean).
- All 14 Checkpoint #2D independent adversarial mutations (single-category blind, removed category
  arm, category scenarios=99999, duplicate category, R@1=0.90/MRR@5=0.0, false observed/threshold
  strings while passed=true, deleted privacy exposure counts, scale queries=0 / probes=-1,
  E2E 1 query & 1T QPS, E2E semantic recall 85.1% over 50 probes, blind total_scenarios=99999,
  removed hive_metadata_ablation_mrr_delta, scale stripped to 100k only, privacy leaks=1).
- Additional contract boundary checks (overall-vs-category weighted aggregate mismatch, boolean
  substituted for integer 0, missing byzantine_fl/immune_audit sections).
"""

import copy
import importlib.util
import math
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VALIDATOR_PATH = os.path.join(REPO_ROOT, "scripts", "validate-evidence.py")
spec = importlib.util.spec_from_file_location("validate_evidence", VALIDATOR_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def make_arm(r1_hits: int, r2_hits: int, total: int) -> dict:
    """Construct a mathematically valid single-target retrieval arm over `total` scenarios."""
    r1 = r1_hits / total
    r5 = (r1_hits + r2_hits) / total
    mrr = (r1_hits * 1.0 + r2_hits * 0.5) / total
    ndcg = (r1_hits * 1.0 + r2_hits * (1.0 / math.log2(3.0))) / total
    return {"recall_at_1": r1, "recall_at_5": r5, "mrr_at_5": mrr, "ndcg_at_5": ndcg}


def make_valid_fixture(manifest: dict, corpus_specs: dict, ver: str = "1.1.5") -> dict:
    def build_corpus(path_key: str):
        mkey = mod.normalize_manifest_key(path_key)
        cs = corpus_specs[mkey]
        cat_counts = cs["category_counts"]
        total_s = cs["total_scenarios"]
        cats = []
        for cname, n_s in cat_counts.items():
            # Every arm is exact over n_s scenarios with uniform rates so weighted average is exact too
            f_txt = make_arm(n_s * 3 // 10, n_s * 3 // 10, n_s)
            h_txt = make_arm(n_s * 7 // 10, n_s * 2 // 10, n_s)
            f_str = make_arm(n_s * 7 // 10, n_s * 1 // 10, n_s)
            f_eq = make_arm(n_s * 8 // 10, n_s * 1 // 10, n_s)
            h_str = make_arm(n_s * 9 // 10, n_s * 1 // 10, n_s)
            cats.append({
                "category": cname,
                "scenarios": n_s,
                "flat_text_only": f_txt,
                "hive_text_only": h_txt,
                "flat_structured": f_str,
                "flat_equal_doc_signals": f_eq,
                "hive_structured": h_str,
            })

        def weighted(arm_short: str):
            out = {}
            for m in ("recall_at_1", "recall_at_5", "mrr_at_5", "ndcg_at_5"):
                out[m] = sum(c[arm_short][m] * c["scenarios"] for c in cats) / float(total_s)
            return out

        ov_ft = weighted("flat_text_only")
        ov_ht = weighted("hive_text_only")
        ov_fs = weighted("flat_structured")
        ov_fe = weighted("flat_equal_doc_signals")
        ov_hs = weighted("hive_structured")

        def ci(mean_v: float):
            lo = max(-1.0, mean_v - 0.02)
            hi = min(1.0, mean_v + 0.02)
            return {"mean": mean_v, "ci95_low": lo, "ci95_high": hi}

        return {
            "corpus_path": path_key,
            "corpus_sha256": manifest[mkey],
            "corpus_manifest_verified": True,
            "total_scenarios": total_s,
            "bootstrap_resamples": 1000,
            "overall_flat_text_only": ov_ft,
            "overall_hive_text_only": ov_ht,
            "overall_flat_structured": ov_fs,
            "overall_flat_equal_doc_signals": ov_fe,
            "overall_hive_structured": ov_hs,
            "text_only_mrr_lift": ci(ov_ht["mrr_at_5"] - ov_ft["mrr_at_5"]),
            "text_only_r1_lift": ci(ov_ht["recall_at_1"] - ov_ft["recall_at_1"]),
            "structured_mrr_lift": ci(ov_hs["mrr_at_5"] - ov_fs["mrr_at_5"]),
            "structured_r1_lift": ci(ov_hs["recall_at_1"] - ov_fs["recall_at_1"]),
            "equal_doc_signals_mrr_lift": ci(ov_hs["mrr_at_5"] - ov_fe["mrr_at_5"]),
            "equal_doc_signals_r1_lift": ci(ov_hs["recall_at_1"] - ov_fe["recall_at_1"]),
            "hive_metadata_ablation_mrr_delta": ci(ov_hs["mrr_at_5"] - ov_ht["mrr_at_5"]),
            "categories": cats,
        }

    blind = build_corpus("benchmarks/corpus/blind_v1.1.1.json")
    holdout = build_corpus("benchmarks/corpus/holdout_v1.1.2.json")

    def corpus_thresholds(prefix: str, c: dict):
        mh = next(x for x in c["categories"] if x["category"] == "multihop_causal")
        t = c["text_only_mrr_lift"]
        s = c["structured_mrr_lift"]
        e = c["equal_doc_signals_mrr_lift"]
        return [
            {"name": f"{prefix}_corpus_sha256_manifest_verified", "passed": True, "observed": f"verified=true, finite=true, cats={len(c['categories'])}", "threshold": "true & finite & non-empty"},
            {"name": f"{prefix}_text_only_mrr_ci95_positive", "passed": True, "observed": f"{t['mean']:+.4f} [{t['ci95_low']:+.4f}, {t['ci95_high']:+.4f}]", "threshold": "ci95_low > 0.0"},
            {"name": f"{prefix}_structured_meta_mrr_ci95_positive", "passed": True, "observed": f"{s['mean']:+.4f} [{s['ci95_low']:+.4f}, {s['ci95_high']:+.4f}]", "threshold": "ci95_low > 0.0"},
            {"name": f"{prefix}_equal_doc_signals_mrr_ci95_positive", "passed": True, "observed": f"{e['mean']:+.4f} [{e['ci95_low']:+.4f}, {e['ci95_high']:+.4f}]", "threshold": "ci95_low > 0.0"},
            {"name": f"{prefix}_multihop_causal_recall_at_5", "passed": True, "observed": f"{mh['hive_structured']['recall_at_5']*100.0:.1f}%", "threshold": ">= 70.0%"},
        ]

    scale = [
        {"n": 1_000, "index_strategy": "exact_f32", "measured_queries": 200, "p50_ms": 1.4, "p95_ms": 1.6, "p99_ms": 1.8, "max_ms": 2.4, "qps": 700.0, "ingest_rate_per_sec": 5000.0, "exact_probe_count": 25, "semantic_probe_count": 50, "exact_id_needle_recall_at_5": 1.0, "semantic_paraphrase_recall_at_5": 1.0, "reconfigs": 0},
        {"n": 10_000, "index_strategy": "quantized_int8", "measured_queries": 200, "p50_ms": 1.9, "p95_ms": 2.1, "p99_ms": 2.3, "max_ms": 2.8, "qps": 520.0, "ingest_rate_per_sec": 4500.0, "exact_probe_count": 25, "semantic_probe_count": 50, "exact_id_needle_recall_at_5": 1.0, "semantic_paraphrase_recall_at_5": 1.0, "reconfigs": 1},
        {"n": 50_000, "index_strategy": "hnsw_ann", "measured_queries": 200, "p50_ms": 2.5, "p95_ms": 3.1, "p99_ms": 3.8, "max_ms": 4.2, "qps": 380.0, "ingest_rate_per_sec": 4000.0, "exact_probe_count": 25, "semantic_probe_count": 50, "exact_id_needle_recall_at_5": 1.0, "semantic_paraphrase_recall_at_5": 0.92, "reconfigs": 1},
        {"n": 100_000, "index_strategy": "hnsw_ann", "measured_queries": 200, "p50_ms": 2.9, "p95_ms": 3.3, "p99_ms": 4.2, "max_ms": 4.8, "qps": 330.0, "ingest_rate_per_sec": 3500.0, "exact_probe_count": 25, "semantic_probe_count": 50, "exact_id_needle_recall_at_5": 1.0, "semantic_paraphrase_recall_at_5": 0.88, "reconfigs": 1},
    ]

    thresholds = (
        corpus_thresholds("blind", blind)
        + corpus_thresholds("holdout", holdout)
        + [
            {"name": "scale_minimum_100k_enforced", "passed": True, "observed": "N=100000", "threshold": ">= 100000"},
            {"name": "scale_100000_exact_needle_recall_at_5", "passed": True, "observed": "100.0% (25 probes)", "threshold": ">= 90.0%"},
            {"name": "scale_100000_semantic_paraphrase_recall_at_5", "passed": True, "observed": "88.0% (50 probes)", "threshold": ">= 75.0%"},
            {"name": "e2e_http_daemon_version_matches_release", "passed": True, "observed": f"version={ver}, finite=true", "threshold": f"== {ver} & finite"},
            {"name": "e2e_http_minimum_population", "passed": True, "observed": "N=100000", "threshold": ">= 100000"},
            {"name": "e2e_http_100000_local_only_zero_egress", "passed": True, "observed": "0 B", "threshold": "== 0 B"},
            {"name": "e2e_http_100000_exact_needle_r5", "passed": True, "observed": "100.0% (25 probes)", "threshold": ">= 90.0% (>= 25 probes)"},
            {"name": "e2e_http_100000_semantic_paraphrase_r5", "passed": True, "observed": "86.0% (50 probes)", "threshold": ">= 75.0% (>= 50 probes)"},
            {"name": "e2e_http_100000_p95_latency_ms", "passed": True, "observed": "3.65ms", "threshold": "<= 50.00ms"},
            {"name": "privacy_zero_controlled_leaks", "passed": True, "observed": "lo=0, pii=0, meta=0", "threshold": "0/0/0"},
            {"name": "byzantine_fl_attacker_rejection", "passed": True, "observed": "3/3", "threshold": "100% (>= 3 rounds)"},
            {"name": "immune_canary_and_first_contact", "passed": True, "observed": "dry_run=true, fp=0, blocked=1/1, stix=2.1, osv=1.6.0", "threshold": "dry_run=true, fp=0, blocked=100%, STIX=2.1, OSV=1.6.0"},
        ]
    )

    return {
        "environment": {
            "os": "macos",
            "arch": "aarch64",
            "logical_cpus": 18,
            "crate_version": ver,
            "build_profile": "release",
            "scale_max": 100_000,
            "e2e_n": 100_000,
            "measured_queries_per_scale": 200,
            "warmup_queries": 25,
            "exact_probe_count": 25,
            "semantic_probe_count": 50,
        },
        "scale": scale,
        "e2e_http": {
            "hived_binary": "./target/release/hived",
            "hived_version": ver,
            "persisted_engrams": 100_000,
            "startup_ms": 12500.0,
            "measured_queries": 200,
            "e2e_http_p50_ms": 3.20,
            "e2e_http_p95_ms": 3.65,
            "e2e_http_p99_ms": 4.00,
            "e2e_http_max_ms": 4.20,
            "e2e_http_qps": 305.0,
            "server_internal_p50_ms": 2.80,
            "server_internal_p95_ms": 3.20,
            "exact_probe_count": 25,
            "semantic_probe_count": 50,
            "e2e_exact_needle_recall_at_5": 1.0,
            "e2e_semantic_paraphrase_recall_at_5": 0.86,
            "local_only_egress_bytes": 0,
        },
        "blind": blind,
        "holdout": holdout,
        "privacy": {
            "recalls_executed": 300,
            "total_bids_inspected": 2400,
            "local_only_leaks": 0,
            "raw_pii_or_secret_leaks": 0,
            "egress_metadata_leaks": 0,
            "dp_centroids_published": 4,
            "shareable_engrams": 50,
            "max_centroid_cosine_to_local_only": 0.43,
            "mean_dp_perturbation_l2": 0.49,
            "caveat": "Empirical controlled-condition audit.",
        },
        "byzantine_fl": {
            "rounds_tested": 3,
            "attacker_rounds_rejected": 3,
            "cold_start_margin_before": 0.05,
            "cold_start_margin_after": 0.25,
        },
        "immune_audit": {
            "dry_run_passed": True,
            "benign_false_positives": 0,
            "rules_added": 1,
            "first_contact_blocked": 1,
            "first_contact_attacks": 1,
            "stix_spec_version": "2.1",
            "stix_object_count": 3,
            "osv_schema_version": "1.6.0",
        },
        "thresholds": thresholds,
        "all_thresholds_passed": True,
    }


def run_all_adversarial_mutations(valid_data: dict, ver: str, manifest: dict, corpus_specs: dict):
    """Run ALL 29 malformed contract mutations against `valid_data` (reusable by verify-checkpoint.py!)."""
    cases = []

    def add(name, mutator):
        m = copy.deepcopy(valid_data)
        mutator(m)
        cases.append((name, m))

    # --- Original 13 regressions (including all 4 Checkpoint #2C mutations) ---
    cases.append(("Deceptive summary-only JSON", {"environment": {"crate_version": ver}, "all_thresholds_passed": True}))
    add("Missing multihop_causal category", lambda d: d["holdout"].__setitem__("categories", [c for c in d["holdout"]["categories"] if c["category"] != "multihop_causal"]))
    add("Unknown e2e_http.hived_version", lambda d: d["e2e_http"].__setitem__("hived_version", "unknown"))
    add("Under-populated 10k E2E for 100k gate", lambda d: d["e2e_http"].__setitem__("persisted_engrams", 10_000))
    add("Failing individual threshold while all_thresholds_passed=True", lambda d: d["thresholds"][0].__setitem__("passed", False))
    add("Non-finite NaN metric", lambda d: d["e2e_http"].__setitem__("e2e_http_p95_ms", float("nan")))
    add("Tampered corpus SHA-256", lambda d: d["holdout"].__setitem__("corpus_sha256", "0" * 64))
    add("CP2C #1: Missing threshold 'observed'", lambda d: [t.pop("observed", None) for t in d["thresholds"]])
    add("CP2C #2: Out-of-bounds recall 2.0", lambda d: (d["scale"][-1].__setitem__("exact_id_needle_recall_at_5", 2.0), d["e2e_http"].__setitem__("e2e_exact_needle_recall_at_5", 2.0)))
    add("CP2C #3: Holdout replaced with blind", lambda d: d.__setitem__("holdout", copy.deepcopy(d["blind"])))
    add("CP2C #4: Reversed CI bounds", lambda d: d["holdout"]["equal_doc_signals_mrr_lift"].update({"ci95_low": d["holdout"]["equal_doc_signals_mrr_lift"]["ci95_high"], "ci95_high": d["holdout"]["equal_doc_signals_mrr_lift"]["ci95_low"]}))
    add("Substituted dummy threshold name", lambda d: d["thresholds"][-2].__setitem__("name", "dummy_fabricated_threshold"))
    add("Fabricated lift mean contradicting arm metrics", lambda d: d["holdout"]["equal_doc_signals_mrr_lift"].update({"mean": 0.45, "ci95_low": 0.40, "ci95_high": 0.50}))

    # --- All 14 Checkpoint #2D independent adversarial mutations ---
    add("CP2D #1: Keep only multihop category in blind", lambda d: d["blind"].__setitem__("categories", [c for c in d["blind"]["categories"] if c["category"] == "multihop_causal"]))
    add("CP2D #2: Remove category flat_structured comparison arm", lambda d: d["blind"]["categories"][0].pop("flat_structured", None))
    add("CP2D #3: Category scenario count = 99999", lambda d: d["blind"]["categories"][0].__setitem__("scenarios", 99_999))
    add("CP2D #4: Duplicate category entry", lambda d: d["blind"]["categories"].append(copy.deepcopy(d["blind"]["categories"][0])))
    add("CP2D #5: Category Hive MRR@5=0 while R@1=0.90 (impossible)", lambda d: d["blind"]["categories"][0]["hive_structured"].update({"recall_at_1": 0.90, "recall_at_5": 0.95, "mrr_at_5": 0.0}))
    add("CP2D #6: False observed & threshold text while passed=True", lambda d: d["thresholds"][0].update({"observed": "verified=false, finite=false, cats=0", "threshold": "false", "passed": True}))
    add("CP2D #7: Delete privacy exposure counts (recalls/bids/leaks)", lambda d: (d["privacy"].pop("recalls_executed", None), d["privacy"].pop("total_bids_inspected", None)))
    add("CP2D #8: Scale measured_queries=0 and exact_probe_count=-1", lambda d: d["scale"][0].update({"measured_queries": 0, "exact_probe_count": -1}))
    add("CP2D #9: E2E measured_queries=1 and QPS=1e12", lambda d: d["e2e_http"].update({"measured_queries": 1, "e2e_http_qps": 1e12}))
    add("CP2D #10: E2E semantic recall=0.851 over 50 probes (42.55 hits)", lambda d: d["e2e_http"].__setitem__("e2e_semantic_paraphrase_recall_at_5", 0.851))
    add("CP2D #11: Blind total_scenarios = 99999", lambda d: d["blind"].__setitem__("total_scenarios", 99_999))
    add("CP2D #12: Remove hive_metadata_ablation_mrr_delta", lambda d: d["holdout"].pop("hive_metadata_ablation_mrr_delta", None))
    add("CP2D #13: Strip scale ladder down to 100k only", lambda d: d.__setitem__("scale", [d["scale"][-1]]))
    add("CP2D #14: Set privacy exposure counts to 1", lambda d: d["privacy"].update({"recalls_executed": 1, "total_bids_inspected": 1}))

    # --- Additional contract invariants (weighted aggregate, bool-as-int, FL/immune omissions) ---
    add("Weighted aggregate mismatch vs category observations", lambda d: d["blind"]["overall_hive_structured"].__setitem__("recall_at_5", max(0.0, d["blind"]["overall_hive_structured"]["recall_at_5"] - 0.05)))
    add("Boolean False substituted for integer 0 egress/leaks", lambda d: (d["e2e_http"].__setitem__("local_only_egress_bytes", False), d["privacy"].__setitem__("local_only_leaks", False)))
    add("Missing byzantine_fl / immune_audit sections", lambda d: (d.pop("byzantine_fl", None), d.pop("immune_audit", None)))

    results = []
    for name, mutated in cases:
        errs = mod.validate_evidence(mutated, ver, manifest, 100_000, corpus_specs=corpus_specs)
        results.append((name, errs))
    return results


def main():
    benchmarks_dir = os.path.join(REPO_ROOT, "benchmarks")
    manifest = mod.load_manifest(os.path.join(benchmarks_dir, "MANIFEST.sha256"))
    corpus_specs = mod.load_corpus_specs(benchmarks_dir, manifest)
    base = make_valid_fixture(manifest, corpus_specs, "1.1.5")

    total_checks = 31
    errs = mod.validate_evidence(base, "1.1.5", manifest, 100_000, corpus_specs=corpus_specs)
    assert errs == [], f"Valid fixture failed: {errs}"
    print(f"[1/{total_checks} PASS] Valid complete mathematically consistent fixture accepted")

    results = run_all_adversarial_mutations(base, "1.1.5", manifest, corpus_specs)
    assert len(results) == total_checks - 1, f"Expected {total_checks - 1} malformed fixtures, got {len(results)}"
    for idx, (name, mut_errs) in enumerate(results, start=2):
        assert len(mut_errs) > 0, f"Malformed fixture #{idx-1} ('{name}') WAS INCORRECTLY ACCEPTED!"
        print(f"[{idx}/{total_checks} PASS] Malformed #{idx-1}: {name} rejected ({len(mut_errs)} err)")

    print(f"ALL {total_checks} EVIDENCE VALIDATOR FIXTURE CHECKS PASSED (1 valid + {total_checks - 1} malformed)!")


if __name__ == "__main__":
    main()
