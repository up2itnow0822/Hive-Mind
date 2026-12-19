#!/usr/bin/env python3
"""Comprehensive regression fixture & property suite for scripts/validate-evidence.py.

Tests 1 valid self-consistent evidence fixture + 63 malformed fixtures (64 checks total) plus
56 generated boundary, producer-cap, isolated-domain, and randomized serial-timing property checks,
permanently locking in:
- All 13 prior fixtures (summary-only, missing multihop, unknown version, under-populated E2E,
  failing threshold, NaN, tampered SHA-256, missing observed, recall=2.0, holdout=blind,
  reversed CI, substituted threshold, fabricated lift mean).
- All 14 Checkpoint #2D independent adversarial mutations.
- All Checkpoint #2E serial elapsed-time polytope & physical domain regressions (`NEW-D1`/`NEW-D2`,
  collective quantile excess, tiny QPS, non-monotonic reconfigs, FL margin & DP L2 bounds).
- All Checkpoint #2F paired short-duration, producer QPS cap & intermediate overflow regressions
  (`F1`, `F2` across all 5 timing records, server-internal relative excess, reversed sub-ns quantiles).
- All Checkpoint #2G (`G1`) coordinated cross-field measurement-count (`2**64`, `10**303`, `10**305`,
  `10**400`) and oversized-integer (`10**400` QPS/latency/scenario) controlled rejections plus
  legitimate producer-cap acceptance and 1-ULP-over-cap rejection.
"""

import copy
import importlib.util
import math
import os
import random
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

    ver_parts = tuple(int(p) for p in ver.split(".")[:3] if p.isdigit())
    include_commercial = ver_parts >= (1, 2, 0)
    strict_v121 = ver_parts >= (1, 2, 1)
    strict_v122 = ver_parts >= (1, 2, 2)
    strict_v123 = ver_parts >= (1, 2, 3)

    if include_commercial:
        if strict_v123:
            thresholds.extend([
                {"name": "p1_1_inspection_100k_p95_under_500ms", "passed": True, "observed": "N=100000, q=120, pages=120/120, p95=18.50ms", "threshold": "N >= 100000 & q >= 100 & pages=100% & p95 < 500.0ms"},
                {"name": "p1_1_inspection_zero_secondary_index_leaks", "passed": True, "observed": "leaks=0, restore=true, lifecycle=true, restart=true, terms=12", "threshold": "leaks=0, restore=true, lifecycle=true, restart=true, terms=12"},
                {"name": "p1_2_contradiction_precision_ge_90pct", "passed": True, "observed": "100.0% (manifest=true, N=100)", "threshold": ">= 90.0% & manifest=true & N>=100"},
                {"name": "p1_2_contradiction_recall_ge_85pct", "passed": True, "observed": "recall=92.7%, temporal=100.0%", "threshold": "recall >= 85.0% & temporal >= 85.0%"},
                {"name": "p1_2_contradiction_persistence_and_evidence", "passed": True, "observed": "preserved=true, full_eq=true, 5act=true, overlap=true, cold=true, bk=true", "threshold": "all true"},
                {"name": "p1_3_citation_support_ge_95pct", "passed": True, "observed": "100.0% (disclaimer=true, canonical_import=true)", "threshold": ">= 95.0% & truth_disclaimer=true & canonical_import=true"},
                {"name": "p1_3_zero_unauthorized_source_and_revocation_leaks", "passed": True, "observed": "ext=0, rev_p=0, rev_d=0, insp=0, exp=0, reingest=true, imp_blk=true, peer_blk=true, cold=true, bk=true", "threshold": "0/0/0/0/0 & reingest/imp_blk/peer_blk/cold/bk=true"},
                {"name": "p1_4_roi_net_cost_reduction_ge_20pct", "passed": True, "observed": "wfs=3, tasks=30, recs=90, net_red=75.0%, qual_delta=+10.0pp, op=$0.0150", "threshold": "wfs>=3, tasks>=30, recs>=90, net_red>=20.0%, qual_delta>=-2.0pp, op>0"},
                {"name": "p1_5_migration_10k_roundtrip_parity_and_safety", "passed": True, "observed": "N=10002, edges=143 (7v=true, bit=true, 1ulp=true), parity=100.00%, sec_blk=6, wid=0, creds=0, dups=0, eco=3, inter=true/true/true, rb10k=true (exh=10002, refs=true/true), cold=true", "threshold": "N>=10000, edges>=140 (7v/bit/1ulp=true), parity=100%, sec_blk>=6, 0 wid/creds/dups, eco>=3, inter=true/true/true, exh_rb10k/refs/cold=true"},
            ])
        elif strict_v122:
            thresholds.extend([
                {"name": "p1_1_inspection_100k_p95_under_500ms", "passed": True, "observed": "N=100000, q=120, pages=120/120, p95=18.50ms", "threshold": "N >= 100000 & q >= 100 & pages=100% & p95 < 500.0ms"},
                {"name": "p1_1_inspection_zero_secondary_index_leaks", "passed": True, "observed": "leaks=0, restore=true, lifecycle=true, restart=true, terms=12", "threshold": "leaks=0, restore=true, lifecycle=true, restart=true, terms=12"},
                {"name": "p1_2_contradiction_precision_ge_90pct", "passed": True, "observed": "100.0% (manifest=true, N=100)", "threshold": ">= 90.0% & manifest=true & N>=100"},
                {"name": "p1_2_contradiction_recall_ge_85pct", "passed": True, "observed": "recall=92.7%, temporal=100.0%", "threshold": "recall >= 85.0% & temporal >= 85.0%"},
                {"name": "p1_2_contradiction_persistence_and_evidence", "passed": True, "observed": "preserved=true, full_eq=true, 5act=true, overlap=true, cold=true, bk=true", "threshold": "all true"},
                {"name": "p1_3_citation_support_ge_95pct", "passed": True, "observed": "100.0% (disclaimer=true, canonical_import=true)", "threshold": ">= 95.0% & truth_disclaimer=true & canonical_import=true"},
                {"name": "p1_3_zero_unauthorized_source_and_revocation_leaks", "passed": True, "observed": "ext=0, rev_p=0, rev_d=0, insp=0, exp=0, reingest=true, imp_blk=true, peer_blk=true, cold=true, bk=true", "threshold": "0/0/0/0/0 & reingest/imp_blk/peer_blk/cold/bk=true"},
                {"name": "p1_4_roi_net_cost_reduction_ge_20pct", "passed": True, "observed": "wfs=3, tasks=30, recs=90, net_red=75.0%, qual_delta=+10.0pp, op=$0.0150", "threshold": "wfs>=3, tasks>=30, recs>=90, net_red>=20.0%, qual_delta>=-2.0pp, op>0"},
                {"name": "p1_5_migration_10k_roundtrip_parity_and_safety", "passed": True, "observed": "N=10002, edges=143 (7v=true, bit=true, 1ulp=true), parity=100.00%, sec_blk=6, wid=0, creds=0, dups=0, eco=3, rb10k=true (exh=10002, refs=true/true), cold=true", "threshold": "N>=10000, edges>=140 (7v/bit/1ulp=true), parity=100%, sec_blk>=6, 0 wid/creds/dups, eco>=3, exh_rb10k/refs/cold=true"},
            ])
        elif strict_v121:
            thresholds.extend([
                {"name": "p1_1_inspection_100k_p95_under_500ms", "passed": True, "observed": "N=100000, q=120, pages=120/120, p95=18.50ms", "threshold": "N >= 100000 & q >= 100 & pages=100% & p95 < 500.0ms"},
                {"name": "p1_1_inspection_zero_secondary_index_leaks", "passed": True, "observed": "leaks=0, restore=true, lifecycle=true, restart=true, terms=12", "threshold": "leaks=0, restore=true, lifecycle=true, restart=true, terms=12"},
                {"name": "p1_2_contradiction_precision_ge_90pct", "passed": True, "observed": "100.0% (manifest=true, N=100)", "threshold": ">= 90.0% & manifest=true & N>=100"},
                {"name": "p1_2_contradiction_recall_ge_85pct", "passed": True, "observed": "recall=92.7%, temporal=100.0%", "threshold": "recall >= 85.0% & temporal >= 85.0%"},
                {"name": "p1_2_contradiction_persistence_and_evidence", "passed": True, "observed": "preserved=true, full_eq=true, 5act=true, overlap=true, cold=true, bk=true", "threshold": "all true"},
                {"name": "p1_3_citation_support_ge_95pct", "passed": True, "observed": "100.0% (disclaimer=true, canonical_import=true)", "threshold": ">= 95.0% & truth_disclaimer=true & canonical_import=true"},
                {"name": "p1_3_zero_unauthorized_source_and_revocation_leaks", "passed": True, "observed": "ext=0, rev_p=0, rev_d=0, insp=0, exp=0, reingest=true, imp_blk=true, cold=true, bk=true", "threshold": "0/0/0/0/0 & reingest/imp_blk/cold/bk=true"},
                {"name": "p1_4_roi_net_cost_reduction_ge_20pct", "passed": True, "observed": "wfs=3, tasks=30, recs=90, net_red=75.0%, qual_delta=+10.0pp, op=$0.0150", "threshold": "wfs>=3, tasks>=30, recs>=90, net_red>=20.0%, qual_delta>=-2.0pp, op>0"},
                {"name": "p1_5_migration_10k_roundtrip_parity_and_safety", "passed": True, "observed": "N=10002, edges=120, parity=100.00%, weak_ts=true, wid=0, creds=0, dups=0, eco=3, rb10k=true, cold=true", "threshold": "N>=10000, edges>=100, parity=100%, weak_ts=true, 0 wid/creds/dups, eco>=3, rb10k=true, cold=true"},
            ])
        else:
            thresholds.extend([
                {"name": "p1_1_inspection_100k_p95_under_500ms", "passed": True, "observed": "N=100000, p95=18.50ms", "threshold": "N >= 100000 & p95 < 500.0ms"},
                {"name": "p1_1_inspection_zero_secondary_index_leaks", "passed": True, "observed": "leaks=0, restore=true, terms=12", "threshold": "leaks=0, restore=true, terms=12"},
                {"name": "p1_2_contradiction_precision_ge_90pct", "passed": True, "observed": "100.0% (manifest=true, N=100)", "threshold": ">= 90.0% & manifest=true & N>=100"},
                {"name": "p1_2_contradiction_recall_ge_85pct", "passed": True, "observed": "recall=92.7%, temporal=100.0%", "threshold": "recall >= 85.0% & temporal >= 85.0%"},
                {"name": "p1_2_contradiction_persistence_and_evidence", "passed": True, "observed": "preserved=true, rev=true, restart=true, bk=true", "threshold": "all true"},
                {"name": "p1_3_citation_support_ge_95pct", "passed": True, "observed": "100.0% (disclaimer=true)", "threshold": ">= 95.0% & truth_disclaimer=true"},
                {"name": "p1_3_zero_unauthorized_source_and_revocation_leaks", "passed": True, "observed": "ext=0, rev_p=0, rev_d=0, exp=0, reingest_blocked=true", "threshold": "0/0/0/0 & reingest_blocked=true"},
                {"name": "p1_4_roi_net_cost_reduction_ge_20pct", "passed": True, "observed": "wfs=3, tasks=30, net_red=75.0%, qual_delta=+10.0pp, op=$0.0150", "threshold": "wfs>=3, tasks>=30, net_red>=20.0%, qual_delta>=-2.0pp, op>0"},
                {"name": "p1_5_migration_10k_roundtrip_parity_and_safety", "passed": True, "observed": "N=10002, parity=100.00%, wid=0, loss=0, creds=0, dups=0, eco=3, rb=true", "threshold": "N>=10000, parity=100%, 0 wid/loss/creds/dups, eco>=3, rb=true"},
            ])

    doc = {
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
    if include_commercial:
        c_key = mod.EXPECTED_CONFLICTS_KEY
        doc["inspection_100k"] = {
            "persisted_engrams": 100_000,
            "measured_queries": 120,
            "p50_ms": 11.2,
            "p95_ms": 18.5,
            "max_ms": 24.0,
            "filtered_pages_checked": 120,
            "filtered_page_assertions_passed": 120,
            "fts_hits_before_delete": 1,
            "fts_hits_after_delete": 0,
            "recall_hits_after_delete": 0,
            "secondary_index_leaks_after_delete": 0,
            "restore_verified": True,
            "full_mutation_lifecycle_verified": True,
            "restart_consistency_verified": True,
            "detail_score_breakdown_terms": 12,
            "detail_score_context": "hypothetical_self_match",
        }
        doc["contradiction_audit"] = {
            "corpus_path": "benchmarks/corpus/conflicts_v1.2.0.json",
            "corpus_sha256": manifest[c_key],
            "corpus_manifest_verified": True,
            "total_cases": 100,
            "four_class_confusion_matrix": {
                "direct_contradiction": {"direct_contradiction": 31, "temporal_supersession": 0, "uncertain_hypothesis": 0, "no_conflict": 4},
                "temporal_supersession": {"direct_contradiction": 0, "temporal_supersession": 20, "uncertain_hypothesis": 0, "no_conflict": 0},
                "uncertain_hypothesis": {"direct_contradiction": 0, "temporal_supersession": 0, "uncertain_hypothesis": 12, "no_conflict": 3},
                "no_conflict": {"direct_contradiction": 0, "temporal_supersession": 0, "uncertain_hypothesis": 0, "no_conflict": 30},
            },
            "true_positives": 51,
            "false_positives": 0,
            "false_negatives": 4,
            "true_negatives": 45,
            "precision": 51.0 / 51.0,
            "recall": 51.0 / 55.0,
            "f1": (2.0 * (51.0 / 51.0) * (51.0 / 55.0)) / ((51.0 / 51.0) + (51.0 / 55.0)),
            "temporal_cases": 20,
            "temporal_correct": 20,
            "temporal_distinction_accuracy": 1.0,
            "uncertain_cases": 15,
            "uncertain_correct": 12,
            "uncertainty_distinction_accuracy": 0.80,
            "no_conflict_cases": 30,
            "no_conflict_correct": 30,
            "no_conflict_specificity": 1.0,
            "evidence_preserved": True,
            "full_evidence_equality_verified": True,
            "all_five_actions_verified": True,
            "overlapping_reversal_isolated": True,
            "reversal_verified": True,
            "restart_persisted": True,
            "true_cold_restart_verified": True,
            "backup_restore_persisted": True,
        }
        doc["provenance_audit"] = {
            "cited_memories_tested": 32,
            "supporting_citation_matches": 32,
            "citation_support_accuracy": 1.0,
            "manual_unknown_labeled": 8,
            "truth_disclaimer_enforced": True,
            "canonical_verification_enforced_on_import": True,
            "external_recalls_checked": 16,
            "unauthorized_source_disclosures": 0,
            "revoked_sources_count": 3,
            "revoked_primary_count": 3,
            "revoked_derived_count": 9,
            "multigen_depth": 3,
            "revoked_primary_leaks": 0,
            "revoked_derived_leaks": 0,
            "direct_inspect_revoked_leaks": 0,
            "export_revoked_leaks": 0,
            "reingest_blocked": True,
            "revoked_import_blocked": True,
            "peer_cross_identity_blocked": True,
            "true_cold_restart_revocation_verified": True,
            "backup_restore_revocation_verified": True,
        }
        # Exact mathematically reconciled 3-workflow x 10-task/arm ROI fixture!
        # Pricing: input=$3/1M, cached=$0.30/1M, output=$15/1M, emb=$0.02/1M, hive_infra=$0.05/1k ops
        # Per workflow (10 tasks/arm):
        #   no_memory: in=200000, out=13333 -> llm = (600000 + 200000)/1e6 = $0.80, op=$0 -> total=$0.80 (succ=9/10)
        #   flat_rag:  in=150000, out=10000 -> llm = (450000 + 150000)/1e6 = $0.60, op=$0 -> total=$0.60 (succ=8/10)
        #   hive_mind: in=40000,  out=5000  -> llm = (120000 + 75000)/1e6  = $0.195, op=$0.005 (100 ops) -> total=$0.20 (succ=10/10)
        def mk_wf(name: str):
            nm = {"arm": "no_memory", "tasks_evaluated": 10, "tasks_succeeded": 9, "success_rate": 0.9, "total_input_tokens": 200_000, "total_cached_input_tokens": 0, "total_output_tokens": 13_333, "total_embedding_tokens": 0, "total_retries": 3, "mean_latency_ms": 4830.0, "llm_cost_usd": 0.799995, "hive_operating_cost_usd": 0.0, "total_cost_usd": 0.799995, "cost_per_successful_task_usd": 0.799995 / 9.0}
            fr = {"arm": "flat_rag", "tasks_evaluated": 10, "tasks_succeeded": 8, "success_rate": 0.8, "total_input_tokens": 150_000, "total_cached_input_tokens": 0, "total_output_tokens": 10_000, "total_embedding_tokens": 0, "total_retries": 7, "mean_latency_ms": 4170.0, "llm_cost_usd": 0.60, "hive_operating_cost_usd": 0.0, "total_cost_usd": 0.60, "cost_per_successful_task_usd": 0.60 / 8.0}
            hm = {"arm": "hive_mind", "tasks_evaluated": 10, "tasks_succeeded": 10, "success_rate": 1.0, "total_input_tokens": 40_000, "total_cached_input_tokens": 0, "total_output_tokens": 5_000, "total_embedding_tokens": 0, "total_retries": 0, "mean_latency_ms": 1750.0, "llm_cost_usd": 0.195, "hive_operating_cost_usd": 0.005, "total_cost_usd": 0.20, "cost_per_successful_task_usd": 0.20 / 10.0}
            return {
                "workflow": name,
                "no_memory": nm,
                "flat_rag": fr,
                "hive_mind": hm,
                "gross_savings_vs_no_memory_usd": nm["total_cost_usd"] - hm["llm_cost_usd"],
                "net_savings_vs_no_memory_usd": nm["total_cost_usd"] - hm["total_cost_usd"],
                "net_cost_reduction_vs_no_memory_pct": ((nm["total_cost_usd"] - hm["total_cost_usd"]) / nm["total_cost_usd"]) * 100.0,
                "net_cost_reduction_vs_flat_rag_pct": ((fr["total_cost_usd"] - hm["total_cost_usd"]) / fr["total_cost_usd"]) * 100.0,
                "quality_delta_vs_no_memory_pp": 10.0,
            }

        wfs = [mk_wf("architecture_continuity"), mk_wf("cross_session_debugging"), mk_wf("incident_remediation")]
        ov_nm = {"arm": "no_memory", "tasks_evaluated": 30, "tasks_succeeded": 27, "success_rate": 0.9, "total_input_tokens": 600_000, "total_cached_input_tokens": 0, "total_output_tokens": 39_999, "total_embedding_tokens": 0, "total_retries": 9, "mean_latency_ms": 4830.0, "llm_cost_usd": 2.399985, "hive_operating_cost_usd": 0.0, "total_cost_usd": 2.399985, "cost_per_successful_task_usd": 2.399985 / 27.0}
        ov_fr = {"arm": "flat_rag", "tasks_evaluated": 30, "tasks_succeeded": 24, "success_rate": 0.8, "total_input_tokens": 450_000, "total_cached_input_tokens": 0, "total_output_tokens": 30_000, "total_embedding_tokens": 0, "total_retries": 21, "mean_latency_ms": 4170.0, "llm_cost_usd": 1.80, "hive_operating_cost_usd": 0.0, "total_cost_usd": 1.80, "cost_per_successful_task_usd": 1.80 / 24.0}
        ov_hm = {"arm": "hive_mind", "tasks_evaluated": 30, "tasks_succeeded": 30, "success_rate": 1.0, "total_input_tokens": 120_000, "total_cached_input_tokens": 0, "total_output_tokens": 15_000, "total_embedding_tokens": 0, "total_retries": 0, "mean_latency_ms": 1750.0, "llm_cost_usd": 0.585, "hive_operating_cost_usd": 0.015, "total_cost_usd": 0.60, "cost_per_successful_task_usd": 0.60 / 30.0}
        doc["roi_benchmark"] = {
            "methodology_note": "Controlled simulation (3 workflows, 10 tasks/workflow/arm, 30 tasks/arm, 90 total arm executions). Not audited third-party production LLM invoices.",
            "workflow_count": 3,
            "matched_tasks_per_arm": 30,
            "net_savings_less_than_gross": True,
            "summary": {
                "pricing": {
                    "effective_date": "2026-12-13",
                    "model_name": "matched-frontier-coding-agent",
                    "input_usd_per_1m_tokens": 3.0,
                    "cached_input_usd_per_1m_tokens": 0.3,
                    "output_usd_per_1m_tokens": 15.0,
                    "embedding_usd_per_1m_tokens": 0.02,
                    "hive_infra_usd_per_1k_ops": 0.05,
                },
                "workflows": wfs,
                "overall_no_memory": ov_nm,
                "overall_flat_rag": ov_fr,
                "overall_hive_mind": ov_hm,
                "overall_gross_savings_usd": ov_nm["total_cost_usd"] - ov_hm["llm_cost_usd"],
                "overall_net_savings_usd": ov_nm["total_cost_usd"] - ov_hm["total_cost_usd"],
                "overall_net_cost_reduction_pct": ((ov_nm["total_cost_usd"] - ov_hm["total_cost_usd"]) / ov_nm["total_cost_usd"]) * 100.0,
                "overall_net_cost_reduction_vs_flat_rag_pct": ((ov_fr["total_cost_usd"] - ov_hm["total_cost_usd"]) / ov_fr["total_cost_usd"]) * 100.0,
                "overall_quality_delta_pp": 10.0,
                "total_telemetry_records": 90,
            },
        }
        doc["migration_audit"] = {
            "schema_version": "hive-portable-v1",
            "round_trip_records": 10_002,
            "exported_records": 10_002,
            "imported_records": 10_002,
            "edges_compared": 143 if strict_v122 else 120,
            "contradictions_compared": 1,
            "required_field_parity": 1.0,
            "edge_parity": 1.0,
            "contradiction_parity": 1.0,
            "exact_f32_bit_parity": True,
            "all_seven_edge_types_verified": True,
            "edge_types_verified": [
                "Associates",
                "Causes",
                "CoUseful",
                "Contradicts",
                "DerivedFrom",
                "Refines",
                "Shortcut",
            ],
            "one_ulp_mutation_rejected": True,
            "weak_edge_and_timestamp_preserved": True,
            "bound_resume_verified": True,
            "legacy_unbound_resume_rejected": True,
            "fresh_nonzero_offset_rejected": True,
            "cross_restart_resumed_remap_verified": True,
            "interleaved_cross_job_isolated": True,
            "interleaved_reverse_rollback_verified": True,
            "out_of_band_conflict_rejected": True,
            "privacy_widenings": 0,
            "all_privacy_ceilings_verified": True,
            "silent_losses": 0,
            "canary_records_planted": 6,
            "credentials_transferred": 0,
            "canary_serialized_scan_leaks": 0,
            "secrets_blocked_on_export": 6,
            "idempotent_reimport_duplicates": 0,
            "resumable_chunked_import_ok": True,
            "rollback_clean": True,
            "full_scale_10k_rollback_verified": True,
            "exhaustive_rollback_ids_checked": 10_002,
            "surviving_inbound_edges_cleaned": True,
            "surviving_superseded_by_cleaned": True,
            "post_rollback_cold_restart_clean": True,
            "external_ecosystems_verified": 3,
            "external_ecosystems": ["claude_code", "cursor_rules", "mem0_jsonl"],
            "elapsed_ms": 6500.0,
        }
    if ver_parts >= (2, 0, 0):
        doc["enterprise_rbac_audit"] = {
            "roles_verified": 5,
            "denied_checks_enforced": 14,
            "unauthenticated_checks_rejected": 6,
            "query_token_vectors_rejected": 3,
            "oidc_jwt_verified": True,
            "oidc_alg_none_and_expired_rejected": True,
            "api_key_revocation_ms": 0.6,
            "jwt_revocation_ms": 0.5,
            "cold_restart_revocations_persisted": True,
            "plaintext_key_leaks_in_sqlite": 0,
            "elapsed_ms": 120.0,
        }
        doc["enterprise_multitenant_audit"] = {
            "tenants_tested": 3,
            "recalls_executed": 30,
            "cross_tenant_leaks": 0,
            "cross_tenant_header_spoof_rejected": True,
            "cross_tenant_id_probe_blocked": True,
            "cross_tenant_edge_and_derivation_rejected": True,
            "tenant_scoped_revocation_isolated": True,
            "tenant_scoped_roi_and_migration_isolated": True,
            "cold_restart_isolation_persisted": True,
            "elapsed_ms": 80.0,
        }
        doc["enterprise_audit_chain_audit"] = {
            "entries_appended": 25,
            "checkpoints_verified": 1,
            "chain_verified": True,
            "sql_update_trigger_blocked": True,
            "sql_delete_trigger_blocked": True,
            "tamper_vectors_tested": 4,
            "tamper_vectors_detected": 4,
            "elapsed_ms": 45.0,
        }
        doc["enterprise_fleet_1k"] = {
            "enrolled_nodes": 1000,
            "unsigned_enroll_rejected": True,
            "signed_policies_published": 2,
            "staged_rollout_and_rollback_verified": True,
            "compliant_nodes": 865,
            "drifted_nodes_expected": 100,
            "drifted_nodes_detected": 100,
            "offline_nodes_expected": 25,
            "offline_nodes_detected": 25,
            "revoked_nodes_count": 10,
            "revoked_nodes_rejected": 10,
            "heartbeat_p95_ms": 0.05,
            "drift_detect_ms": 0.25,
            "elapsed_ms": 150.0,
        }
        doc["enterprise_learning_analytics_audit"] = {
            "requested_k_min": 1,
            "k_anonymity_enforced": 5,
            "large_cohorts_published": 3,
            "small_cohorts_suppressed": 4,
            "small_cohort_leaks": 0,
            "revoked_or_deleted_excluded": 6,
            "revoked_or_deleted_leaks": 0,
            "tenant_isolation_verified": True,
            "elapsed_ms": 12.0,
        }
        doc["enterprise_marketplace_metrics_audit"] = {
            "catalog_manifests_verified": 5,
            "installed_count": 5,
            "tampered_sig_rejected": True,
            "overbroad_scope_rejected": True,
            "incompatible_semver_rejected": True,
            "emergency_revocation_enforced": True,
            "prometheus_metrics_verified": True,
            "metrics_rbac_enforced": True,
            "metrics_series_checked": 12,
            "elapsed_ms": 18.0,
        }
        doc["thresholds"].extend([
            {
                "name": "e1_enterprise_rbac_and_instant_revocation",
                "passed": True,
                "observed": "roles=5, denied=14, unauth=6, qs401=3, jwt=true/true, rev=0.6ms/0.5ms, cold=true, plain_leaks=0",
                "threshold": "roles=5, denied>=12, unauth>=6, qs401>=3, jwt=true/true, rev<1000ms, cold=true, plain_leaks=0",
            },
            {
                "name": "e2_enterprise_multitenant_zero_leak_isolation",
                "passed": True,
                "observed": "tenants=3, recalls=30, leaks=0, spoof=true, probe=true, edge=true, rev_iso=true, roi_mig=true, cold=true",
                "threshold": "tenants>=3, recalls>=30, leaks=0, all isolation guards & cold_restart=true",
            },
            {
                "name": "e3_enterprise_audit_chain_immutability_and_tamper_detection",
                "passed": True,
                "observed": "entries=25, checkpoints=1, valid=true, triggers=true/true, tamper=4/4",
                "threshold": "entries>=25, checkpoints>=1, valid=true, triggers=true/true, tamper=4/4",
            },
            {
                "name": "p2_1_fleet_1000_nodes_policy_drift_and_revocation",
                "passed": True,
                "observed": "enrolled=1000, unsigned_rej=true, rollout=true, drift=100/100, off=25/25, rev=10/10, hb_p95=0.05ms, drift_ms=0.25ms",
                "threshold": "enrolled>=1000, unsigned_rej=true, rollout=true, drift=100/100, off=25/25, rev=10/10, hb_p95<=25ms, drift_ms<=50ms",
            },
            {
                "name": "p2_2_learning_analytics_k5_anonymity_and_zero_revoked_leaks",
                "passed": True,
                "observed": "k=5 (req=1), pub=3, sup=4, small_leaks=0, rev_excl=6, rev_leaks=0, tenant_iso=true",
                "threshold": "k>=5 (clamped from req=1), pub=3, sup=4, 0 small/rev leaks, tenant_iso=true",
            },
            {
                "name": "p2_3_marketplace_signed_install_revocation_and_prometheus_metrics",
                "passed": True,
                "observed": "verified=5, installed=5, guards=true/true/true/true, prom=true/true (series=12)",
                "threshold": "verified>=5, installed>=5, all 4 market guards=true, prom=true/true (series>=12)",
            },
        ])
    return doc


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

    # --- Checkpoint #2E serial elapsed-time polytope & physical domain regressions ---
    add("CP2E NEW-D1: Impossible E2E HTTP max_ms=10000 inside subsecond run", lambda d: d["e2e_http"].__setitem__("e2e_http_max_ms", 10000.0))
    add("CP2E NEW-D2: Impossible internal scale max_ms=10000 inside subsecond run", lambda d: d["scale"][0].__setitem__("max_ms", 10000.0))
    add(
        "Collective quantile sum exceeds T_total while max_ms < T_total",
        lambda d: d["e2e_http"].__setitem__(
            "e2e_http_max_ms",
            0.75 * (1000.0 * d["e2e_http"]["measured_queries"] / d["e2e_http"]["e2e_http_qps"]),
        ),
    )
    add("Artificially tiny E2E QPS violating S_max upper bound", lambda d: d["e2e_http"].__setitem__("e2e_http_qps", 1.0))
    add("Non-monotonic scale reconfigs count", lambda d: (d["scale"][0].__setitem__("reconfigs", 5), d["scale"][1].__setitem__("reconfigs", 1)))
    add("Out-of-bounds FL cold_start_margin > 1.0", lambda d: d["byzantine_fl"].__setitem__("cold_start_margin_after", 2.5))
    add("Out-of-bounds DP centroid L2 distance > 2.0", lambda d: d["privacy"].__setitem__("mean_dp_perturbation_l2", 3.5))

    # --- Checkpoint #2F paired extreme timing, producer QPS cap & intermediate overflow regressions (F1 + F2) ---
    # F1: Below-cap QPS (2e7) with tiny quantiles (0.0005ms) -> T_total=0.010ms vs S_min=0.050ms (5x impossible!) across ALL 5 records
    for idx in range(len(valid_data["scale"])):
        add(
            f"CP2F F1 scale[{idx}]: Below-cap QPS=2e7 with 0.0005ms quantiles (S_min=5x T_total)",
            lambda d, i=idx: d["scale"][i].update(
                {"qps": 2e7, "p50_ms": 0.0005, "p95_ms": 0.0005, "p99_ms": 0.0005, "max_ms": 0.0005}
            ),
        )
    add(
        "CP2F F1 e2e_http: Below-cap QPS=2e7 with 0.0005ms quantiles (S_min=5x T_total)",
        lambda d: d["e2e_http"].update(
            {
                "e2e_http_qps": 2e7,
                "e2e_http_p50_ms": 0.0005,
                "e2e_http_p95_ms": 0.0005,
                "e2e_http_p99_ms": 0.0005,
                "e2e_http_max_ms": 0.0005,
                "server_internal_p50_ms": 0.0001,
                "server_internal_p95_ms": 0.0001,
            }
        ),
    )
    # F1b: Above-producer-cap QPS (1e12 > 1e6*N) with tiny quantiles across scale & E2E
    add(
        "CP2F F1b scale[0]: Above-producer-cap QPS=1e12 with tiny quantiles",
        lambda d: d["scale"][0].update(
            {"qps": 1e12, "p50_ms": 1e-7, "p95_ms": 1e-7, "p99_ms": 1e-7, "max_ms": 1e-7}
        ),
    )
    add(
        "CP2F F1b e2e_http: Above-producer-cap QPS=1e12 with tiny quantiles",
        lambda d: d["e2e_http"].update(
            {
                "e2e_http_qps": 1e12,
                "e2e_http_p50_ms": 1e-7,
                "e2e_http_p95_ms": 1e-7,
                "e2e_http_p99_ms": 1e-7,
                "e2e_http_max_ms": 1e-7,
                "server_internal_p50_ms": 1e-8,
                "server_internal_p95_ms": 1e-8,
            }
        ),
    )
    # F2: Paired finite inputs overflowing intermediate arithmetic (qps=5e-324, max_ms=1.7e308) across ALL 5 timing records
    for idx in range(len(valid_data["scale"])):
        add(
            f"CP2F F2 scale[{idx}]: Paired intermediate overflow (qps=5e-324, max_ms=1.7e308)",
            lambda d, i=idx: d["scale"][i].update({"qps": 5e-324, "max_ms": 1.7e308}),
        )
    add(
        "CP2F F2 e2e_http: Paired intermediate overflow (qps=5e-324, max_ms=1.7e308)",
        lambda d: d["e2e_http"].update({"e2e_http_qps": 5e-324, "e2e_http_max_ms": 1.7e308}),
    )
    # Additional paired tiny-scale upper-bound & server-internal relative checks
    add(
        "CP2F F1c scale[0]: Paired tiny quantiles (0.0001ms) + artificially slow QPS=2000 (T_total=5000x S_max)",
        lambda d: d["scale"][0].update(
            {"qps": 2000.0, "p50_ms": 0.0001, "p95_ms": 0.0001, "p99_ms": 0.0001, "max_ms": 0.0001}
        ),
    )
    add(
        "CP2F F1d e2e_http: Server-internal p50 exceeding small outer client p50 (relative tolerance)",
        lambda d: d["e2e_http"].update(
            {
                "e2e_http_qps": 2e5,
                "e2e_http_p50_ms": 0.001,
                "e2e_http_p95_ms": 0.001,
                "e2e_http_p99_ms": 0.001,
                "e2e_http_max_ms": 0.001,
                "server_internal_p50_ms": 0.1,
                "server_internal_p95_ms": 0.1,
            }
        ),
    )
    add(
        "CP2F F1e scale[0]: Reversed sub-nanosecond latency quantiles (no +1e-9 order slack)",
        lambda d: d["scale"][0].update(
            {"qps": 2e8, "p50_ms": 1e-10, "p95_ms": 5e-11, "p99_ms": 2e-11, "max_ms": 1e-11}
        ),
    )

    # --- Checkpoint #2G G1: Coordinated cross-field measurement-count & oversized-integer arithmetic closure ---
    def set_all_measured_queries(doc, count):
        doc["environment"]["measured_queries_per_scale"] = count
        for row in doc["scale"]:
            row["measured_queries"] = count
        doc["e2e_http"]["measured_queries"] = count

    for label, count in (
        ("2**64", 2**64),
        ("10**303", 10**303),
        ("10**305", 10**305),
        ("10**400", 10**400),
    ):
        add(
            f"CP2G G1: Coordinated measurement_queries={label} across environment + scale + e2e_http",
            lambda d, c=count: set_all_measured_queries(d, c),
        )

    for idx in range(len(valid_data["scale"])):
        add(
            f"CP2G G1 scale[{idx}]: Oversized integer QPS=10**400 (controlled rejection, no OverflowError)",
            lambda d, i=idx: d["scale"][i].__setitem__("qps", 10**400),
        )
    add(
        "CP2G G1 e2e_http: Oversized integer QPS=10**400 (controlled rejection, no OverflowError)",
        lambda d: d["e2e_http"].__setitem__("e2e_http_qps", 10**400),
    )
    add(
        "CP2G G1 e2e_http: Oversized integer server_internal_p95_ms=10**400 (controlled rejection)",
        lambda d: d["e2e_http"].__setitem__("server_internal_p95_ms", 10**400),
    )
    add(
        "CP2G G1: Oversized integer blind.categories[0].scenarios=10**400 (controlled rejection)",
        lambda d: d["blind"]["categories"][0].__setitem__("scenarios", 10**400),
    )

    # --- Commercial v1.2.0 / v1.2.1 P1.1–P1.5 adversarial regressions (active whenever commercial sections exist) ---
    if valid_data.get("inspection_100k") is not None:
        add("P1.1: inspection_100k p95_ms >= 500ms", lambda d: d["inspection_100k"].update({"p95_ms": 501.0, "max_ms": 550.0}))
        add("P1.1: inspection_100k secondary_index_leaks_after_delete = 1", lambda d: d["inspection_100k"].__setitem__("secondary_index_leaks_after_delete", 1))
        add("P1.1: inspection_100k detail_score_breakdown_terms = 5", lambda d: d["inspection_100k"].__setitem__("detail_score_breakdown_terms", 5))
        add("P1.2: contradiction_audit precision < 0.90", lambda d: d["contradiction_audit"].update({"true_positives": 45, "false_positives": 10, "false_negatives": 10, "true_negatives": 35, "precision": 45.0 / 55.0, "recall": 45.0 / 55.0}))
        add("P1.2: contradiction_audit tampered corpus_sha256", lambda d: d["contradiction_audit"].__setitem__("corpus_sha256", "f" * 64))
        add("P1.2: contradiction_audit backup_restore_persisted = False", lambda d: d["contradiction_audit"].__setitem__("backup_restore_persisted", False))
        add("P1.3: provenance_audit citation_support_accuracy < 0.95", lambda d: d["provenance_audit"].update({"supporting_citation_matches": 28, "citation_support_accuracy": 28.0 / 32.0}))
        add("P1.3: provenance_audit truth_disclaimer_enforced = False", lambda d: d["provenance_audit"].__setitem__("truth_disclaimer_enforced", False))
        add("P1.3: provenance_audit revoked_derived_leaks = 1", lambda d: d["provenance_audit"].__setitem__("revoked_derived_leaks", 1))
        add("P1.4: roi_benchmark hive_operating_cost_usd = 0.0", lambda d: d["roi_benchmark"]["summary"]["overall_hive_mind"].__setitem__("hive_operating_cost_usd", 0.0))
        add("P1.4: roi_benchmark fabricated net_cost_reduction_pct contradicting totals", lambda d: d["roi_benchmark"]["summary"].__setitem__("overall_net_cost_reduction_pct", 99.0))
        add("P1.4: roi_benchmark net_savings_less_than_gross = False", lambda d: d["roi_benchmark"].__setitem__("net_savings_less_than_gross", False))
        add("P1.5: migration_audit round_trip_records = 5000 (< 10000)", lambda d: d["migration_audit"].__setitem__("round_trip_records", 5_000))
        add("P1.5: migration_audit privacy_widenings = 1", lambda d: d["migration_audit"].__setitem__("privacy_widenings", 1))
        add("P1.5: migration_audit credentials_transferred = 1", lambda d: d["migration_audit"].__setitem__("credentials_transferred", 1))
        add("P1.5: migration_audit external_ecosystems_verified = 2", lambda d: d["migration_audit"].__setitem__("external_ecosystems_verified", 2))
        add("P1.5: missing mandatory commercial section migration_audit", lambda d: d.pop("migration_audit", None))

        # --- ALL 10 Independent Checkpoint #3 Evaluator Mutations (Closure A — permanently locked in!) ---
        add("CP3 #1: ROI workflows -> empty list", lambda d: d["roi_benchmark"]["summary"].__setitem__("workflows", []))
        add("CP3 #2: ROI pricing -> empty object", lambda d: d["roi_benchmark"]["summary"].__setitem__("pricing", {}))
        add("CP3 #3: ROI overall_flat_rag -> empty object", lambda d: d["roi_benchmark"]["summary"].__setitem__("overall_flat_rag", {}))
        add("CP3 #4: ROI overall_net_savings_usd -> $9,999", lambda d: d["roi_benchmark"]["summary"].__setitem__("overall_net_savings_usd", 9999.0))
        add("CP3 #5: ROI total_telemetry_records -> 0", lambda d: d["roi_benchmark"]["summary"].__setitem__("total_telemetry_records", 0))
        add("CP3 #6: Contradiction temporal_correct -> 0", lambda d: d["contradiction_audit"].__setitem__("temporal_correct", 0))
        add("CP3 #7: Provenance external_recalls_checked -> 0", lambda d: d["provenance_audit"].__setitem__("external_recalls_checked", 0))
        add("CP3 #8: Provenance revoked_derived_count -> 0", lambda d: d["provenance_audit"].__setitem__("revoked_derived_count", 0))
        add("CP3 #9: Migration external_ecosystems -> empty list", lambda d: d["migration_audit"].__setitem__("external_ecosystems", []))
        add("CP3 #10: Migration imported_records -> 0", lambda d: d["migration_audit"].__setitem__("imported_records", 0))

        # --- Additional v1.2.1 deep commercial anti-vacuous & integrity mutations ---
        ver_parts = tuple(int(p) for p in ver.split(".")[:3] if p.isdigit())
        if ver_parts >= (1, 2, 1):
            add("v1.2.1 P1.1: filtered_page_assertions_passed < filtered_pages_checked", lambda d: d["inspection_100k"].__setitem__("filtered_page_assertions_passed", 50))
            add("v1.2.1 P1.1: full_mutation_lifecycle_verified = False", lambda d: d["inspection_100k"].__setitem__("full_mutation_lifecycle_verified", False))
            add("v1.2.1 P1.2: 4x4 confusion matrix disagrees with binary TP", lambda d: d["contradiction_audit"]["four_class_confusion_matrix"]["direct_contradiction"].update({"direct_contradiction": 30, "no_conflict": 5}))
            add("v1.2.1 P1.2: overlapping_reversal_isolated = False", lambda d: d["contradiction_audit"].__setitem__("overlapping_reversal_isolated", False))
            add("v1.2.1 P1.3: canonical_verification_enforced_on_import = False", lambda d: d["provenance_audit"].__setitem__("canonical_verification_enforced_on_import", False))
            add("v1.2.1 P1.3: revoked_import_blocked = False", lambda d: d["provenance_audit"].__setitem__("revoked_import_blocked", False))
            add("v1.2.1 P1.4: workflow llm_cost_usd tampered vs token×pricing", lambda d: d["roi_benchmark"]["summary"]["workflows"][0]["hive_mind"].__setitem__("llm_cost_usd", 0.01))
            add("v1.2.1 P1.5: vacuous edges_compared = 0", lambda d: d["migration_audit"].__setitem__("edges_compared", 0))
            add("v1.2.1 P1.5: weak_edge_and_timestamp_preserved = False", lambda d: d["migration_audit"].__setitem__("weak_edge_and_timestamp_preserved", False))
            add("v1.2.1 P1.5: full_scale_10k_rollback_verified = False", lambda d: d["migration_audit"].__setitem__("full_scale_10k_rollback_verified", False))

            # --- ALL 6 Checkpoint #3A Former Bypasses + Full CP3A Independent Mutation Set (Permanently Locked In!) ---
            add("CP3A #11 (former bypass): P1.1 fts_hits_before_delete = 100001 (> persisted_engrams)", lambda d: d["inspection_100k"].__setitem__("fts_hits_before_delete", 100_001))
            add("CP3A #13: P1.1 filtered_page_assertions_passed = 119 (< 120)", lambda d: d["inspection_100k"].__setitem__("filtered_page_assertions_passed", 119))
            add("CP3A #14: P1.2 4x4 direct->no_conflict = 0", lambda d: d["contradiction_audit"]["four_class_confusion_matrix"]["direct_contradiction"].__setitem__("no_conflict", 0))
            add("CP3A #15: P1.2 all_five_actions_verified = False", lambda d: d["contradiction_audit"].__setitem__("all_five_actions_verified", False))
            add("CP3A #16: P1.2 corpus_manifest_verified = False", lambda d: d["contradiction_audit"].__setitem__("corpus_manifest_verified", False))
            add("CP3A #17: P1.3 multigen_depth = 100", lambda d: d["provenance_audit"].__setitem__("multigen_depth", 100))
            add("CP3A #18 (former bypass): P1.3 revoked_sources_count = 1000 (with 3 primary)", lambda d: d["provenance_audit"].__setitem__("revoked_sources_count", 1000))
            add("CP3A #20 (former bypass): P1.4 workflows[0].flat_rag.mean_latency_ms = -1", lambda d: d["roi_benchmark"]["summary"]["workflows"][0]["flat_rag"].__setitem__("mean_latency_ms", -1))
            add("CP3A #21: P1.4 workflows[0].no_memory.total_cached_input_tokens = 99999999", lambda d: d["roi_benchmark"]["summary"]["workflows"][0]["no_memory"].__setitem__("total_cached_input_tokens", 99_999_999))
            add("CP3A #22 (former bypass): P1.4 duplicate workflow name 'architecture_continuity'", lambda d: d["roi_benchmark"]["summary"]["workflows"][1].__setitem__("workflow", "architecture_continuity"))
            add("CP3A #23: P1.4 matched_tasks_per_arm = 29", lambda d: d["roi_benchmark"].__setitem__("matched_tasks_per_arm", 29))
            add("CP3A #24 (former bypass): P1.5 secrets_blocked_on_export = 0 (missing positive control)", lambda d: d["migration_audit"].__setitem__("secrets_blocked_on_export", 0))
            add("CP3A #25 (former bypass): P1.5 elapsed_ms = -1", lambda d: d["migration_audit"].__setitem__("elapsed_ms", -1))
            add("CP3A #27: P1.5 edge_parity = 0.9", lambda d: d["migration_audit"].__setitem__("edge_parity", 0.9))
            add("CP3A #28: P1.5 bound_resume_verified = False", lambda d: d["migration_audit"].__setitem__("bound_resume_verified", False))
            add("CP3A #29: P1.5 canary_serialized_scan_leaks = 1", lambda d: d["migration_audit"].__setitem__("canary_serialized_scan_leaks", 1))
            add("v1.2.2 P1.4: pricing.hive_infra_usd_per_1k_ops = 999999.0", lambda d: d["roi_benchmark"]["summary"]["pricing"].__setitem__("hive_infra_usd_per_1k_ops", 999_999.0))
            add("v1.2.2 P1.4: methodology_note strips simulation caveat", lambda d: d["roi_benchmark"].__setitem__("methodology_note", "Audited third-party customer invoices"))
            add("v1.2.2 P1.4: pricing.effective_date non-ISO string", lambda d: d["roi_benchmark"]["summary"]["pricing"].__setitem__("effective_date", "not-a-date"))
            add("v1.2.2 P1.4: cost_per_successful_task_usd tampered", lambda d: d["roi_benchmark"]["summary"]["workflows"][0]["flat_rag"].__setitem__("cost_per_successful_task_usd", 99.0))

        if ver_parts >= (1, 2, 2):
            add("v1.2.2 P1.3: peer_cross_identity_blocked = False", lambda d: d["provenance_audit"].__setitem__("peer_cross_identity_blocked", False))
            add("v1.2.2 P1.5: exact_f32_bit_parity = False", lambda d: d["migration_audit"].__setitem__("exact_f32_bit_parity", False))
            add("v1.2.2 P1.5: all_seven_edge_types_verified = False", lambda d: d["migration_audit"].__setitem__("all_seven_edge_types_verified", False))
            add("v1.2.2 P1.5: edge_types_verified missing Shortcut (only 6 variants)", lambda d: d["migration_audit"].__setitem__("edge_types_verified", ["Associates", "Causes", "CoUseful", "Contradicts", "DerivedFrom", "Refines"]))
            add("v1.2.2 P1.5: one_ulp_mutation_rejected = False", lambda d: d["migration_audit"].__setitem__("one_ulp_mutation_rejected", False))
            add("v1.2.2 P1.5: legacy_unbound_resume_rejected = False", lambda d: d["migration_audit"].__setitem__("legacy_unbound_resume_rejected", False))
            add("v1.2.2 P1.5: fresh_nonzero_offset_rejected = False", lambda d: d["migration_audit"].__setitem__("fresh_nonzero_offset_rejected", False))
            add("v1.2.2 P1.5: cross_restart_resumed_remap_verified = False", lambda d: d["migration_audit"].__setitem__("cross_restart_resumed_remap_verified", False))
            add("v1.2.2 P1.5: exhaustive_rollback_ids_checked = 5 (sampled, not exhaustive)", lambda d: d["migration_audit"].__setitem__("exhaustive_rollback_ids_checked", 5))
            add("v1.2.2 P1.5: surviving_inbound_edges_cleaned = False", lambda d: d["migration_audit"].__setitem__("surviving_inbound_edges_cleaned", False))
            add("v1.2.2 P1.5: surviving_superseded_by_cleaned = False", lambda d: d["migration_audit"].__setitem__("surviving_superseded_by_cleaned", False))
            add("v1.2.2 P1.5: canary_records_planted = 0", lambda d: d["migration_audit"].__setitem__("canary_records_planted", 0))

            # --- ALL 9 Checkpoint #3B Independent Adversarial Mutations (N01-N09, Permanently Locked In!) ---
            add("CP3B N01: P1.1 fts_hits_before_delete = 2 (fixture expects unique canary == 1)", lambda d: d["inspection_100k"].__setitem__("fts_hits_before_delete", 2))
            add("CP3B N02: P1.2 precision = 1.0000000005 (> 1.0 domain violation)", lambda d: d["contradiction_audit"].__setitem__("precision", 1.0000000005))
            add("CP3B N03: P1.2 temporal_distinction_accuracy = 1.0000000005 (> 1.0 domain violation)", lambda d: d["contradiction_audit"].__setitem__("temporal_distinction_accuracy", 1.0000000005))
            add("CP3B N04: P1.2 no_conflict_specificity = 1.0000000005 (> 1.0 domain violation)", lambda d: d["contradiction_audit"].__setitem__("no_conflict_specificity", 1.0000000005))
            add("CP3B N05: P1.3 citation_support_accuracy = 1.0000000005 (> 1.0 domain violation)", lambda d: d["provenance_audit"].__setitem__("citation_support_accuracy", 1.0000000005))
            add("CP3B N06: P1.3 external_recalls_checked = 33 (> cited_memories_tested)", lambda d: d["provenance_audit"].__setitem__("external_recalls_checked", 33))
            add("CP3B N07: P1.4 pricing.effective_date = 2026-02-31 (impossible calendar date)", lambda d: d["roi_benchmark"]["summary"]["pricing"].__setitem__("effective_date", "2026-02-31"))
            add("CP3B N08: P1.5 edge_types_verified duplicate Refines (8 elements)", lambda d: d["migration_audit"]["edge_types_verified"].append("Refines"))
            add("CP3B N09: P1.5 edge_types_verified 7 JSON dict objects (must reject without TypeError)", lambda d: d["migration_audit"].__setitem__("edge_types_verified", [{} for _ in range(7)]))
            add("v1.2.3 P1.2: precision = 0.999999999 (1e-9 drift from exact 1.0)", lambda d: d["contradiction_audit"].__setitem__("precision", 0.999999999))
            add("v1.2.3 P1.4: pricing.effective_date = 2026-02-29 (non-leap year)", lambda d: d["roi_benchmark"]["summary"]["pricing"].__setitem__("effective_date", "2026-02-29"))
            add("v1.2.3 P1.4: pricing.cached_input > input_usd_per_1m_tokens", lambda d: d["roi_benchmark"]["summary"]["pricing"].__setitem__("cached_input_usd_per_1m_tokens", 9.0))
            add("v1.2.3 P1.4: overall_hive_mind.mean_latency_ms drift by 0.01ms", lambda d: d["roi_benchmark"]["summary"]["overall_hive_mind"].__setitem__("mean_latency_ms", d["roi_benchmark"]["summary"]["overall_hive_mind"]["mean_latency_ms"] + 0.01))
            add("v1.2.3 P1.5: contradictions_compared = 100001 (> round_trip_records)", lambda d: d["migration_audit"].__setitem__("contradictions_compared", 100_001))
            add("v1.2.3 P1.5: required_field_parity = 1.0000000005 (> 1.0)", lambda d: d["migration_audit"].__setitem__("required_field_parity", 1.0000000005))
            add("v1.2.3 core malformed member type: holdout.text_only_mrr_lift = 'bad'", lambda d: d["holdout"].__setitem__("text_only_mrr_lift", "bad"))
            add("v1.2.3 core malformed member type: holdout.categories[0].hive_structured = [1]", lambda d: d["holdout"]["categories"][0].__setitem__("hive_structured", [1]))

        if ver_parts >= (1, 2, 3):
            add("v1.2.3 P1.3: external_recalls_checked = 17 (fixture expects exact 16)", lambda d: d["provenance_audit"].__setitem__("external_recalls_checked", 17))
            add("v1.2.3 P1.3: manual_unknown_labeled = 9 (fixture expects exact 8)", lambda d: d["provenance_audit"].__setitem__("manual_unknown_labeled", 9))
            add("v1.2.3 P1.3: revoked_primary_count = 4 (!= revoked_sources_count)", lambda d: d["provenance_audit"].__setitem__("revoked_primary_count", 4))
            add("v1.2.3 P1.3: revoked_derived_count = 10 (!= rsc*multigen_depth)", lambda d: d["provenance_audit"].__setitem__("revoked_derived_count", 10))
            add("v1.2.3 P1.5: interleaved_cross_job_isolated = False", lambda d: d["migration_audit"].__setitem__("interleaved_cross_job_isolated", False))
            add("v1.2.3 P1.5: interleaved_reverse_rollback_verified = False", lambda d: d["migration_audit"].__setitem__("interleaved_reverse_rollback_verified", False))
            add("v1.2.3 P1.5: out_of_band_conflict_rejected = False", lambda d: d["migration_audit"].__setitem__("out_of_band_conflict_rejected", False))
            # --- ALL Checkpoint #3C Independent Security & Code Critic Regressions (F1, F2, C2) ---
            add("CP3C F1a: pricing.hive_infra_usd_per_1k_ops = 5e-324 (must reject without ZeroDivisionError)", lambda d: d["roi_benchmark"]["summary"]["pricing"].__setitem__("hive_infra_usd_per_1k_ops", 5e-324))
            add("CP3C F1b: overall_hive_mind.hive_operating_cost_usd = 1.7e308 (must reject without OverflowError)", lambda d: d["roi_benchmark"]["summary"]["overall_hive_mind"].__setitem__("hive_operating_cost_usd", 1.7e308))
            add("CP3C F1c: paired pricing=1e-300 + op_c=1e100 overflow (must reject cleanly)", lambda d: (d["roi_benchmark"]["summary"]["pricing"].__setitem__("hive_infra_usd_per_1k_ops", 1e-300), d["roi_benchmark"]["summary"]["workflows"][0]["hive_mind"].__setitem__("hive_operating_cost_usd", 1e100)))
            add("CP3C F2a: fabricated non-zero no_memory.hive_operating_cost_usd", lambda d: (d["roi_benchmark"]["summary"]["overall_no_memory"].__setitem__("hive_operating_cost_usd", 30.0), d["roi_benchmark"]["summary"]["overall_no_memory"].__setitem__("total_cost_usd", d["roi_benchmark"]["summary"]["overall_no_memory"]["llm_cost_usd"] + 30.0)))
            add("CP3C F2b: fabricated non-zero flat_rag.hive_operating_cost_usd", lambda d: d["roi_benchmark"]["summary"]["workflows"][0]["flat_rag"].__setitem__("hive_operating_cost_usd", 1.0))
            add("CP3C F2c: zero hive_operating_cost_usd on individual hive_mind workflow", lambda d: d["roi_benchmark"]["summary"]["workflows"][0]["hive_mind"].__setitem__("hive_operating_cost_usd", 0.0))
            add("CP3C C2a: omitted total_cached_input_tokens on ROI arm (no missing-as-zero)", lambda d: d["roi_benchmark"]["summary"]["overall_no_memory"].pop("total_cached_input_tokens", None))
            add("CP3C C2b: omitted total_embedding_tokens on ROI arm (no missing-as-zero)", lambda d: d["roi_benchmark"]["summary"]["overall_no_memory"].pop("total_embedding_tokens", None))
            add("CP3C C2c: spoofed contradiction_audit.corpus_path prefix /evil/conflicts_v1.2.0.json", lambda d: d["contradiction_audit"].__setitem__("corpus_path", "/evil/conflicts_v1.2.0.json"))
            # --- ALL Checkpoint #3D Independent Security Auditor Regressions (NEW-3, NEW-4) ---
            add("CP3D NEW-3: inflated roi_benchmark.matched_tasks_per_arm=3000 & total_telemetry_records=9000 vs 30 evaluated tasks", lambda d: (d["roi_benchmark"].__setitem__("matched_tasks_per_arm", 3000), d["roi_benchmark"]["summary"].__setitem__("total_telemetry_records", 9000)))
            add("CP3D NEW-4a: blind.overall_hive_text_only.mrr_at_5=10**308 & flat=-10**308 (must reject without OverflowError)", lambda d: (d["blind"]["overall_hive_text_only"].__setitem__("mrr_at_5", 10**308), d["blind"]["overall_flat_text_only"].__setitem__("mrr_at_5", -(10**308))))
            add("CP3D NEW-4b: provenance_audit.revoked_sources_count=4*10**4299 (must reject without int_max_str_digits ValueError)", lambda d: d["provenance_audit"].__setitem__("revoked_sources_count", 4 * (10**4299)))
            add("CP3D NEW-4c: roi_benchmark.matched_tasks_per_arm=5*10**4299 (must reject without int_max_str_digits ValueError)", lambda d: d["roi_benchmark"].__setitem__("matched_tasks_per_arm", 5 * (10**4299)))
            add("CP3D NEW-4d: traversal prefix ../../../corpus/conflicts_v1.2.0.json rejected cleanly", lambda d: d["contradiction_audit"].__setitem__("corpus_path", "../../../corpus/conflicts_v1.2.0.json"))

        if ver_parts >= (2, 0, 0) and "enterprise_rbac_audit" in valid_data:
            # --- v2.0.0 Enterprise & P2 Adversarial Mutations (20 targeted checks!) ---
            add("v2.0.0 E1: missing enterprise_rbac_audit section", lambda d: d.pop("enterprise_rbac_audit", None))
            add("v2.0.0 E1: roles_verified = 4 (< 5)", lambda d: d["enterprise_rbac_audit"].__setitem__("roles_verified", 4))
            add("v2.0.0 E1: query_token_vectors_rejected = 0 (query tokens allowed)", lambda d: d["enterprise_rbac_audit"].__setitem__("query_token_vectors_rejected", 0))
            add("v2.0.0 E1: api_key_revocation_ms = 1500.0 (>= 1000ms SLA)", lambda d: d["enterprise_rbac_audit"].__setitem__("api_key_revocation_ms", 1500.0))
            add("v2.0.0 E1: plaintext_key_leaks_in_sqlite = 1", lambda d: d["enterprise_rbac_audit"].__setitem__("plaintext_key_leaks_in_sqlite", 1))
            add("v2.0.0 E1: oidc_alg_none_and_expired_rejected = False", lambda d: d["enterprise_rbac_audit"].__setitem__("oidc_alg_none_and_expired_rejected", False))
            add("v2.0.0 E2: missing enterprise_multitenant_audit section", lambda d: d.pop("enterprise_multitenant_audit", None))
            add("v2.0.0 E2: cross_tenant_leaks = 1", lambda d: d["enterprise_multitenant_audit"].__setitem__("cross_tenant_leaks", 1))
            add("v2.0.0 E2: tenant_scoped_revocation_isolated = False", lambda d: d["enterprise_multitenant_audit"].__setitem__("tenant_scoped_revocation_isolated", False))
            add("v2.0.0 E3: sql_delete_trigger_blocked = False", lambda d: d["enterprise_audit_chain_audit"].__setitem__("sql_delete_trigger_blocked", False))
            add("v2.0.0 E3: tamper_vectors_detected = 3 (< 4)", lambda d: d["enterprise_audit_chain_audit"].__setitem__("tamper_vectors_detected", 3))
            add("v2.0.0 P2.1: enrolled_nodes = 999 (< 1000)", lambda d: d["enterprise_fleet_1k"].__setitem__("enrolled_nodes", 999))
            add("v2.0.0 P2.1: drifted_nodes_detected = 99 (!= 100)", lambda d: d["enterprise_fleet_1k"].__setitem__("drifted_nodes_detected", 99))
            add("v2.0.0 P2.1: revoked_nodes_rejected = 9 (!= 10)", lambda d: d["enterprise_fleet_1k"].__setitem__("revoked_nodes_rejected", 9))
            add("v2.0.0 P2.1: heartbeat_p95_ms = 30.0 (> 25ms)", lambda d: d["enterprise_fleet_1k"].__setitem__("heartbeat_p95_ms", 30.0))
            add("v2.0.0 P2.2: k_anonymity_enforced = 4 (< 5)", lambda d: d["enterprise_learning_analytics_audit"].__setitem__("k_anonymity_enforced", 4))
            add("v2.0.0 P2.2: small_cohort_leaks = 1", lambda d: d["enterprise_learning_analytics_audit"].__setitem__("small_cohort_leaks", 1))
            add("v2.0.0 P2.2: revoked_or_deleted_leaks = 1", lambda d: d["enterprise_learning_analytics_audit"].__setitem__("revoked_or_deleted_leaks", 1))
            add("v2.0.0 P2.3: tampered_sig_rejected = False", lambda d: d["enterprise_marketplace_metrics_audit"].__setitem__("tampered_sig_rejected", False))
            add("v2.0.0 P2.3: metrics_rbac_enforced = False", lambda d: d["enterprise_marketplace_metrics_audit"].__setitem__("metrics_rbac_enforced", False))

    results = []
    for name, mutated in cases:
        errs = mod.validate_evidence(mutated, ver, manifest, 100_000, corpus_specs=corpus_specs)
        results.append((name, errs))
    return results


def run_invariant_property_tests(valid_data: dict, ver: str, manifest: dict, corpus_specs: dict):
    """Independently generated boundary & randomized invariant property tests (not a static mutation list)."""
    rng = random.Random(20261213)
    N = valid_data["e2e_http"]["measured_queries"]
    i50 = mod.rust_percentile_index(N, 0.50)
    i95 = mod.rust_percentile_index(N, 0.95)
    i99 = mod.rust_percentile_index(N, 0.99)

    # 1. Exact S_min == T_total boundary MUST PASS; S_min == T_total + 2.0ms MUST FAIL
    # Construct exact feasible distribution sitting right on S_min:
    # first i50 queries = 0.001ms, next (i95-i50) = 1.0ms, next (i99-i95) = 2.0ms, next (N-1-i99) = 3.0ms, last = 10.0ms
    p50, p95, p99, mx = 1.0, 2.0, 3.0, 10.0
    s_min = (i95 - i50) * p50 + (i99 - i95) * p95 + ((N - 1) - i99) * p99 + mx
    qps_exact = 1000.0 * N / s_min
    ok_bnd = copy.deepcopy(valid_data)
    ok_bnd["scale"][0].update({"p50_ms": p50, "p95_ms": p95, "p99_ms": p99, "max_ms": mx, "qps": qps_exact})
    errs_ok = mod.validate_evidence(ok_bnd, ver, manifest, 100_000, corpus_specs=corpus_specs)
    assert errs_ok == [], f"Exact feasible S_min==T_total boundary should pass, got: {errs_ok}"

    bad_bnd = copy.deepcopy(ok_bnd)
    # Increase max_ms by 2.0ms so S_min exceeds T_total + eps_low (~0.12ms)
    bad_bnd["scale"][0]["max_ms"] = mx + 2.0
    errs_bad = mod.validate_evidence(bad_bnd, ver, manifest, 100_000, corpus_specs=corpus_specs)
    assert any("S_min" in e for e in errs_bad), f"S_min > T_total + eps_low must fail, got: {errs_bad}"

    # 1b. Exact legitimate producer-cap boundary (qps = 1e6 * N, consistent scale timings) MUST PASS
    #     and 1 ULP above producer cap MUST FAIL; isolated validate_latency_and_qps(10**303 / 10**400) MUST FAIL cleanly!
    cap_qps = 1_000_000.0 * float(N)
    cap_lat = 1000.0 / 1_000_000.0 / float(N) * float(N)  # T_total = 0.001ms; uniform 0.001ms/N per query -> S_max == T_total
    uniform_lat = (1000.0 * float(N) / cap_qps) / float(N)  # 5e-6 ms for N=200
    ok_cap = copy.deepcopy(valid_data)
    ok_cap["scale"][0].update({
        "p50_ms": uniform_lat,
        "p95_ms": uniform_lat,
        "p99_ms": uniform_lat,
        "max_ms": uniform_lat,
        "qps": cap_qps,
    })
    errs_cap = mod.validate_evidence(ok_cap, ver, manifest, 100_000, corpus_specs=corpus_specs)
    assert errs_cap == [], f"Exact legitimate producer-cap boundary should pass, got: {errs_cap}"

    over_cap = copy.deepcopy(ok_cap)
    over_cap["scale"][0]["qps"] = math.nextafter(cap_qps, math.inf)
    errs_over_cap = mod.validate_evidence(over_cap, ver, manifest, 100_000, corpus_specs=corpus_specs)
    assert len(errs_over_cap) > 0, "1 ULP above producer QPS cap MUST fail"

    iso_errs_303 = []
    mod.validate_latency_and_qps(10**303, 1.0, 2.0, 3.0, 4.0, 500.0, "isolated_303", iso_errs_303)
    assert len(iso_errs_303) > 0, "Isolated validate_latency_and_qps(10**303) MUST fail cleanly"
    iso_errs_400 = []
    mod.validate_latency_and_qps(10**400, 1.0, 2.0, 3.0, 4.0, 10**400, "isolated_400", iso_errs_400)
    assert len(iso_errs_400) > 0, "Isolated validate_latency_and_qps(10**400) MUST fail cleanly without OverflowError"

    # 2. 25 randomly generated genuine serial latency distributions MUST ALL PASS (across microsecond to millisecond scales)
    for trial in range(25):
        scale_factor = 0.01 if trial < 5 else 1.0
        samples = sorted(
            scale_factor * (rng.uniform(0.2, 4.0) + (rng.uniform(0.0, 8.0) if rng.random() < 0.05 else 0.0))
            for _ in range(N)
        )
        overhead_ms = rng.uniform(0.0, 0.08 * sum(samples))
        t_tot = sum(samples) + overhead_ms
        qps = 1000.0 * N / t_tot
        cand = copy.deepcopy(valid_data)
        cand["scale"][1].update({
            "p50_ms": samples[i50],
            "p95_ms": samples[i95],
            "p99_ms": samples[i99],
            "max_ms": samples[-1],
            "qps": qps,
        })
        e = mod.validate_evidence(cand, ver, manifest, 100_000, corpus_specs=corpus_specs)
        assert e == [], f"Random genuine serial run #{trial} failed: {e}"

    # 3. 25 independently perturbed infeasible serial timing combinations MUST ALL REJECT
    for trial in range(25):
        cand = copy.deepcopy(valid_data)
        target = cand["scale"][trial % len(cand["scale"])]
        t_tot = 1000.0 * target["measured_queries"] / target["qps"]
        mode = trial % 5
        if mode == 0:
            # max_ms > T_total
            target["max_ms"] = t_tot + rng.uniform(5.0, 5000.0)
        elif mode == 1:
            # Collective quantile excess while max_ms < T_total
            cur_smin = (i95 - i50) * target["p50_ms"] + (i99 - i95) * target["p95_ms"] + ((N - 1) - i99) * target["p99_ms"] + target["max_ms"]
            extra = (t_tot - cur_smin) + rng.uniform(5.0, 50.0)
            target["max_ms"] = target["max_ms"] + extra
        elif mode == 2:
            # Inflated p95/p99/max collectively exceeding T_total
            bump = (t_tot / max(1, (N - i95))) + 1.0
            target["p95_ms"] = bump
            target["p99_ms"] = bump + 0.5
            target["max_ms"] = bump + 1.0
        elif mode == 3:
            # Inflated QPS violating S_min
            target["qps"] = target["qps"] * rng.uniform(2.5, 10.0)
        else:
            # Artificially tiny QPS violating S_max upper bound
            target["qps"] = rng.uniform(0.05, 5.0)
        e = mod.validate_evidence(cand, ver, manifest, 100_000, corpus_specs=corpus_specs)
        assert len(e) > 0, f"Infeasible generated timing trial #{trial} (mode={mode}) was NOT rejected!"

    # 4. Malformed JSON member-type robustness checks (MUST return structured errors, NEVER raise!)
    malformed_type_samples = [None, True, False, 0, -1, 1.5, "", "bad", [], {}, [{}]]
    type_targets = [
        ("inspection_100k", "fts_hits_before_delete"),
        ("contradiction_audit", "four_class_confusion_matrix"),
        ("provenance_audit", "external_recalls_checked"),
        ("roi_benchmark", "summary"),
        ("migration_audit", "edge_types_verified"),
        ("migration_audit", "external_ecosystems"),
        ("enterprise_rbac_audit", "roles_verified"),
        ("enterprise_multitenant_audit", "tenants_tested"),
        ("enterprise_audit_chain_audit", "tamper_vectors_detected"),
        ("enterprise_fleet_1k", "enrolled_nodes"),
        ("enterprise_learning_analytics_audit", "k_anonymity_enforced"),
        ("enterprise_marketplace_metrics_audit", "metrics_series_checked"),
    ]
    type_checks = 0
    for sec, key in type_targets:
        if sec not in valid_data:
            continue
        for bad_val in malformed_type_samples:
            cand = copy.deepcopy(valid_data)
            cand[sec][key] = copy.deepcopy(bad_val)
            e = mod.validate_evidence(cand, ver, manifest, 100_000, corpus_specs=corpus_specs)
            assert isinstance(e, list) and len(e) > 0, (
                f"Malformed member type {sec}.{key}={bad_val!r} was not rejected cleanly!"
            )
            type_checks += 1
    # Top-level non-dict JSON roots must also fail cleanly without raising
    for top_bad in ([], "str", 123, None, True):
        e = mod.validate_evidence(top_bad, ver, manifest, 100_000, corpus_specs=corpus_specs)
        assert isinstance(e, list) and len(e) > 0, f"Malformed top-level {top_bad!r} not rejected!"
        type_checks += 1

    return 56 + type_checks  # 6 boundary/isolated + 25 valid + 25 invalid + malformed-type checks


def main():
    benchmarks_dir = os.path.join(REPO_ROOT, "benchmarks")
    manifest = mod.load_manifest(os.path.join(benchmarks_dir, "MANIFEST.sha256"))
    corpus_specs = mod.load_corpus_specs(benchmarks_dir, manifest)
    base = make_valid_fixture(manifest, corpus_specs, "2.0.2")

    results = run_all_adversarial_mutations(base, "2.0.2", manifest, corpus_specs)
    total_checks = 1 + len(results)
    errs = mod.validate_evidence(base, "2.0.2", manifest, 100_000, corpus_specs=corpus_specs, expected_queries=200)
    assert errs == [], f"Valid v2.0.2 fixture failed: {errs}"
    print(f"[1/{total_checks} PASS] Valid complete consistent v2.0.2 fixture accepted (37 canonical gates)")

    # Confirm backward-compatibility with historical v1.1.8 (22 gates), v1.2.0–v1.2.6 (31 gates), v2.0.0–v2.0.1 (37 gates) formats
    for hist_ver in ("1.1.8", "1.2.0", "1.2.1", "1.2.2", "1.2.3", "1.2.4", "1.2.5", "1.2.6", "2.0.0", "2.0.1"):
        hist_base = make_valid_fixture(manifest, corpus_specs, hist_ver)
        hist_errs = mod.validate_evidence(hist_base, hist_ver, manifest, 100_000, corpus_specs=corpus_specs, expected_queries=200)
        assert hist_errs == [], f"Backward-compatible v{hist_ver} fixture failed: {hist_errs}"

    for idx, (name, mut_errs) in enumerate(results, start=2):
        assert len(mut_errs) > 0, f"Malformed fixture #{idx-1} ('{name}') WAS INCORRECTLY ACCEPTED!"
        print(f"[{idx}/{total_checks} PASS] Malformed #{idx-1}: {name} rejected ({len(mut_errs)} err)")

    prop_count = run_invariant_property_tests(base, "2.0.2", manifest, corpus_specs)
    print(
        f"ALL {total_checks} FIXTURE CHECKS (1 valid v2.0.2 + v1.1.8-v2.0.1 compat + {len(results)} malformed) + "
        f"{prop_count} INVARIANT/BOUNDARY/TYPE-SAFETY PROPERTY CHECKS PASSED!"
    )


if __name__ == "__main__":
    main()
