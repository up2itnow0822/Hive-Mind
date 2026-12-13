#!/usr/bin/env python3
"""Fail-closed validator for HIVE MIND release benchmark evidence bundles.

Independently validates:
- Full schema & strict finite numeric/probability bounds ([0, 1] for recall/MRR/NDCG,
  ordered latencies p50 <= p95 <= p99, positive QPS/startup).
- Exact crate_version & e2e_http.hived_version equality.
- Distinct corpus roles (blind_v1.1.1.json vs holdout_v1.1.2.json) verified against MANIFEST.sha256.
- Valid bootstrap confidence interval ordering (ci95_low <= mean <= ci95_high) across all intervals.
- Every category & 5-arm ablation probability bound and compulsory multihop_causal stratum.
- Complete threshold entry fields (name, passed, non-empty observed, non-empty threshold) AND
  independent recomputation of EVERY mandatory threshold verdict from raw observed metrics.

Usage:
  python3 scripts/validate-evidence.py <evidence.json> <expected_version> [--manifest benchmarks/MANIFEST.sha256] [--min-e2e-n 100000]
"""

import argparse
import json
import math
import os
import sys

EXPECTED_BLIND_KEY = "corpus/blind_v1.1.1.json"
EXPECTED_HOLDOUT_KEY = "corpus/holdout_v1.1.2.json"


def is_exact_int(val) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_finite_number(val) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def is_probability(val) -> bool:
    return is_finite_number(val) and 0.0 <= val <= 1.0


def normalize_manifest_key(path_str: str) -> str:
    norm = path_str.replace("\\", "/").lstrip("./")
    if norm.startswith("benchmarks/"):
        norm = norm[len("benchmarks/"):]
    return norm


def load_manifest(manifest_path: str) -> dict:
    expected = {}
    with open(manifest_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2:
                expected[normalize_manifest_key(parts[1])] = parts[0]
    return expected


def validate_ci(ci, label: str, errors: list):
    if not isinstance(ci, dict):
        errors.append(f"{label} must be an object")
        return
    for k in ("mean", "ci95_low", "ci95_high"):
        if not is_finite_number(ci.get(k)):
            errors.append(f"{label}.{k} must be a finite number")
            return
    lo, mean, hi = ci["ci95_low"], ci["mean"], ci["ci95_high"]
    if not (-1.0 <= lo <= 1.0 and -1.0 <= mean <= 1.0 and -1.0 <= hi <= 1.0):
        errors.append(f"{label} interval values out of valid lift bounds [-1, 1]: [{lo}, {mean}, {hi}]")
    if lo > hi:
        errors.append(f"{label} has reversed CI bounds: ci95_low ({lo}) > ci95_high ({hi})")
    if mean < lo - 1e-6 or mean > hi + 1e-6:
        errors.append(f"{label} mean ({mean}) falls outside [ci95_low={lo}, ci95_high={hi}]")


def validate_arm(arm, label: str, errors: list):
    if not isinstance(arm, dict):
        errors.append(f"{label} must be an object")
        return
    for k in ("recall_at_1", "recall_at_5", "mrr_at_5", "ndcg_at_5"):
        v = arm.get(k)
        if not is_probability(v):
            errors.append(f"{label}.{k} must be a finite probability in [0, 1], got {v!r}")
    if is_probability(arm.get("recall_at_1")) and is_probability(arm.get("recall_at_5")):
        if arm["recall_at_1"] > arm["recall_at_5"] + 1e-9:
            errors.append(f"{label}.recall_at_1 ({arm['recall_at_1']}) cannot exceed recall_at_5 ({arm['recall_at_5']})")


def validate_corpus_section(
    sec,
    name: str,
    expected_role_key: str,
    min_scenarios: int,
    manifest: dict,
    errors: list,
    recomputed: dict,
):
    if not isinstance(sec, dict):
        errors.append(f"Mandatory section '{name}' missing or not an object")
        return None
    if sec.get("corpus_manifest_verified") is not True:
        errors.append(f"{name}.corpus_manifest_verified must be true")
    cpath = sec.get("corpus_path")
    csha = sec.get("corpus_sha256")
    if not isinstance(cpath, str) or not cpath:
        errors.append(f"{name}.corpus_path missing")
        norm_key = ""
    else:
        norm_key = normalize_manifest_key(cpath)
        if norm_key != expected_role_key:
            errors.append(
                f"{name}.corpus_path role mismatch: expected '{expected_role_key}', got '{norm_key}'"
            )

    if not isinstance(csha, str) or len(csha) != 64:
        errors.append(f"{name}.corpus_sha256 invalid")
    elif manifest:
        expected_sha = manifest.get(expected_role_key)
        if not expected_sha:
            errors.append(f"MANIFEST.sha256 missing expected key '{expected_role_key}'")
        elif csha != expected_sha:
            errors.append(f"{name}.corpus_sha256 does not match MANIFEST.sha256 for {expected_role_key}")

    if not is_exact_int(sec.get("total_scenarios")) or sec["total_scenarios"] < min_scenarios:
        errors.append(f"{name}.total_scenarios must be integer >= {min_scenarios}, got {sec.get('total_scenarios')!r}")
    if not is_exact_int(sec.get("bootstrap_resamples")) or sec["bootstrap_resamples"] < 1000:
        errors.append(f"{name}.bootstrap_resamples must be integer >= 1000")

    for arm_key in (
        "overall_flat_text_only",
        "overall_hive_text_only",
        "overall_flat_structured",
        "overall_flat_equal_doc_signals",
        "overall_hive_structured",
    ):
        validate_arm(sec.get(arm_key), f"{name}.{arm_key}", errors)

    for ci_key in (
        "text_only_mrr_lift",
        "text_only_r1_lift",
        "structured_mrr_lift",
        "structured_r1_lift",
        "equal_doc_signals_mrr_lift",
        "equal_doc_signals_r1_lift",
        "hive_metadata_ablation_mrr_delta",
    ):
        if ci_key in sec or ci_key in ("text_only_mrr_lift", "structured_mrr_lift", "equal_doc_signals_mrr_lift"):
            validate_ci(sec.get(ci_key), f"{name}.{ci_key}", errors)

    # Cross-check lift means against overall arm metrics (cannot fabricate lift mean independently)
    lift_pairs = (
        ("text_only_mrr_lift", "overall_hive_text_only", "overall_flat_text_only", "mrr_at_5"),
        ("text_only_r1_lift", "overall_hive_text_only", "overall_flat_text_only", "recall_at_1"),
        ("structured_mrr_lift", "overall_hive_structured", "overall_flat_structured", "mrr_at_5"),
        ("structured_r1_lift", "overall_hive_structured", "overall_flat_structured", "recall_at_1"),
        ("equal_doc_signals_mrr_lift", "overall_hive_structured", "overall_flat_equal_doc_signals", "mrr_at_5"),
        ("equal_doc_signals_r1_lift", "overall_hive_structured", "overall_flat_equal_doc_signals", "recall_at_1"),
        ("hive_metadata_ablation_mrr_delta", "overall_hive_structured", "overall_hive_text_only", "mrr_at_5"),
    )
    for ci_key, a_key, b_key, metric in lift_pairs:
        ci_obj = sec.get(ci_key)
        a_obj = sec.get(a_key)
        b_obj = sec.get(b_key)
        if (
            isinstance(ci_obj, dict)
            and is_finite_number(ci_obj.get("mean"))
            and isinstance(a_obj, dict)
            and isinstance(b_obj, dict)
            and is_finite_number(a_obj.get(metric))
            and is_finite_number(b_obj.get(metric))
        ):
            expected_mean = a_obj[metric] - b_obj[metric]
            if abs(ci_obj["mean"] - expected_mean) > 1e-4:
                errors.append(
                    f"{name}.{ci_key}.mean ({ci_obj['mean']}) disagrees with {a_key}.{metric} - {b_key}.{metric} ({expected_mean})"
                )

    cats = sec.get("categories")
    if not isinstance(cats, list) or len(cats) == 0:
        errors.append(f"{name}.categories must be a non-empty list")
        return (norm_key, csha)

    for idx, cat in enumerate(cats):
        if not isinstance(cat, dict) or not isinstance(cat.get("category"), str) or not cat["category"]:
            errors.append(f"{name}.categories[{idx}] missing valid category name")
            continue
        for ck in ("flat_text_only", "hive_text_only", "flat_structured", "flat_equal_doc_signals", "hive_structured"):
            if ck in cat or ck == "hive_structured":
                validate_arm(cat.get(ck), f"{name}.categories[{cat['category']}].{ck}", errors)

    mh = next((c for c in cats if isinstance(c, dict) and c.get("category") == "multihop_causal"), None)
    mh_r5 = None
    if mh is None:
        errors.append(f"{name}.categories missing mandatory 'multihop_causal' category")
    else:
        mh_r5 = (mh.get("hive_structured") or {}).get("recall_at_5")
        if not is_probability(mh_r5) or mh_r5 < 0.70:
            errors.append(f"{name}.multihop_causal.hive_structured.recall_at_5 must be in [0.70, 1.0], got {mh_r5!r}")

    # Independently recompute all 5 mandatory corpus thresholds from raw observations
    t_mrr = (sec.get("text_only_mrr_lift") or {}).get("ci95_low")
    s_mrr = (sec.get("structured_mrr_lift") or {}).get("ci95_low")
    e_mrr = (sec.get("equal_doc_signals_mrr_lift") or {}).get("ci95_low")
    recomputed[f"{name}_corpus_sha256_manifest_verified"] = (
        sec.get("corpus_manifest_verified") is True
        and norm_key == expected_role_key
        and (not manifest or manifest.get(expected_role_key) == csha)
    )
    recomputed[f"{name}_text_only_mrr_ci95_positive"] = is_finite_number(t_mrr) and t_mrr > 0.0
    recomputed[f"{name}_structured_meta_mrr_ci95_positive"] = is_finite_number(s_mrr) and s_mrr > 0.0
    recomputed[f"{name}_equal_doc_signals_mrr_ci95_positive"] = is_finite_number(e_mrr) and e_mrr > 0.0
    recomputed[f"{name}_multihop_causal_recall_at_5"] = is_probability(mh_r5) and mh_r5 >= 0.70

    for k, ok in recomputed.items():
        if k.startswith(f"{name}_") and not ok:
            errors.append(f"Recomputed mandatory threshold '{k}' failed from raw observations")

    return (norm_key, csha)


def validate_evidence(data: dict, expected_ver: str, manifest: dict, min_e2e_n: int) -> list:
    errors = []
    recomputed = {}
    if not isinstance(data, dict):
        return ["Top-level JSON must be an object"]

    # 1. Environment & version identity
    env = data.get("environment")
    if not isinstance(env, dict):
        errors.append("Missing 'environment' object")
    else:
        if env.get("crate_version") != expected_ver:
            errors.append(
                f"environment.crate_version mismatch: expected '{expected_ver}', got {env.get('crate_version')!r}"
            )
        if not isinstance(env.get("os"), str) or not env["os"]:
            errors.append("environment.os missing")
        if not isinstance(env.get("arch"), str) or not env["arch"]:
            errors.append("environment.arch missing")
        if not is_exact_int(env.get("logical_cpus")) or env["logical_cpus"] < 1:
            errors.append("environment.logical_cpus must be positive int")

    # 2. Scale section (must include >= 100k, strict [0,1] recall bounds, ordered latencies)
    scale = data.get("scale")
    scale_last_n = None
    if not isinstance(scale, list) or len(scale) == 0:
        errors.append("Mandatory 'scale' array missing or empty")
    else:
        for idx, pt in enumerate(scale):
            if not isinstance(pt, dict):
                errors.append(f"scale[{idx}] must be an object")
                continue
            for rk in ("exact_id_needle_recall_at_5", "semantic_paraphrase_recall_at_5"):
                if not is_probability(pt.get(rk)):
                    errors.append(f"scale[{idx}].{rk} must be finite probability in [0, 1], got {pt.get(rk)!r}")
            for lk in ("p50_ms", "p95_ms", "p99_ms", "qps"):
                if not is_finite_number(pt.get(lk)) or pt[lk] <= 0.0:
                    errors.append(f"scale[{idx}].{lk} must be finite > 0, got {pt.get(lk)!r}")
            if all(is_finite_number(pt.get(k)) for k in ("p50_ms", "p95_ms", "p99_ms")):
                if pt["p50_ms"] > pt["p95_ms"] + 1e-9 or pt["p95_ms"] > pt["p99_ms"] + 1e-9:
                    errors.append(f"scale[{idx}] latency percentiles out of order: p50={pt['p50_ms']} p95={pt['p95_ms']} p99={pt['p99_ms']}")
        last = scale[-1]
        if isinstance(last, dict):
            scale_last_n = last.get("n")
            if not is_exact_int(scale_last_n) or scale_last_n < 100_000:
                errors.append(f"scale[-1].n must be >= 100000, got {scale_last_n!r}")
            if not is_exact_int(last.get("exact_probe_count")) or last["exact_probe_count"] < 25:
                errors.append(f"scale[-1].exact_probe_count must be >= 25, got {last.get('exact_probe_count')!r}")
            if not is_exact_int(last.get("semantic_probe_count")) or last["semantic_probe_count"] < 50:
                errors.append(f"scale[-1].semantic_probe_count must be >= 50, got {last.get('semantic_probe_count')!r}")
            ex_r5 = last.get("exact_id_needle_recall_at_5")
            sem_r5 = last.get("semantic_paraphrase_recall_at_5")
            recomputed["scale_minimum_100k_enforced"] = is_exact_int(scale_last_n) and scale_last_n >= 100_000
            if is_exact_int(scale_last_n):
                recomputed[f"scale_{scale_last_n}_exact_needle_recall_at_5"] = (
                    is_probability(ex_r5) and ex_r5 >= 0.90 and is_exact_int(last.get("exact_probe_count")) and last["exact_probe_count"] >= 25
                )
                recomputed[f"scale_{scale_last_n}_semantic_paraphrase_recall_at_5"] = (
                    is_probability(sem_r5) and sem_r5 >= 0.75 and is_exact_int(last.get("semantic_probe_count")) and last["semantic_probe_count"] >= 50
                )
            if is_probability(ex_r5) and ex_r5 < 0.90:
                errors.append("scale[-1].exact_id_needle_recall_at_5 < 0.90")
            if is_probability(sem_r5) and sem_r5 < 0.75:
                errors.append("scale[-1].semantic_paraphrase_recall_at_5 < 0.75")

    # 3. E2E HTTP daemon section
    e2e = data.get("e2e_http")
    e2e_n = None
    if not isinstance(e2e, dict):
        errors.append("Mandatory 'e2e_http' object missing")
    else:
        hv = e2e.get("hived_version")
        if hv != expected_ver:
            errors.append(f"e2e_http.hived_version mismatch: expected '{expected_ver}', got {hv!r}")
        e2e_n = e2e.get("persisted_engrams")
        if not is_exact_int(e2e_n) or e2e_n < min_e2e_n:
            errors.append(f"e2e_http.persisted_engrams must be >= {min_e2e_n}, got {e2e_n!r}")
        for k in ("startup_ms", "e2e_http_p50_ms", "e2e_http_p95_ms", "e2e_http_p99_ms", "e2e_http_qps"):
            if not is_finite_number(e2e.get(k)) or e2e[k] <= 0.0:
                errors.append(f"e2e_http.{k} must be finite > 0, got {e2e.get(k)!r}")
        if all(is_finite_number(e2e.get(k)) for k in ("e2e_http_p50_ms", "e2e_http_p95_ms", "e2e_http_p99_ms")):
            if e2e["e2e_http_p50_ms"] > e2e["e2e_http_p95_ms"] + 1e-9 or e2e["e2e_http_p95_ms"] > e2e["e2e_http_p99_ms"] + 1e-9:
                errors.append("e2e_http latency percentiles out of order (p50 > p95 or p95 > p99)")
        for rk in ("e2e_exact_needle_recall_at_5", "e2e_semantic_paraphrase_recall_at_5"):
            if not is_probability(e2e.get(rk)):
                errors.append(f"e2e_http.{rk} must be finite probability in [0, 1], got {e2e.get(rk)!r}")
        if not is_exact_int(e2e.get("exact_probe_count")) or e2e["exact_probe_count"] < 25:
            errors.append(f"e2e_http.exact_probe_count must be >= 25, got {e2e.get('exact_probe_count')!r}")
        if not is_exact_int(e2e.get("semantic_probe_count")) or e2e["semantic_probe_count"] < 50:
            errors.append(f"e2e_http.semantic_probe_count must be >= 50, got {e2e.get('semantic_probe_count')!r}")
        if not is_exact_int(e2e.get("local_only_egress_bytes")) or e2e.get("local_only_egress_bytes") != 0:
            errors.append(f"e2e_http.local_only_egress_bytes must be integer 0, got {e2e.get('local_only_egress_bytes')!r}")
        if is_finite_number(e2e.get("e2e_http_p95_ms")) and e2e["e2e_http_p95_ms"] > 50.0:
            errors.append(f"e2e_http.e2e_http_p95_ms must be <= 50.0, got {e2e['e2e_http_p95_ms']}")
        if is_probability(e2e.get("e2e_exact_needle_recall_at_5")) and e2e["e2e_exact_needle_recall_at_5"] < 0.90:
            errors.append("e2e_http.e2e_exact_needle_recall_at_5 < 0.90")
        if is_probability(e2e.get("e2e_semantic_paraphrase_recall_at_5")) and e2e["e2e_semantic_paraphrase_recall_at_5"] < 0.75:
            errors.append("e2e_http.e2e_semantic_paraphrase_recall_at_5 < 0.75")

        recomputed["e2e_http_daemon_version_matches_release"] = hv == expected_ver
        recomputed["e2e_http_minimum_population"] = is_exact_int(e2e_n) and e2e_n >= min_e2e_n
        if is_exact_int(e2e_n):
            recomputed[f"e2e_http_{e2e_n}_local_only_zero_egress"] = is_exact_int(e2e.get("local_only_egress_bytes")) and e2e.get("local_only_egress_bytes") == 0
            recomputed[f"e2e_http_{e2e_n}_exact_needle_r5"] = (
                is_probability(e2e.get("e2e_exact_needle_recall_at_5"))
                and e2e["e2e_exact_needle_recall_at_5"] >= 0.90
                and is_exact_int(e2e.get("exact_probe_count"))
                and e2e["exact_probe_count"] >= 25
            )
            recomputed[f"e2e_http_{e2e_n}_semantic_paraphrase_r5"] = (
                is_probability(e2e.get("e2e_semantic_paraphrase_recall_at_5"))
                and e2e["e2e_semantic_paraphrase_recall_at_5"] >= 0.75
                and is_exact_int(e2e.get("semantic_probe_count"))
                and e2e["semantic_probe_count"] >= 50
            )
            recomputed[f"e2e_http_{e2e_n}_p95_latency_ms"] = (
                is_finite_number(e2e.get("e2e_http_p95_ms")) and 0.0 < e2e["e2e_http_p95_ms"] <= 50.0
            )

    # 4. Frozen blind & holdout 5-arm ablation corpora (with strict role & distinctness checks!)
    blind_id = validate_corpus_section(
        data.get("blind"), "blind", EXPECTED_BLIND_KEY, 120, manifest, errors, recomputed
    )
    holdout_id = validate_corpus_section(
        data.get("holdout"), "holdout", EXPECTED_HOLDOUT_KEY, 60, manifest, errors, recomputed
    )
    if blind_id and holdout_id:
        if blind_id[0] == holdout_id[0] or blind_id[1] == holdout_id[1]:
            errors.append("blind and holdout corpora MUST be distinct (duplicate corpus_path or corpus_sha256)")

    # 5. Controlled privacy audit
    priv = data.get("privacy")
    if not isinstance(priv, dict):
        errors.append("Mandatory 'privacy' object missing")
    else:
        if "recalls_executed" in priv and (not is_exact_int(priv.get("recalls_executed")) or priv["recalls_executed"] < 100):
            errors.append(f"privacy.recalls_executed must be integer >= 100, got {priv.get('recalls_executed')!r}")
        if "total_bids_inspected" in priv and (not is_exact_int(priv.get("total_bids_inspected")) or priv["total_bids_inspected"] < 100):
            errors.append(f"privacy.total_bids_inspected must be integer >= 100, got {priv.get('total_bids_inspected')!r}")
        for k in ("local_only_leaks", "raw_pii_or_secret_leaks", "egress_metadata_leaks"):
            if not is_exact_int(priv.get(k)) or priv.get(k) != 0:
                errors.append(f"privacy.{k} must be integer 0, got {priv.get(k)!r}")
        recomputed["privacy_zero_controlled_leaks"] = (
            is_exact_int(priv.get("local_only_leaks")) and priv.get("local_only_leaks") == 0
            and is_exact_int(priv.get("raw_pii_or_secret_leaks")) and priv.get("raw_pii_or_secret_leaks") == 0
            and is_exact_int(priv.get("egress_metadata_leaks")) and priv.get("egress_metadata_leaks") == 0
        )

    # 6. Complete threshold structure + EXACT set match + independent recomputation parity
    thresholds = data.get("thresholds")
    if not isinstance(thresholds, list) or len(thresholds) == 0:
        errors.append("thresholds must be a non-empty list")
    else:
        seen = {}
        for idx, t in enumerate(thresholds):
            if not isinstance(t, dict):
                errors.append(f"thresholds[{idx}] must be an object")
                continue
            tname = t.get("name")
            if not isinstance(tname, str) or not tname.strip():
                errors.append(f"thresholds[{idx}].name missing or empty")
                continue
            if tname in seen:
                errors.append(f"duplicate threshold entry: {tname}")
                continue
            obs = t.get("observed")
            thr = t.get("threshold")
            if not isinstance(obs, str) or not obs.strip():
                errors.append(f"thresholds[{idx}] ('{tname}') missing non-empty 'observed' string")
            if not isinstance(thr, str) or not thr.strip():
                errors.append(f"thresholds[{idx}] ('{tname}') missing non-empty 'threshold' string")
            if t.get("passed") is not True:
                errors.append(f"threshold '{tname}' failed (passed={t.get('passed')!r}, observed={obs!r})")
            seen[tname] = t

        expected_keys = set(recomputed.keys())
        seen_keys = set(seen.keys())
        missing = sorted(expected_keys - seen_keys)
        extra = sorted(seen_keys - expected_keys)
        if missing:
            errors.append(f"Missing mandatory threshold checks: {', '.join(missing)}")
        if extra:
            errors.append(f"Unexpected/unverified threshold checks present: {', '.join(extra)}")
        for k, exp_pass in sorted(recomputed.items()):
            if not exp_pass:
                errors.append(f"Independently recomputed verdict for '{k}' is False")
            elif k in seen and seen[k].get("passed") is not exp_pass:
                errors.append(f"Recorded passed={seen[k].get('passed')!r} disagrees with recomputed {exp_pass!r} for '{k}'")

    if data.get("all_thresholds_passed") is not True:
        errors.append(f"all_thresholds_passed must be true, got {data.get('all_thresholds_passed')!r}")

    return errors


def main():
    parser = argparse.ArgumentParser(description="Fail-closed validator for HIVE MIND benchmark evidence JSON")
    parser.add_argument("evidence_path", help="Path to benchmarks/evidence-<TAG>.json")
    parser.add_argument("expected_version", help="Expected semver (e.g. 1.1.4 or v1.1.4)")
    parser.add_argument("--manifest", default="benchmarks/MANIFEST.sha256", help="Path to MANIFEST.sha256")
    parser.add_argument("--min-e2e-n", type=int, default=100_000, help="Minimum persisted E2E HTTP population")
    args = parser.parse_args()

    expected_ver = args.expected_version.lstrip("v")
    try:
        with open(args.evidence_path, "r", encoding="utf-8") as f:
            raw = f.read()
        def reject_constant(c):
            raise ValueError(f"Non-finite JSON constant not allowed: {c}")
        data = json.loads(raw, parse_constant=reject_constant)
    except Exception as e:
        print(f"ERROR: failed to parse evidence JSON '{args.evidence_path}': {e}", file=sys.stderr)
        sys.exit(1)

    manifest = load_manifest(args.manifest) if args.manifest and os.path.isfile(args.manifest) else {}
    if args.manifest and not manifest:
        print(f"ERROR: MANIFEST.sha256 missing or empty at '{args.manifest}'", file=sys.stderr)
        sys.exit(1)

    errors = validate_evidence(data, expected_ver, manifest, args.min_e2e_n)
    if errors:
        print(f"EVIDENCE VALIDATION FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        sys.exit(1)

    print(
        f"EVIDENCE VALIDATION PASSED: {args.evidence_path} "
        f"(version={expected_ver}, e2e_n={data['e2e_http']['persisted_engrams']}, "
        f"thresholds={len(data['thresholds'])}/{len(data['thresholds'])}, independently recomputed)"
    )


if __name__ == "__main__":
    main()
