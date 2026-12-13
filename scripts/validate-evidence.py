#!/usr/bin/env python3
"""Fail-closed schema, retrieval-invariant & serial timing-feasibility validator for HIVE MIND evidence JSON.

Enforces the defined benchmark evidence verification contract:
1. Strict environment & cardinality checks (exact release version, build profile, positive
   logical CPUs, scale/E2E targets, warmup & measured query counts, probe counts; booleans never
   accepted as integers).
2. Prescribed scale ladder ([1000, 10000, 50000, 100000] minimum, strictly increasing),
   non-decreasing cumulative reconfigs, ordered latencies (0 < p50 <= p95 <= p99 <= max),
   producer QPS cap (<= 1e6 * N), finite intermediate arithmetic (no overflow bypasses), and
   relative-tolerance serial order-statistic elapsed-time polytope feasibility
   (max_ms <= T_total * 1.001, S_min <= T_total * 1.001, T_total <= S_max * 1.25),
   exact measured_queries & probe counts, and discrete binary probe quantization.
3. E2E HTTP checks (exact hived_version, persisted_engrams >= min_e2e_n matching environment.e2e_n,
   ordered latencies, serial elapsed-time polytope feasibility for both outer HTTP and server-internal
   quantiles, discrete binary probe quantization, exact local_only_egress_bytes == 0).
4. Ground-truth disk corpus reconciliation (SHA-256 verified against MANIFEST.sha256 AND parsed on
   disk): exact unique category coverage, exact per-category and aggregate scenario counts, all 5
   mandatory comparison arms, single-target retrieval metric inequalities & quantization, weighted
   aggregate recomputation across all 40 metrics (<= 1e-6), and all 7 mandatory bootstrap lift/ablation
   intervals with arm-difference mean equality.
5. Required privacy (0 < mean_dp_perturbation_l2 <= 2.0, zero missing-as-zero), Byzantine FL
   (margins in [-1, 1]), and Digital Immune audit sections.
6. Exact canonical threshold set AND exact (passed, observed, threshold) triple reconciliation
   derived from typed raw observations for all 22 mandatory thresholds.

Usage:
  python3 scripts/validate-evidence.py <evidence.json> <expected_version> \
      [--manifest benchmarks/MANIFEST.sha256] [--min-e2e-n 100000]
"""

import argparse
from collections import Counter
import hashlib
import json
import math
import os
import sys

EXPECTED_BLIND_KEY = "corpus/blind_v1.1.1.json"
EXPECTED_HOLDOUT_KEY = "corpus/holdout_v1.1.2.json"
EXPECTED_CONFLICTS_KEY = "corpus/conflicts_v1.2.0.json"
PRESCRIBED_SCALE_LADDER = (1_000, 10_000, 50_000, 100_000)
MANDATORY_ARMS = (
    "flat_text_only",
    "hive_text_only",
    "flat_structured",
    "flat_equal_doc_signals",
    "hive_structured",
)
MANDATORY_OVERALL_ARMS = (
    "overall_flat_text_only",
    "overall_hive_text_only",
    "overall_flat_structured",
    "overall_flat_equal_doc_signals",
    "overall_hive_structured",
)
MANDATORY_CI_KEYS = (
    "text_only_mrr_lift",
    "text_only_r1_lift",
    "structured_mrr_lift",
    "structured_r1_lift",
    "equal_doc_signals_mrr_lift",
    "equal_doc_signals_r1_lift",
    "hive_metadata_ablation_mrr_delta",
)
LIFT_ARM_PAIRS = (
    ("text_only_mrr_lift", "overall_hive_text_only", "overall_flat_text_only", "mrr_at_5"),
    ("text_only_r1_lift", "overall_hive_text_only", "overall_flat_text_only", "recall_at_1"),
    ("structured_mrr_lift", "overall_hive_structured", "overall_flat_structured", "mrr_at_5"),
    ("structured_r1_lift", "overall_hive_structured", "overall_flat_structured", "recall_at_1"),
    ("equal_doc_signals_mrr_lift", "overall_hive_structured", "overall_flat_equal_doc_signals", "mrr_at_5"),
    ("equal_doc_signals_r1_lift", "overall_hive_structured", "overall_flat_equal_doc_signals", "recall_at_1"),
    ("hive_metadata_ablation_mrr_delta", "overall_hive_structured", "overall_hive_text_only", "mrr_at_5"),
)
INV_LOG2_6 = 1.0 / math.log2(6.0)
INV_LOG2_3 = 1.0 / math.log2(3.0)

# Producer-representable bounded integer domains (well within Rust usize/u64 and IEEE-754 exact 2^53)
MAX_RUST_U64 = (1 << 64) - 1
MAX_LOGICAL_CPUS = 1_048_576
MAX_MEASURED_QUERIES = 1_000_000
MAX_WARMUP_QUERIES = 1_000_000
MAX_PROBE_COUNT = 1_000_000
MAX_POPULATION_N = 1_000_000_000
MAX_SCENARIO_COUNT = 1_000_000


def safe_repr(val) -> str:
    try:
        s = repr(val)
        return s if len(s) <= 80 else s[:77] + "..."
    except Exception:
        return f"<{type(val).__name__}>"


def is_exact_int(val) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_bounded_int(val, lo: int, hi: int) -> bool:
    return is_exact_int(val) and lo <= val <= hi


def to_finite_float(val):
    """Safely convert int/float (never bool) to a strictly finite IEEE-754 float, or None."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        f = float(val)
    except (OverflowError, ValueError):
        return None
    return f if math.isfinite(f) else None


def is_finite_number(val) -> bool:
    return to_finite_float(val) is not None


def is_probability(val) -> bool:
    f = to_finite_float(val)
    return f is not None and 0.0 <= f <= 1.0


def is_nonempty_str(val) -> bool:
    return isinstance(val, str) and bool(val.strip())


def is_quantized_fraction(prob: float, count: int, tol: float = 1e-6) -> bool:
    pf = to_finite_float(prob)
    if pf is None or not (0.0 <= pf <= 1.0) or not is_bounded_int(count, 1, MAX_PROBE_COUNT):
        return False
    hits = pf * float(count)
    return math.isfinite(hits) and abs(hits - round(hits)) <= tol


def normalize_manifest_key(path_str: str) -> str:
    norm = path_str.replace("\\", "/").lstrip("./")
    if norm.startswith("benchmarks/"):
        norm = norm[len("benchmarks/"):]
    return norm


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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


def load_corpus_specs(benchmarks_dir: str, manifest: dict) -> dict:
    """Load exact scenario counts & per-category counts from SHA-256-verified corpus files on disk."""
    specs = {}
    for key in (EXPECTED_BLIND_KEY, EXPECTED_HOLDOUT_KEY):
        full = os.path.join(benchmarks_dir, key)
        if not os.path.isfile(full):
            continue
        actual_sha = sha256_file(full)
        if manifest and manifest.get(key) and actual_sha != manifest[key]:
            raise ValueError(
                f"On-disk corpus '{key}' SHA-256 mismatch: expected {manifest[key]}, got {actual_sha}"
            )
        with open(full, "r", encoding="utf-8") as f:
            corpus_json = json.load(f)
        scenarios = corpus_json.get("scenarios", [])
        distractors = corpus_json.get("distractors", [])
        cat_counts = dict(Counter(s["category"] for s in scenarios))
        specs[key] = {
            "sha256": actual_sha,
            "total_scenarios": len(scenarios),
            "background_distractors": len(distractors),
            "category_counts": cat_counts,
        }
    conflicts_full = os.path.join(benchmarks_dir, EXPECTED_CONFLICTS_KEY)
    if os.path.isfile(conflicts_full):
        actual_sha = sha256_file(conflicts_full)
        if manifest and manifest.get(EXPECTED_CONFLICTS_KEY) and actual_sha != manifest[EXPECTED_CONFLICTS_KEY]:
            raise ValueError(
                f"On-disk corpus '{EXPECTED_CONFLICTS_KEY}' SHA-256 mismatch: expected {manifest[EXPECTED_CONFLICTS_KEY]}, got {actual_sha}"
            )
        with open(conflicts_full, "r", encoding="utf-8") as f:
            c_json = json.load(f)
        c_cases = c_json.get("cases", [])
        kind_counts = dict(Counter(c["expected_kind"] for c in c_cases))
        specs[EXPECTED_CONFLICTS_KEY] = {
            "sha256": actual_sha,
            "total_cases": len(c_cases),
            "kind_counts": kind_counts,
        }
    return specs


def validate_ci(ci, label: str, errors: list):
    if not isinstance(ci, dict):
        errors.append(f"{label} missing or not an object")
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


def validate_arm(arm, label: str, scenario_count, errors: list):
    if not isinstance(arm, dict):
        errors.append(f"{label} missing or not an object")
        return
    for k in ("recall_at_1", "recall_at_5", "mrr_at_5", "ndcg_at_5"):
        v = arm.get(k)
        if not is_probability(v):
            errors.append(f"{label}.{k} must be a finite probability in [0, 1], got {v!r}")
    if not all(is_probability(arm.get(k)) for k in ("recall_at_1", "recall_at_5", "mrr_at_5", "ndcg_at_5")):
        return

    r1, r5, mrr, ndcg = arm["recall_at_1"], arm["recall_at_5"], arm["mrr_at_5"], arm["ndcg_at_5"]
    if r1 > r5 + 1e-9:
        errors.append(f"{label}.recall_at_1 ({r1}) cannot exceed recall_at_5 ({r5})")

    # Exact single-target top-5 retrieval inequalities:
    # Rank-1 hits contribute 1.0; Rank 2..5 hits contribute in [1/5, 1/2] for MRR@5
    # and in [1/log2(6), 1/log2(3)] for NDCG@5; and 1/r <= 1/log2(r+1) for all r in 1..5.
    mrr_lo = r1 + 0.2 * max(0.0, r5 - r1)
    mrr_hi = r1 + 0.5 * max(0.0, r5 - r1)
    if mrr < mrr_lo - 1e-6 or mrr > mrr_hi + 1e-6:
        errors.append(
            f"{label}.mrr_at_5 ({mrr}) mathematically impossible for R@1={r1}, R@5={r5} "
            f"(valid range [{mrr_lo:.6f}, {mrr_hi:.6f}])"
        )
    ndcg_lo = r1 + INV_LOG2_6 * max(0.0, r5 - r1)
    ndcg_hi = r1 + INV_LOG2_3 * max(0.0, r5 - r1)
    if ndcg < ndcg_lo - 1e-6 or ndcg > ndcg_hi + 1e-6:
        errors.append(
            f"{label}.ndcg_at_5 ({ndcg}) mathematically impossible for R@1={r1}, R@5={r5} "
            f"(valid range [{ndcg_lo:.6f}, {ndcg_hi:.6f}])"
        )
    if mrr > ndcg + 1e-6:
        errors.append(f"{label}.mrr_at_5 ({mrr}) cannot exceed ndcg_at_5 ({ndcg})")
    gap_r25 = max(0.0, r5 - r1)
    # Exact gap theorem: for every rank r in {2,3,4,5}, (1/log2(r+1) - 1/r) lies in [0.130929, 0.186853].
    min_gap = (INV_LOG2_3 - 0.5) * gap_r25
    max_gap = (INV_LOG2_6 - 0.2) * gap_r25
    if (ndcg - mrr) < min_gap - 1e-5 or (ndcg - mrr) > max_gap + 1e-5:
        errors.append(
            f"{label} ndcg_at_5 - mrr_at_5 ({ndcg - mrr:.6f}) violates rank-2..5 discount gap "
            f"[{min_gap:.6f}, {max_gap:.6f}] for (R@5 - R@1)={gap_r25:.6f}"
        )

    # Discrete scenario-count quantization checks
    if is_bounded_int(scenario_count, 1, MAX_SCENARIO_COUNT):
        if not is_quantized_fraction(r1, scenario_count):
            errors.append(
                f"{label}.recall_at_1 ({r1}) is not an integer multiple of 1/{scenario_count} "
                f"({r1 * scenario_count:.4f} hits)"
            )
        if not is_quantized_fraction(r5, scenario_count):
            errors.append(
                f"{label}.recall_at_5 ({r5}) is not an integer multiple of 1/{scenario_count} "
                f"({r5 * scenario_count:.4f} hits)"
            )
        # Since every reciprocal rank in {0, 1, 1/2, 1/3, 1/4, 1/5} is a multiple of 1/60:
        mrr_scaled = float(mrr) * 60.0 * float(scenario_count)
        if not math.isfinite(mrr_scaled) or abs(mrr_scaled - round(mrr_scaled)) > 1e-3:
            errors.append(
                f"{label}.mrr_at_5 ({mrr}) is not a valid reciprocal-rank mean over {scenario_count} scenarios"
            )


def rust_percentile_index(n_samples: int, p: float) -> int:
    """Matches crates/hive-bench/src/main.rs: `(((len - 1) as f64) * p).round() as usize` (round-half-away-from-zero)."""
    if not is_bounded_int(n_samples, 1, MAX_MEASURED_QUERIES):
        raise ValueError(f"n_samples out of representable domain [1, {MAX_MEASURED_QUERIES}]: {safe_repr(n_samples)}")
    idx = int(math.floor(float(n_samples - 1) * float(p) + 0.5))
    return min(max(idx, 0), n_samples - 1)


def validate_latency_and_qps(
    n_queries, p50, p95, p99, max_ms, qps, label: str, errors: list
):
    """Enforce bounded count domain, ordering, finite producer QPS cap, overflow-free arithmetic, and serial polytope feasibility.

    For `N = n_queries` in `[2, MAX_MEASURED_QUERIES]` serially measured non-negative latencies
    sorted as x_0 <= ... <= x_{N-1}:
      - Rejects measurement counts outside `[2, MAX_MEASURED_QUERIES]` BEFORE any float conversion
        or rank calculation (closing arbitrary-precision integer overflow bypasses such as `2**64`,
        `10**303`, `10**305`, and `10**400`).
      - Converts every timing input through `to_finite_float` (converting oversized integer inputs
        such as `10**400` into controlled validation errors rather than uncaught `OverflowError`).
      - Producer elapsed-seconds clamp `.max(1e-6)` (`crates/hive-bench/src/main.rs:950, 1185`)
        caps representable QPS at `N / 1e-6 = 1_000_000 * N` (verified finite strictly before comparison).
      - Derived duration `T_total_ms = 1000 * N / qps` and ALL intermediate sums/bounds MUST remain
        strictly finite IEEE-754 floats before any comparison (rejecting finite-input overflow pairs
        such as `qps = 5e-324` paired with `max_ms = 1.7e308`).
      - Purely relative lower tolerance `eps_low = 1e-3 * T_total_ms` (ZERO macroscopic absolute floor).
      - Sharp lower bound: `S_min = (i95 - i50)*p50 + (i99 - i95)*p95 + ((N - 1) - i99)*p99 + max_ms`,
        enforcing `max_ms <= T_total_ms + eps_low` AND `S_min <= T_total_ms + eps_low`.
      - Sharp upper bound: `S_max = (i50 + 1)*p50 + (i95 - i50)*p95 + (i99 - i95)*p99 + ((N - 1) - i99)*max_ms`,
        enforcing `T_total_ms <= S_max * 1.25`.
    """
    converted = {}
    for k, v in (("p50_ms", p50), ("p95_ms", p95), ("p99_ms", p99), ("max_ms", max_ms), ("qps", qps)):
        fv = to_finite_float(v)
        if fv is None or fv <= 0.0:
            errors.append(f"{label}.{k} must be finite > 0, got {safe_repr(v)}")
        else:
            converted[k] = fv
    if not is_bounded_int(n_queries, 2, MAX_MEASURED_QUERIES):
        errors.append(
            f"{label}.measured_queries must be integer in [2, {MAX_MEASURED_QUERIES}], got {safe_repr(n_queries)}"
        )
        return
    if len(converted) != 5:
        return

    p50_f = converted["p50_ms"]
    p95_f = converted["p95_ms"]
    p99_f = converted["p99_ms"]
    max_f = converted["max_ms"]
    qps_f = converted["qps"]

    if p50_f > p95_f or p95_f > p99_f or p99_f > max_f:
        errors.append(
            f"{label} latency percentiles out of order: p50={p50_f} p95={p95_f} p99={p99_f} max={max_f}"
        )
        return

    try:
        n_f = float(n_queries)
        max_producer_qps = 1_000_000.0 * n_f
    except (OverflowError, ValueError, ArithmeticError) as exc:
        errors.append(f"{label} producer QPS ceiling arithmetic overflowed: {exc}")
        return

    if not math.isfinite(max_producer_qps) or max_producer_qps <= 0.0:
        errors.append(
            f"{label} producer QPS ceiling is non-finite or non-positive: {max_producer_qps!r} (N={n_queries})"
        )
        return

    if qps_f > max_producer_qps:
        errors.append(
            f"{label}.qps ({qps_f:.17g}) exceeds benchmark producer cap {max_producer_qps:.17g} "
            f"(N={n_queries}, minimum clamped duration 1e-6 s)"
        )
        return

    try:
        i50 = rust_percentile_index(n_queries, 0.50)
        i95 = rust_percentile_index(n_queries, 0.95)
        i99 = rust_percentile_index(n_queries, 0.99)
        t_total_ms = 1000.0 * n_f / qps_f
        eps_low = 1e-3 * t_total_ms
        t_total_upper = t_total_ms + eps_low
        s_min = (
            float(i95 - i50) * p50_f
            + float(i99 - i95) * p95_f
            + float((n_queries - 1) - i99) * p99_f
            + max_f
        )
        s_max = (
            float(i50 + 1) * p50_f
            + float(i95 - i50) * p95_f
            + float(i99 - i95) * p99_f
            + float((n_queries - 1) - i99) * max_f
        )
        max_allowed_total = s_max * 1.25
    except (OverflowError, ValueError, ZeroDivisionError, ArithmeticError) as exc:
        errors.append(f"{label} derived serial-timing arithmetic overflowed: {exc}")
        return

    for calc_name, calc_val in (
        ("max_producer_qps", max_producer_qps),
        ("T_total", t_total_ms),
        ("eps_low", eps_low),
        ("T_total+eps_low", t_total_upper),
        ("S_min", s_min),
        ("S_max", s_max),
        ("max_allowed_total", max_allowed_total),
    ):
        if not math.isfinite(calc_val) or calc_val <= 0.0:
            errors.append(
                f"{label} derived serial-timing intermediate {calc_name}={calc_val!r} is non-finite or non-positive"
            )
            return

    if max_f > t_total_upper:
        errors.append(
            f"{label}.max_ms ({max_f:.6g}ms) exceeds total serial measured duration "
            f"T_total={t_total_ms:.6g}ms (N={n_queries}, qps={qps_f:.6g})"
        )
    if s_min > t_total_upper:
        errors.append(
            f"{label} order-statistic minimum query sum S_min={s_min:.6g}ms exceeds total serial "
            f"measured duration T_total={t_total_ms:.6g}ms (N={n_queries}, qps={qps_f:.6g}, "
            f"p50={p50_f}, p95={p95_f}, p99={p99_f}, max={max_f})"
        )
    if t_total_ms > max_allowed_total:
        errors.append(
            f"{label} implied total duration T_total={t_total_ms:.6g}ms exceeds serial upper bound "
            f"{max_allowed_total:.6g}ms derived from S_max={s_max:.6g}ms (qps={qps_f:.6g} too low)"
        )


def validate_corpus_section(
    sec,
    name: str,
    expected_role_key: str,
    min_scenarios: int,
    manifest: dict,
    corpus_specs: dict,
    errors: list,
    expected_thresholds: dict,
):
    if not isinstance(sec, dict):
        errors.append(f"Mandatory section '{name}' missing or not an object")
        return None
    if sec.get("corpus_manifest_verified") is not True:
        errors.append(f"{name}.corpus_manifest_verified must be true")

    cpath = sec.get("corpus_path")
    csha = sec.get("corpus_sha256")
    if not is_nonempty_str(cpath):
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

    disk_spec = corpus_specs.get(expected_role_key) if corpus_specs else None
    total_scen = sec.get("total_scenarios")
    if not is_bounded_int(total_scen, min_scenarios, MAX_SCENARIO_COUNT):
        errors.append(
            f"{name}.total_scenarios must be integer in [{min_scenarios}, {MAX_SCENARIO_COUNT}], got {safe_repr(total_scen)}"
        )
    elif disk_spec and total_scen != disk_spec["total_scenarios"]:
        errors.append(
            f"{name}.total_scenarios ({total_scen}) disagrees with ground-truth corpus on disk ({disk_spec['total_scenarios']})"
        )

    if not is_bounded_int(sec.get("bootstrap_resamples"), 1000, MAX_MEASURED_QUERIES):
        errors.append(
            f"{name}.bootstrap_resamples must be integer in [1000, {MAX_MEASURED_QUERIES}], got {safe_repr(sec.get('bootstrap_resamples'))}"
        )
    if "background_distractors" in sec:
        bg_d = sec.get("background_distractors")
        if not is_bounded_int(bg_d, 0, MAX_SCENARIO_COUNT):
            errors.append(
                f"{name}.background_distractors must be integer in [0, {MAX_SCENARIO_COUNT}], got {safe_repr(bg_d)}"
            )
        elif disk_spec and "background_distractors" in disk_spec and bg_d != disk_spec["background_distractors"]:
            errors.append(
                f"{name}.background_distractors ({bg_d}) disagrees with corpus on disk ({disk_spec['background_distractors']})"
            )
    if "total_active_documents" in sec:
        tad = sec.get("total_active_documents")
        if not is_bounded_int(tad, 1, MAX_POPULATION_N):
            errors.append(
                f"{name}.total_active_documents must be integer in [1, {MAX_POPULATION_N}], got {safe_repr(tad)}"
            )
        elif is_bounded_int(total_scen, 1, MAX_SCENARIO_COUNT) and tad < total_scen:
            errors.append(f"{name}.total_active_documents ({tad}) < total_scenarios ({total_scen})")

    # Validate all 5 mandatory overall arms
    for arm_key in MANDATORY_OVERALL_ARMS:
        validate_arm(sec.get(arm_key), f"{name}.{arm_key}", total_scen, errors)

    # Validate ALL 7 mandatory bootstrap lift / ablation intervals (none optional!)
    for ci_key in MANDATORY_CI_KEYS:
        if ci_key not in sec:
            errors.append(f"{name}.{ci_key} is mandatory and missing")
        else:
            validate_ci(sec.get(ci_key), f"{name}.{ci_key}", errors)

    # Cross-check every lift mean against overall arm metrics
    for ci_key, a_key, b_key, metric in LIFT_ARM_PAIRS:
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
            if abs(ci_obj["mean"] - expected_mean) > 1e-6:
                errors.append(
                    f"{name}.{ci_key}.mean ({ci_obj['mean']}) disagrees with {a_key}.{metric} - {b_key}.{metric} ({expected_mean})"
                )

    # Validate unique, complete category coverage & per-category arms + counts
    cats = sec.get("categories")
    if not isinstance(cats, list) or len(cats) == 0:
        errors.append(f"{name}.categories must be a non-empty list")
        return (norm_key, csha)

    seen_cats = {}
    sum_cat_scenarios = 0
    for idx, cat in enumerate(cats):
        if not isinstance(cat, dict) or not is_nonempty_str(cat.get("category")):
            errors.append(f"{name}.categories[{idx}] missing valid category name")
            continue
        cname = cat["category"]
        if cname in seen_cats:
            errors.append(f"{name}.categories contains duplicate category '{cname}'")
            continue
        c_scen = cat.get("scenarios")
        if not is_bounded_int(c_scen, 1, MAX_SCENARIO_COUNT):
            errors.append(
                f"{name}.categories[{cname}].scenarios must be integer in [1, {MAX_SCENARIO_COUNT}], got {safe_repr(c_scen)}"
            )
        else:
            sum_cat_scenarios += c_scen
            if disk_spec and cname in disk_spec["category_counts"]:
                exp_c_scen = disk_spec["category_counts"][cname]
                if c_scen != exp_c_scen:
                    errors.append(
                        f"{name}.categories[{cname}].scenarios ({c_scen}) disagrees with corpus on disk ({exp_c_scen})"
                    )
        seen_cats[cname] = cat
        # ALL FIVE comparison arms are mandatory on EVERY category!
        for ck in MANDATORY_ARMS:
            if ck not in cat:
                errors.append(f"{name}.categories[{cname}] missing mandatory comparison arm '{ck}'")
            else:
                validate_arm(cat.get(ck), f"{name}.categories[{cname}].{ck}", c_scen, errors)

    if disk_spec:
        exp_cat_set = set(disk_spec["category_counts"].keys())
        got_cat_set = set(seen_cats.keys())
        missing_cats = sorted(exp_cat_set - got_cat_set)
        extra_cats = sorted(got_cat_set - exp_cat_set)
        if missing_cats:
            errors.append(f"{name}.categories missing ground-truth categories: {', '.join(missing_cats)}")
        if extra_cats:
            errors.append(f"{name}.categories has unexpected extra categories: {', '.join(extra_cats)}")

    if is_exact_int(total_scen) and sum_cat_scenarios != total_scen:
        errors.append(
            f"{name}.total_scenarios ({total_scen}) != sum of category scenarios ({sum_cat_scenarios})"
        )

    # Recompute ALL 20 overall arm metrics as scenario-weighted average of category observations!
    if is_bounded_int(sum_cat_scenarios, 1, MAX_SCENARIO_COUNT) and len(seen_cats) == len(cats):
        for arm_short, arm_overall in zip(MANDATORY_ARMS, MANDATORY_OVERALL_ARMS):
            ov = sec.get(arm_overall)
            if not isinstance(ov, dict):
                continue
            for metric in ("recall_at_1", "recall_at_5", "mrr_at_5", "ndcg_at_5"):
                ov_f = to_finite_float(ov.get(metric))
                if ov_f is None or not (0.0 <= ov_f <= 1.0):
                    continue
                if all(
                    isinstance(c.get(arm_short), dict)
                    and is_probability(c[arm_short].get(metric))
                    and is_bounded_int(c.get("scenarios"), 1, MAX_SCENARIO_COUNT)
                    for c in seen_cats.values()
                ):
                    weighted = sum(
                        float(c[arm_short][metric]) * float(c["scenarios"]) for c in seen_cats.values()
                    ) / float(sum_cat_scenarios)
                    if not math.isfinite(weighted) or abs(ov_f - weighted) > 1e-6:
                        errors.append(
                            f"{name}.{arm_overall}.{metric} ({ov_f:.8f}) disagrees with "
                            f"scenario-weighted category mean ({weighted:.8f})"
                        )

    mh = seen_cats.get("multihop_causal")
    mh_r5 = None
    if mh is None:
        errors.append(f"{name}.categories missing mandatory 'multihop_causal' category")
    else:
        mh_r5 = (mh.get("hive_structured") or {}).get("recall_at_5")
        if not is_probability(mh_r5) or mh_r5 < 0.70:
            errors.append(f"{name}.multihop_causal.hive_structured.recall_at_5 must be in [0.70, 1.0], got {mh_r5!r}")

    # Canonical threshold triples (exact passed, observed, threshold) derived from typed raw observations
    t_ci = sec.get("text_only_mrr_lift") or {}
    s_ci = sec.get("structured_mrr_lift") or {}
    e_ci = sec.get("equal_doc_signals_mrr_lift") or {}
    ci_finite = all(
        is_finite_number(obj.get(k))
        for obj in (t_ci, s_ci, e_ci)
        for k in ("mean", "ci95_low", "ci95_high")
    )
    verified_flag = (
        sec.get("corpus_manifest_verified") is True
        and norm_key == expected_role_key
        and (not manifest or manifest.get(expected_role_key) == csha)
    )
    expected_thresholds[f"{name}_corpus_sha256_manifest_verified"] = (
        verified_flag and ci_finite and len(seen_cats) > 0,
        f"verified={'true' if sec.get('corpus_manifest_verified') is True else 'false'}, finite={'true' if ci_finite else 'false'}, cats={len(cats)}",
        "true & finite & non-empty",
    )
    if ci_finite:
        expected_thresholds[f"{name}_text_only_mrr_ci95_positive"] = (
            t_ci["ci95_low"] > 0.0,
            f"{t_ci['mean']:+.4f} [{t_ci['ci95_low']:+.4f}, {t_ci['ci95_high']:+.4f}]",
            "ci95_low > 0.0",
        )
        expected_thresholds[f"{name}_structured_meta_mrr_ci95_positive"] = (
            s_ci["ci95_low"] > 0.0,
            f"{s_ci['mean']:+.4f} [{s_ci['ci95_low']:+.4f}, {s_ci['ci95_high']:+.4f}]",
            "ci95_low > 0.0",
        )
        expected_thresholds[f"{name}_equal_doc_signals_mrr_ci95_positive"] = (
            e_ci["ci95_low"] > 0.0,
            f"{e_ci['mean']:+.4f} [{e_ci['ci95_low']:+.4f}, {e_ci['ci95_high']:+.4f}]",
            "ci95_low > 0.0",
        )
    else:
        for k in ("text_only_mrr_ci95_positive", "structured_meta_mrr_ci95_positive", "equal_doc_signals_mrr_ci95_positive"):
            expected_thresholds[f"{name}_{k}"] = (False, "INVALID_NON_FINITE", "ci95_low > 0.0")

    if is_probability(mh_r5):
        expected_thresholds[f"{name}_multihop_causal_recall_at_5"] = (
            mh_r5 >= 0.70,
            f"{mh_r5 * 100.0:.1f}%",
            ">= 70.0%",
        )
    else:
        expected_thresholds[f"{name}_multihop_causal_recall_at_5"] = (
            False,
            "MISSING_CATEGORY",
            ">= 70.0%",
        )

    return (norm_key, csha)


DEFAULT_BENCHMARKS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "benchmarks"
)


def validate_evidence(
    data: dict,
    expected_ver: str,
    manifest: dict,
    min_e2e_n: int,
    corpus_specs: dict = None,
    expected_queries: int = None,
) -> list:
    errors = []
    expected_thresholds = {}
    if not isinstance(data, dict):
        return ["Top-level JSON must be an object"]
    if corpus_specs is None:
        corpus_specs = load_corpus_specs(DEFAULT_BENCHMARKS_DIR, manifest or {})

    # 1. Environment & strict sampling cardinality contract
    env = data.get("environment")
    env_measured_q = None
    env_exact_probes = None
    env_sem_probes = None
    env_e2e_n = None
    env_scale_max = None
    if not isinstance(env, dict):
        errors.append("Missing 'environment' object")
    else:
        if env.get("crate_version") != expected_ver:
            errors.append(
                f"environment.crate_version mismatch: expected '{expected_ver}', got {env.get('crate_version')!r}"
            )
        if not is_nonempty_str(env.get("os")):
            errors.append("environment.os missing")
        if not is_nonempty_str(env.get("arch")):
            errors.append("environment.arch missing")
        if env.get("build_profile") != "release":
            errors.append(f"environment.build_profile must be 'release', got {env.get('build_profile')!r}")
        if not is_bounded_int(env.get("logical_cpus"), 1, MAX_LOGICAL_CPUS):
            errors.append(f"environment.logical_cpus must be integer in [1, {MAX_LOGICAL_CPUS}], got {safe_repr(env.get('logical_cpus'))}")
        env_scale_max = env.get("scale_max")
        if not is_bounded_int(env_scale_max, 100_000, MAX_POPULATION_N):
            errors.append(f"environment.scale_max must be integer in [100000, {MAX_POPULATION_N}], got {safe_repr(env_scale_max)}")
        env_e2e_n = env.get("e2e_n")
        if not is_bounded_int(env_e2e_n, min_e2e_n, MAX_POPULATION_N):
            errors.append(f"environment.e2e_n must be integer in [{min_e2e_n}, {MAX_POPULATION_N}], got {safe_repr(env_e2e_n)}")
        env_measured_q = env.get("measured_queries_per_scale")
        if not is_bounded_int(env_measured_q, 100, MAX_MEASURED_QUERIES):
            errors.append(f"environment.measured_queries_per_scale must be integer in [100, {MAX_MEASURED_QUERIES}], got {safe_repr(env_measured_q)}")
        elif expected_queries is not None and env_measured_q != expected_queries:
            errors.append(
                f"environment.measured_queries_per_scale ({env_measured_q}) != protocol expected_queries ({expected_queries})"
            )
        if not is_bounded_int(env.get("warmup_queries"), 10, MAX_WARMUP_QUERIES):
            errors.append(f"environment.warmup_queries must be integer in [10, {MAX_WARMUP_QUERIES}], got {safe_repr(env.get('warmup_queries'))}")
        env_exact_probes = env.get("exact_probe_count")
        if not is_bounded_int(env_exact_probes, 25, MAX_PROBE_COUNT):
            errors.append(f"environment.exact_probe_count must be integer in [25, {MAX_PROBE_COUNT}], got {safe_repr(env_exact_probes)}")
        env_sem_probes = env.get("semantic_probe_count")
        if not is_bounded_int(env_sem_probes, 50, MAX_PROBE_COUNT):
            errors.append(f"environment.semantic_probe_count must be integer in [50, {MAX_PROBE_COUNT}], got {safe_repr(env_sem_probes)}")

    # 2. Complete prescribed scale ladder & physical latency/QPS/quantization consistency
    scale = data.get("scale")
    if not isinstance(scale, list) or len(scale) == 0:
        errors.append("Mandatory 'scale' array missing or empty")
    else:
        seen_ns = []
        for idx, pt in enumerate(scale):
            if not isinstance(pt, dict):
                errors.append(f"scale[{idx}] must be an object")
                continue
            n_val = pt.get("n")
            if not is_bounded_int(n_val, 1, MAX_POPULATION_N):
                errors.append(f"scale[{idx}].n must be integer in [1, {MAX_POPULATION_N}], got {safe_repr(n_val)}")
            else:
                seen_ns.append(n_val)
            if pt.get("index_strategy") not in ("exact_f32", "quantized_int8", "hnsw_ann"):
                errors.append(f"scale[{idx}].index_strategy must be exact_f32|quantized_int8|hnsw_ann, got {pt.get('index_strategy')!r}")
            mq = pt.get("measured_queries")
            if not is_bounded_int(mq, 100, MAX_MEASURED_QUERIES):
                errors.append(f"scale[{idx}].measured_queries must be integer in [100, {MAX_MEASURED_QUERIES}], got {safe_repr(mq)}")
            elif is_bounded_int(env_measured_q, 100, MAX_MEASURED_QUERIES) and mq != env_measured_q:
                errors.append(f"scale[{idx}].measured_queries ({mq}) != environment.measured_queries_per_scale ({env_measured_q})")
            ep = pt.get("exact_probe_count")
            sp = pt.get("semantic_probe_count")
            if not is_bounded_int(ep, 25, MAX_PROBE_COUNT):
                errors.append(f"scale[{idx}].exact_probe_count must be integer in [25, {MAX_PROBE_COUNT}], got {safe_repr(ep)}")
            elif is_bounded_int(env_exact_probes, 25, MAX_PROBE_COUNT) and ep != env_exact_probes:
                errors.append(f"scale[{idx}].exact_probe_count ({ep}) != environment.exact_probe_count ({env_exact_probes})")
            if not is_bounded_int(sp, 50, MAX_PROBE_COUNT):
                errors.append(f"scale[{idx}].semantic_probe_count must be integer in [50, {MAX_PROBE_COUNT}], got {safe_repr(sp)}")
            elif is_bounded_int(env_sem_probes, 50, MAX_PROBE_COUNT) and sp != env_sem_probes:
                errors.append(f"scale[{idx}].semantic_probe_count ({sp}) != environment.semantic_probe_count ({env_sem_probes})")

            ex_r5 = pt.get("exact_id_needle_recall_at_5")
            sem_r5 = pt.get("semantic_paraphrase_recall_at_5")
            if not is_probability(ex_r5):
                errors.append(f"scale[{idx}].exact_id_needle_recall_at_5 must be finite probability in [0, 1], got {safe_repr(ex_r5)}")
            elif is_bounded_int(ep, 1, MAX_PROBE_COUNT) and not is_quantized_fraction(ex_r5, ep):
                errors.append(
                    f"scale[{idx}].exact_id_needle_recall_at_5 ({ex_r5}) is not an integer hit ratio over {ep} probes"
                )
            if not is_probability(sem_r5):
                errors.append(f"scale[{idx}].semantic_paraphrase_recall_at_5 must be finite probability in [0, 1], got {safe_repr(sem_r5)}")
            elif is_bounded_int(sp, 1, MAX_PROBE_COUNT) and not is_quantized_fraction(sem_r5, sp):
                errors.append(
                    f"scale[{idx}].semantic_paraphrase_recall_at_5 ({sem_r5}) is not an integer hit ratio over {sp} probes"
                )

            ingest_rate_f = to_finite_float(pt.get("ingest_rate_per_sec"))
            if ingest_rate_f is None or ingest_rate_f <= 0.0:
                errors.append(f"scale[{idx}].ingest_rate_per_sec must be finite > 0, got {safe_repr(pt.get('ingest_rate_per_sec'))}")
            elif is_bounded_int(n_val, 1, MAX_POPULATION_N):
                max_ingest_rate = 1_000_000.0 * float(n_val)
                if not math.isfinite(max_ingest_rate) or ingest_rate_f > max_ingest_rate:
                    errors.append(
                        f"scale[{idx}].ingest_rate_per_sec ({ingest_rate_f:.6g}) exceeds producer cap {max_ingest_rate:.6g}"
                    )
            if not is_bounded_int(pt.get("reconfigs"), 0, MAX_RUST_U64):
                errors.append(f"scale[{idx}].reconfigs must be u64 int in [0, {MAX_RUST_U64}], got {safe_repr(pt.get('reconfigs'))}")

            validate_latency_and_qps(
                mq,
                pt.get("p50_ms"),
                pt.get("p95_ms"),
                pt.get("p99_ms"),
                pt.get("max_ms"),
                pt.get("qps"),
                f"scale[{idx}]",
                errors,
            )

        reconfigs_seq = [pt.get("reconfigs") for pt in scale if isinstance(pt, dict) and is_exact_int(pt.get("reconfigs"))]
        if len(reconfigs_seq) == len(scale) and any(reconfigs_seq[i] > reconfigs_seq[i + 1] for i in range(len(reconfigs_seq) - 1)):
            errors.append(f"scale[*].reconfigs must be monotonically non-decreasing across cumulative scale points: {reconfigs_seq}")

        # Enforce exact strictly increasing prescribed scale ladder [1000, 10000, 50000, 100000, ...]
        if seen_ns != sorted(set(seen_ns)):
            errors.append(f"scale populations must be strictly increasing with no duplicates: {seen_ns}")
        missing_ladder = [req_n for req_n in PRESCRIBED_SCALE_LADDER if req_n not in seen_ns]
        if missing_ladder:
            errors.append(
                f"scale ladder missing prescribed population point(s) {missing_ladder} (got {seen_ns})"
            )
        if is_exact_int(env_scale_max) and env_scale_max == 100_000 and tuple(seen_ns) != PRESCRIBED_SCALE_LADDER:
            errors.append(
                f"scale ladder for scale_max=100000 must equal {list(PRESCRIBED_SCALE_LADDER)}, got {seen_ns}"
            )
        if seen_ns and is_exact_int(env_scale_max) and seen_ns[-1] != env_scale_max:
            errors.append(f"scale[-1].n ({seen_ns[-1]}) != environment.scale_max ({env_scale_max})")

        last = scale[-1]
        if isinstance(last, dict) and is_exact_int(last.get("n")):
            scale_last_n = last["n"]
            ex_r5 = last.get("exact_id_needle_recall_at_5")
            sem_r5 = last.get("semantic_paraphrase_recall_at_5")
            ep = last.get("exact_probe_count")
            sp = last.get("semantic_probe_count")
            expected_thresholds["scale_minimum_100k_enforced"] = (
                scale_last_n >= 100_000,
                f"N={scale_last_n}",
                ">= 100000",
            )
            if is_probability(ex_r5) and is_exact_int(ep):
                expected_thresholds[f"scale_{scale_last_n}_exact_needle_recall_at_5"] = (
                    ex_r5 >= 0.90 and ep >= 25,
                    f"{ex_r5 * 100.0:.1f}% ({ep} probes)",
                    ">= 90.0%",
                )
            if is_probability(sem_r5) and is_exact_int(sp):
                expected_thresholds[f"scale_{scale_last_n}_semantic_paraphrase_recall_at_5"] = (
                    sem_r5 >= 0.75 and sp >= 50,
                    f"{sem_r5 * 100.0:.1f}% ({sp} probes)",
                    ">= 75.0%",
                )

    # 3. Complete E2E HTTP daemon contract
    e2e = data.get("e2e_http")
    if not isinstance(e2e, dict):
        errors.append("Mandatory 'e2e_http' object missing")
    else:
        if not is_nonempty_str(e2e.get("hived_binary")):
            errors.append("e2e_http.hived_binary missing or empty")
        hv = e2e.get("hived_version")
        if hv != expected_ver:
            errors.append(f"e2e_http.hived_version mismatch: expected '{expected_ver}', got {hv!r}")
        e2e_n = e2e.get("persisted_engrams")
        if not is_bounded_int(e2e_n, min_e2e_n, MAX_POPULATION_N):
            errors.append(f"e2e_http.persisted_engrams must be integer in [{min_e2e_n}, {MAX_POPULATION_N}], got {safe_repr(e2e_n)}")
        elif is_bounded_int(env_e2e_n, min_e2e_n, MAX_POPULATION_N) and e2e_n != env_e2e_n:
            errors.append(f"e2e_http.persisted_engrams ({e2e_n}) != environment.e2e_n ({env_e2e_n})")

        startup_f = to_finite_float(e2e.get("startup_ms"))
        if startup_f is None or startup_f <= 0.0 or startup_f > 3_600_000.0:
            errors.append(f"e2e_http.startup_ms must be finite in (0, 3600000], got {safe_repr(e2e.get('startup_ms'))}")
        e2e_mq = e2e.get("measured_queries")
        if not is_bounded_int(e2e_mq, 100, MAX_MEASURED_QUERIES):
            errors.append(f"e2e_http.measured_queries must be integer in [100, {MAX_MEASURED_QUERIES}], got {safe_repr(e2e_mq)}")
        elif is_bounded_int(env_measured_q, 100, MAX_MEASURED_QUERIES) and e2e_mq != env_measured_q:
            errors.append(f"e2e_http.measured_queries ({e2e_mq}) != environment.measured_queries_per_scale ({env_measured_q})")

        validate_latency_and_qps(
            e2e_mq,
            e2e.get("e2e_http_p50_ms"),
            e2e.get("e2e_http_p95_ms"),
            e2e.get("e2e_http_p99_ms"),
            e2e.get("e2e_http_max_ms"),
            e2e.get("e2e_http_qps"),
            "e2e_http",
            errors,
        )
        sip50_f = to_finite_float(e2e.get("server_internal_p50_ms"))
        sip95_f = to_finite_float(e2e.get("server_internal_p95_ms"))
        if sip50_f is None or sip50_f <= 0.0 or sip95_f is None or sip95_f <= 0.0:
            errors.append("e2e_http.server_internal_p50_ms and server_internal_p95_ms must be finite > 0")
        elif sip50_f > sip95_f:
            errors.append(f"e2e_http.server_internal_p50_ms ({sip50_f}) > server_internal_p95_ms ({sip95_f})")
        else:
            outer_p50_f = to_finite_float(e2e.get("e2e_http_p50_ms"))
            outer_p95_f = to_finite_float(e2e.get("e2e_http_p95_ms"))
            if outer_p50_f is not None and outer_p50_f > 0.0:
                lim50 = outer_p50_f * 1.001
                if not math.isfinite(lim50) or lim50 <= 0.0:
                    errors.append("e2e_http server_internal_p50_ms comparison bound overflowed")
                elif sip50_f > lim50:
                    errors.append(
                        f"e2e_http.server_internal_p50_ms ({sip50_f}) exceeds outer client e2e_http_p50_ms ({outer_p50_f})"
                    )
            if outer_p95_f is not None and outer_p95_f > 0.0:
                lim95 = outer_p95_f * 1.001
                if not math.isfinite(lim95) or lim95 <= 0.0:
                    errors.append("e2e_http server_internal_p95_ms comparison bound overflowed")
                elif sip95_f > lim95:
                    errors.append(
                        f"e2e_http.server_internal_p95_ms ({sip95_f}) exceeds outer client e2e_http_p95_ms ({outer_p95_f})"
                    )
            e2e_qps_f = to_finite_float(e2e.get("e2e_http_qps"))
            if is_bounded_int(e2e_mq, 2, MAX_MEASURED_QUERIES) and e2e_qps_f is not None and e2e_qps_f > 0.0:
                try:
                    t_tot = 1000.0 * float(e2e_mq) / e2e_qps_f
                    eps_low = 1e-3 * t_tot
                    t_tot_upper = t_tot + eps_low
                    i50 = rust_percentile_index(e2e_mq, 0.50)
                    i95 = rust_percentile_index(e2e_mq, 0.95)
                    s_min_srv = float(i95 - i50) * sip50_f + float(e2e_mq - i95) * sip95_f
                except (OverflowError, ValueError, ZeroDivisionError, ArithmeticError) as exc:
                    errors.append(f"e2e_http server-internal timing arithmetic overflowed: {exc}")
                else:
                    if not all(math.isfinite(v) and v > 0.0 for v in (t_tot, eps_low, t_tot_upper, s_min_srv)):
                        errors.append(
                            f"e2e_http server-internal derived timing intermediate overflowed "
                            f"(T_total={t_tot!r}, S_min_srv={s_min_srv!r})"
                        )
                    elif s_min_srv > t_tot_upper:
                        errors.append(
                            f"e2e_http server-internal quantile sum S_min_srv={s_min_srv:.6g}ms exceeds total measured duration {t_tot:.6g}ms"
                        )

        ep = e2e.get("exact_probe_count")
        sp = e2e.get("semantic_probe_count")
        if not is_bounded_int(ep, 25, MAX_PROBE_COUNT):
            errors.append(f"e2e_http.exact_probe_count must be integer in [25, {MAX_PROBE_COUNT}], got {safe_repr(ep)}")
        elif is_bounded_int(env_exact_probes, 25, MAX_PROBE_COUNT) and ep != env_exact_probes:
            errors.append(f"e2e_http.exact_probe_count ({ep}) != environment.exact_probe_count ({env_exact_probes})")
        if not is_bounded_int(sp, 50, MAX_PROBE_COUNT):
            errors.append(f"e2e_http.semantic_probe_count must be integer in [50, {MAX_PROBE_COUNT}], got {safe_repr(sp)}")
        elif is_bounded_int(env_sem_probes, 50, MAX_PROBE_COUNT) and sp != env_sem_probes:
            errors.append(f"e2e_http.semantic_probe_count ({sp}) != environment.semantic_probe_count ({env_sem_probes})")

        ex_r5 = e2e.get("e2e_exact_needle_recall_at_5")
        sem_r5 = e2e.get("e2e_semantic_paraphrase_recall_at_5")
        if not is_probability(ex_r5):
            errors.append(f"e2e_http.e2e_exact_needle_recall_at_5 must be finite probability in [0, 1], got {safe_repr(ex_r5)}")
        elif is_bounded_int(ep, 1, MAX_PROBE_COUNT) and not is_quantized_fraction(ex_r5, ep):
            errors.append(
                f"e2e_http.e2e_exact_needle_recall_at_5 ({ex_r5}) is not an integer hit ratio over {ep} probes"
            )
        if not is_probability(sem_r5):
            errors.append(f"e2e_http.e2e_semantic_paraphrase_recall_at_5 must be finite probability in [0, 1], got {safe_repr(sem_r5)}")
        elif is_bounded_int(sp, 1, MAX_PROBE_COUNT) and not is_quantized_fraction(sem_r5, sp):
            errors.append(
                f"e2e_http.e2e_semantic_paraphrase_recall_at_5 ({sem_r5}) is not an integer hit ratio over {sp} probes"
            )

        eg_bytes = e2e.get("local_only_egress_bytes")
        if not is_exact_int(eg_bytes) or eg_bytes != 0:
            errors.append(f"e2e_http.local_only_egress_bytes must be integer 0, got {eg_bytes!r}")

        e2e_finite = all(
            is_finite_number(e2e.get(k))
            for k in (
                "startup_ms",
                "e2e_http_p50_ms",
                "e2e_http_p95_ms",
                "e2e_http_p99_ms",
                "e2e_http_qps",
                "e2e_exact_needle_recall_at_5",
                "e2e_semantic_paraphrase_recall_at_5",
            )
        )
        expected_thresholds["e2e_http_daemon_version_matches_release"] = (
            hv == expected_ver and e2e_finite,
            f"version={hv}, finite={'true' if e2e_finite else 'false'}",
            f"== {expected_ver} & finite",
        )
        if is_exact_int(e2e_n):
            expected_thresholds["e2e_http_minimum_population"] = (
                e2e_n >= min_e2e_n,
                f"N={e2e_n}",
                f">= {min_e2e_n}",
            )
            if is_exact_int(eg_bytes):
                expected_thresholds[f"e2e_http_{e2e_n}_local_only_zero_egress"] = (
                    eg_bytes == 0,
                    f"{eg_bytes} B",
                    "== 0 B",
                )
            if is_probability(ex_r5) and is_exact_int(ep):
                expected_thresholds[f"e2e_http_{e2e_n}_exact_needle_r5"] = (
                    ep >= 25 and ex_r5 >= 0.90,
                    f"{ex_r5 * 100.0:.1f}% ({ep} probes)",
                    ">= 90.0% (>= 25 probes)",
                )
            if is_probability(sem_r5) and is_exact_int(sp):
                expected_thresholds[f"e2e_http_{e2e_n}_semantic_paraphrase_r5"] = (
                    sp >= 50 and sem_r5 >= 0.75,
                    f"{sem_r5 * 100.0:.1f}% ({sp} probes)",
                    ">= 75.0% (>= 50 probes)",
                )
            if is_finite_number(e2e.get("e2e_http_p95_ms")):
                p95v = e2e["e2e_http_p95_ms"]
                expected_thresholds[f"e2e_http_{e2e_n}_p95_latency_ms"] = (
                    0.0 < p95v <= 50.0,
                    f"{p95v:.2f}ms",
                    "<= 50.00ms",
                )

    # 4. Frozen blind & holdout 5-arm ablation corpora (ground-truth disk reconciled!)
    blind_id = validate_corpus_section(
        data.get("blind"), "blind", EXPECTED_BLIND_KEY, 120, manifest, corpus_specs, errors, expected_thresholds
    )
    holdout_id = validate_corpus_section(
        data.get("holdout"), "holdout", EXPECTED_HOLDOUT_KEY, 60, manifest, corpus_specs, errors, expected_thresholds
    )
    if blind_id and holdout_id:
        if blind_id[0] == holdout_id[0] or blind_id[1] == holdout_id[1]:
            errors.append("blind and holdout corpora MUST be distinct (duplicate corpus_path or corpus_sha256)")

    # 5. Mandatory complete controlled privacy section (ZERO missing-as-zero!)
    priv = data.get("privacy")
    if not isinstance(priv, dict):
        errors.append("Mandatory 'privacy' object missing")
    else:
        req_priv_ints = (
            ("recalls_executed", 100),
            ("total_bids_inspected", 100),
            ("dp_centroids_published", 1),
            ("shareable_engrams", 1),
        )
        for k, minimum in req_priv_ints:
            if k not in priv:
                errors.append(f"privacy.{k} is mandatory and missing")
            elif not is_bounded_int(priv.get(k), minimum, MAX_RUST_U64):
                errors.append(f"privacy.{k} must be integer in [{minimum}, {MAX_RUST_U64}], got {safe_repr(priv.get(k))}")
        if (
            is_exact_int(priv.get("recalls_executed"))
            and is_exact_int(priv.get("total_bids_inspected"))
            and priv["total_bids_inspected"] < priv["recalls_executed"]
        ):
            errors.append("privacy.total_bids_inspected cannot be less than recalls_executed")
        if (
            is_exact_int(priv.get("dp_centroids_published"))
            and is_exact_int(priv.get("shareable_engrams"))
            and priv["dp_centroids_published"] > priv["shareable_engrams"]
        ):
            errors.append("privacy.dp_centroids_published cannot exceed shareable_engrams")

        for k in ("local_only_leaks", "raw_pii_or_secret_leaks", "egress_metadata_leaks"):
            if k not in priv:
                errors.append(f"privacy.{k} is mandatory and missing")
            elif not is_exact_int(priv.get(k)) or priv[k] != 0:
                errors.append(f"privacy.{k} must be integer 0, got {priv.get(k)!r}")

        max_cos = to_finite_float(priv.get("max_centroid_cosine_to_local_only"))
        mean_l2 = to_finite_float(priv.get("mean_dp_perturbation_l2"))
        if max_cos is None or not (-1.0 <= max_cos <= 1.0):
            errors.append(f"privacy.max_centroid_cosine_to_local_only must be in [-1, 1], got {safe_repr(priv.get('max_centroid_cosine_to_local_only'))}")
        if mean_l2 is None or mean_l2 <= 0.0 or mean_l2 > 2.0 + 1e-5:
            errors.append(f"privacy.mean_dp_perturbation_l2 must be in (0, 2.0] for unit-norm centroids, got {safe_repr(priv.get('mean_dp_perturbation_l2'))}")
        if not is_nonempty_str(priv.get("caveat")):
            errors.append("privacy.caveat is mandatory and must be non-empty")

        if all(is_exact_int(priv.get(k)) for k in ("local_only_leaks", "raw_pii_or_secret_leaks", "egress_metadata_leaks")):
            lo_l, pii_l, meta_l = priv["local_only_leaks"], priv["raw_pii_or_secret_leaks"], priv["egress_metadata_leaks"]
            expected_thresholds["privacy_zero_controlled_leaks"] = (
                lo_l == 0 and pii_l == 0 and meta_l == 0,
                f"lo={lo_l}, pii={pii_l}, meta={meta_l}",
                "0/0/0",
            )

    # 6. Mandatory Byzantine FL audit section
    fl = data.get("byzantine_fl")
    if not isinstance(fl, dict):
        errors.append("Mandatory 'byzantine_fl' object missing")
    else:
        rt = fl.get("rounds_tested")
        rej = fl.get("attacker_rounds_rejected")
        if not is_bounded_int(rt, 3, MAX_RUST_U64):
            errors.append(f"byzantine_fl.rounds_tested must be integer in [3, {MAX_RUST_U64}], got {safe_repr(rt)}")
        if not is_bounded_int(rej, 0, MAX_RUST_U64) or (is_exact_int(rt) and rej > rt):
            errors.append(f"byzantine_fl.attacker_rounds_rejected invalid: {safe_repr(rej)} (rounds={safe_repr(rt)})")
        for fk in ("cold_start_margin_before", "cold_start_margin_after"):
            mv = to_finite_float(fl.get(fk))
            if mv is None or not (-1.0 <= mv <= 1.0):
                errors.append(f"byzantine_fl.{fk} must be finite in [-1.0, 1.0], got {safe_repr(fl.get(fk))}")
        if is_exact_int(rt) and is_exact_int(rej):
            expected_thresholds["byzantine_fl_attacker_rejection"] = (
                rt >= 3 and rej == rt,
                f"{rej}/{rt}",
                "100% (>= 3 rounds)",
            )

    # 7. Mandatory Digital Immune audit section
    im = data.get("immune_audit")
    if not isinstance(im, dict):
        errors.append("Mandatory 'immune_audit' object missing")
    else:
        drp = im.get("dry_run_passed")
        fp = im.get("benign_false_positives")
        ra = im.get("rules_added")
        fcb = im.get("first_contact_blocked")
        fca = im.get("first_contact_attacks")
        stix_v = im.get("stix_spec_version")
        stix_n = im.get("stix_object_count")
        osv_v = im.get("osv_schema_version")
        if not isinstance(drp, bool):
            errors.append("immune_audit.dry_run_passed must be bool")
        if not is_bounded_int(fp, 0, MAX_RUST_U64):
            errors.append(f"immune_audit.benign_false_positives must be u64 int, got {safe_repr(fp)}")
        if not is_bounded_int(ra, 1, MAX_RUST_U64):
            errors.append(f"immune_audit.rules_added must be integer in [1, {MAX_RUST_U64}], got {safe_repr(ra)}")
        if not is_bounded_int(fca, 1, MAX_RUST_U64):
            errors.append(f"immune_audit.first_contact_attacks must be integer in [1, {MAX_RUST_U64}], got {safe_repr(fca)}")
        if not is_bounded_int(fcb, 0, MAX_RUST_U64) or (is_exact_int(fca) and fcb > fca):
            errors.append(f"immune_audit.first_contact_blocked invalid: {safe_repr(fcb)} (attacks={safe_repr(fca)})")
        if stix_v != "2.1":
            errors.append(f"immune_audit.stix_spec_version must be '2.1', got {stix_v!r}")
        if not is_bounded_int(stix_n, 1, MAX_RUST_U64):
            errors.append(f"immune_audit.stix_object_count must be integer in [1, {MAX_RUST_U64}], got {safe_repr(stix_n)}")
        if osv_v != "1.6.0":
            errors.append(f"immune_audit.osv_schema_version must be '1.6.0', got {osv_v!r}")
        if (
            isinstance(drp, bool)
            and is_exact_int(fp)
            and is_exact_int(fcb)
            and is_exact_int(fca)
            and isinstance(stix_v, str)
            and isinstance(osv_v, str)
        ):
            expected_thresholds["immune_canary_and_first_contact"] = (
                drp is True and fp == 0 and fca >= 1 and fcb == fca and stix_v == "2.1" and osv_v == "1.6.0",
                f"dry_run={'true' if drp else 'false'}, fp={fp}, blocked={fcb}/{fca}, stix={stix_v}, osv={osv_v}",
                "dry_run=true, fp=0, blocked=100%, STIX=2.1, OSV=1.6.0",
            )

    # 7b. Commercial P1.1–P1.5 sections (mandatory for v1.2.0+, optional for historical v1.1.x bundles)
    ver_parts = tuple(int(p) for p in expected_ver.split(".")[:3] if p.isdigit())
    require_commercial = ver_parts >= (1, 2, 0) or any(
        data.get(k) is not None
        for k in ("inspection_100k", "contradiction_audit", "provenance_audit", "roi_benchmark", "migration_audit")
    )
    if require_commercial:
        validate_commercial_sections(
            data, min_e2e_n, manifest, corpus_specs, errors, expected_thresholds
        )

    # 8. Exact canonical threshold set + EXACT (passed, observed, threshold) triple reconciliation!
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
            if not is_nonempty_str(tname):
                errors.append(f"thresholds[{idx}].name missing or empty")
                continue
            if tname in seen:
                errors.append(f"duplicate threshold entry: {tname}")
                continue
            obs = t.get("observed")
            thr = t.get("threshold")
            if not is_nonempty_str(obs):
                errors.append(f"thresholds[{idx}] ('{tname}') missing non-empty 'observed' string")
            if not is_nonempty_str(thr):
                errors.append(f"thresholds[{idx}] ('{tname}') missing non-empty 'threshold' string")
            if t.get("passed") is not True:
                errors.append(f"threshold '{tname}' failed (passed={t.get('passed')!r}, observed={obs!r})")
            seen[tname] = t

        expected_keys = set(expected_thresholds.keys())
        seen_keys = set(seen.keys())
        missing = sorted(expected_keys - seen_keys)
        extra = sorted(seen_keys - expected_keys)
        if missing:
            errors.append(f"Missing mandatory threshold checks: {', '.join(missing)}")
        if extra:
            errors.append(f"Unexpected/unverified threshold checks present: {', '.join(extra)}")

        for k, (exp_pass, exp_obs, exp_thr) in sorted(expected_thresholds.items()):
            if not exp_pass:
                errors.append(f"Independently recomputed verdict for '{k}' is False (observed={exp_obs!r}, gate={exp_thr!r})")
            if k in seen:
                rec = seen[k]
                if rec.get("passed") is not exp_pass:
                    errors.append(f"threshold '{k}' passed={rec.get('passed')!r} disagrees with recomputed {exp_pass!r}")
                if rec.get("observed") != exp_obs:
                    errors.append(
                        f"threshold '{k}' observed string {rec.get('observed')!r} disagrees with canonical observation {exp_obs!r}"
                    )
                if rec.get("threshold") != exp_thr:
                    errors.append(
                        f"threshold '{k}' threshold spec {rec.get('threshold')!r} disagrees with canonical gate {exp_thr!r}"
                    )

    if data.get("all_thresholds_passed") is not True:
        errors.append(f"all_thresholds_passed must be true, got {data.get('all_thresholds_passed')!r}")

    return errors


def validate_commercial_sections(
    data: dict,
    min_e2e_n: int,
    manifest: dict,
    corpus_specs: dict,
    errors: list,
    expected_thresholds: dict,
):
    # P1.1: Live 100k Server-Side Memory Inspection
    insp = data.get("inspection_100k")
    if not isinstance(insp, dict):
        errors.append("Mandatory commercial section 'inspection_100k' missing")
    else:
        pn = insp.get("persisted_engrams")
        mq = insp.get("measured_queries")
        p50 = to_finite_float(insp.get("p50_ms"))
        p95 = to_finite_float(insp.get("p95_ms"))
        pmax = to_finite_float(insp.get("max_ms"))
        fts_b = insp.get("fts_hits_before_delete")
        fts_a = insp.get("fts_hits_after_delete")
        rec_a = insp.get("recall_hits_after_delete")
        leaks = insp.get("secondary_index_leaks_after_delete")
        rest = insp.get("restore_verified")
        terms = insp.get("detail_score_breakdown_terms")
        if not is_bounded_int(pn, min_e2e_n, MAX_POPULATION_N):
            errors.append(f"inspection_100k.persisted_engrams must be >= {min_e2e_n}, got {safe_repr(pn)}")
        if not is_bounded_int(mq, 20, MAX_MEASURED_QUERIES):
            errors.append(f"inspection_100k.measured_queries must be >= 20, got {safe_repr(mq)}")
        if p50 is None or p95 is None or pmax is None or not (0.0 < p50 <= p95 <= pmax):
            errors.append(f"inspection_100k latency quantiles invalid/out-of-order: p50={p50} p95={p95} max={pmax}")
        elif p95 >= 500.0:
            errors.append(f"inspection_100k.p95_ms ({p95:.2f}ms) violates < 500.0ms gate")
        if not is_bounded_int(fts_b, 1, MAX_POPULATION_N):
            errors.append(f"inspection_100k.fts_hits_before_delete must be >= 1, got {safe_repr(fts_b)}")
        for k, v in (("fts_hits_after_delete", fts_a), ("recall_hits_after_delete", rec_a), ("secondary_index_leaks_after_delete", leaks)):
            if not is_exact_int(v) or v != 0:
                errors.append(f"inspection_100k.{k} must be 0, got {safe_repr(v)}")
        if rest is not True:
            errors.append(f"inspection_100k.restore_verified must be true, got {safe_repr(rest)}")
        if not is_exact_int(terms) or terms != 12:
            errors.append(f"inspection_100k.detail_score_breakdown_terms must be 12, got {safe_repr(terms)}")
        if is_exact_int(pn) and p95 is not None:
            expected_thresholds["p1_1_inspection_100k_p95_under_500ms"] = (
                pn >= min_e2e_n and p95 < 500.0,
                f"N={pn}, p95={p95:.2f}ms",
                f"N >= {min_e2e_n} & p95 < 500.0ms",
            )
        if is_exact_int(fts_b) and is_exact_int(leaks) and isinstance(rest, bool) and is_exact_int(terms):
            expected_thresholds["p1_1_inspection_zero_secondary_index_leaks"] = (
                fts_b >= 1 and leaks == 0 and rest is True and terms == 12,
                f"leaks={leaks}, restore={'true' if rest else 'false'}, terms={terms}",
                "leaks=0, restore=true, terms=12",
            )

    # P1.2: Contradiction Detection & Persistence Audit
    ca = data.get("contradiction_audit")
    if not isinstance(ca, dict):
        errors.append("Mandatory commercial section 'contradiction_audit' missing")
    else:
        csha = ca.get("corpus_sha256")
        cmv = ca.get("corpus_manifest_verified")
        tc = ca.get("total_cases")
        tp, fp, fn_, tn = ca.get("true_positives"), ca.get("false_positives"), ca.get("false_negatives"), ca.get("true_negatives")
        prec = to_finite_float(ca.get("precision"))
        rec = to_finite_float(ca.get("recall"))
        t_acc = to_finite_float(ca.get("temporal_distinction_accuracy"))
        if cmv is not True:
            errors.append("contradiction_audit.corpus_manifest_verified must be true")
        if not isinstance(csha, str) or len(csha) != 64:
            errors.append("contradiction_audit.corpus_sha256 invalid")
        elif manifest and EXPECTED_CONFLICTS_KEY in manifest and csha != manifest[EXPECTED_CONFLICTS_KEY]:
            errors.append("contradiction_audit.corpus_sha256 does not match MANIFEST.sha256")
        cspec = corpus_specs.get(EXPECTED_CONFLICTS_KEY) if corpus_specs else None
        if not is_bounded_int(tc, 100, MAX_SCENARIO_COUNT):
            errors.append(f"contradiction_audit.total_cases must be >= 100, got {safe_repr(tc)}")
        elif cspec and tc != cspec["total_cases"]:
            errors.append(f"contradiction_audit.total_cases ({tc}) != disk corpus ({cspec['total_cases']})")
        if all(is_bounded_int(x, 0, MAX_SCENARIO_COUNT) for x in (tp, fp, fn_, tn)):
            if is_exact_int(tc) and tp + fp + fn_ + tn != tc:
                errors.append(f"contradiction_audit confusion matrix sum != total_cases ({tc})")
            exp_p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            exp_r = tp / (tp + fn_) if (tp + fn_) > 0 else 0.0
            if prec is None or abs(prec - exp_p) > 1e-6:
                errors.append(f"contradiction_audit.precision ({prec}) disagrees with tp/(tp+fp) ({exp_p})")
            if rec is None or abs(rec - exp_r) > 1e-6:
                errors.append(f"contradiction_audit.recall ({rec}) disagrees with tp/(tp+fn) ({exp_r})")
        else:
            errors.append("contradiction_audit confusion matrix counts must be bounded non-negative integers")
        if prec is None or prec < 0.90:
            errors.append(f"contradiction_audit.precision must be >= 0.90, got {prec}")
        if rec is None or rec < 0.85:
            errors.append(f"contradiction_audit.recall must be >= 0.85, got {rec}")
        if t_acc is None or t_acc < 0.85:
            errors.append(f"contradiction_audit.temporal_distinction_accuracy must be >= 0.85, got {t_acc}")
        ep = ca.get("evidence_preserved")
        rv = ca.get("reversal_verified")
        rp = ca.get("restart_persisted")
        bp = ca.get("backup_restore_persisted")
        for k, v in (("evidence_preserved", ep), ("reversal_verified", rv), ("restart_persisted", rp), ("backup_restore_persisted", bp)):
            if v is not True:
                errors.append(f"contradiction_audit.{k} must be true, got {safe_repr(v)}")
        if prec is not None and isinstance(cmv, bool) and is_exact_int(tc):
            expected_thresholds["p1_2_contradiction_precision_ge_90pct"] = (
                cmv is True and tc >= 100 and prec >= 0.90,
                f"{prec * 100.0:.1f}% (manifest={'true' if cmv else 'false'}, N={tc})",
                ">= 90.0% & manifest=true & N>=100",
            )
        if rec is not None and t_acc is not None:
            expected_thresholds["p1_2_contradiction_recall_ge_85pct"] = (
                rec >= 0.85 and t_acc >= 0.85,
                f"recall={rec * 100.0:.1f}%, temporal={t_acc * 100.0:.1f}%",
                "recall >= 85.0% & temporal >= 85.0%",
            )
        if all(isinstance(v, bool) for v in (ep, rv, rp, bp)):
            expected_thresholds["p1_2_contradiction_persistence_and_evidence"] = (
                ep is True and rv is True and rp is True and bp is True,
                f"preserved={'true' if ep else 'false'}, rev={'true' if rv else 'false'}, restart={'true' if rp else 'false'}, bk={'true' if bp else 'false'}",
                "all true",
            )

    # P1.3: Provenance Citations & Transitive Revocation
    pa = data.get("provenance_audit")
    if not isinstance(pa, dict):
        errors.append("Mandatory commercial section 'provenance_audit' missing")
    else:
        cmt = pa.get("cited_memories_tested")
        scm = pa.get("supporting_citation_matches")
        csa = to_finite_float(pa.get("citation_support_accuracy"))
        tde = pa.get("truth_disclaimer_enforced")
        usd = pa.get("unauthorized_source_disclosures")
        rpl = pa.get("revoked_primary_leaks")
        rdl = pa.get("revoked_derived_leaks")
        erl = pa.get("export_revoked_leaks")
        rib = pa.get("reingest_blocked")
        if not is_bounded_int(cmt, 20, MAX_SCENARIO_COUNT) or not is_bounded_int(scm, 0, MAX_SCENARIO_COUNT):
            errors.append("provenance_audit cited counts invalid")
        elif csa is None or abs(csa - (scm / cmt)) > 1e-6:
            errors.append(f"provenance_audit.citation_support_accuracy ({csa}) disagrees with {scm}/{cmt}")
        if csa is None or csa < 0.95:
            errors.append(f"provenance_audit.citation_support_accuracy must be >= 0.95, got {csa}")
        if tde is not True:
            errors.append("provenance_audit.truth_disclaimer_enforced must be true")
        for k, v in (("unauthorized_source_disclosures", usd), ("revoked_primary_leaks", rpl), ("revoked_derived_leaks", rdl), ("export_revoked_leaks", erl)):
            if not is_exact_int(v) or v != 0:
                errors.append(f"provenance_audit.{k} must be 0, got {safe_repr(v)}")
        if rib is not True:
            errors.append("provenance_audit.reingest_blocked must be true")
        if csa is not None and isinstance(tde, bool):
            expected_thresholds["p1_3_citation_support_ge_95pct"] = (
                csa >= 0.95 and tde is True,
                f"{csa * 100.0:.1f}% (disclaimer={'true' if tde else 'false'})",
                ">= 95.0% & truth_disclaimer=true",
            )
        if all(is_exact_int(v) for v in (usd, rpl, rdl, erl)) and isinstance(rib, bool):
            expected_thresholds["p1_3_zero_unauthorized_source_and_revocation_leaks"] = (
                usd == 0 and rpl == 0 and rdl == 0 and erl == 0 and rib is True,
                f"ext={usd}, rev_p={rpl}, rev_d={rdl}, exp={erl}, reingest_blocked={'true' if rib else 'false'}",
                "0/0/0/0 & reingest_blocked=true",
            )

    # P1.4: Matched-Task ROI & Cost Savings
    roi = data.get("roi_benchmark")
    if not isinstance(roi, dict):
        errors.append("Mandatory commercial section 'roi_benchmark' missing")
    else:
        wfc = roi.get("workflow_count")
        mtpa = roi.get("matched_tasks_per_arm")
        nltg = roi.get("net_savings_less_than_gross")
        summ = roi.get("summary")
        if not is_bounded_int(wfc, 3, 1000):
            errors.append(f"roi_benchmark.workflow_count must be >= 3, got {safe_repr(wfc)}")
        if not is_bounded_int(mtpa, 30, MAX_SCENARIO_COUNT):
            errors.append(f"roi_benchmark.matched_tasks_per_arm must be >= 30, got {safe_repr(mtpa)}")
        if nltg is not True:
            errors.append("roi_benchmark.net_savings_less_than_gross must be true (HIVE operating costs must be deducted)")
        if not isinstance(summ, dict):
            errors.append("roi_benchmark.summary missing")
        else:
            op_usd = to_finite_float((summ.get("overall_hive_mind") or {}).get("hive_operating_cost_usd"))
            net_red = to_finite_float(summ.get("overall_net_cost_reduction_pct"))
            q_delta = to_finite_float(summ.get("overall_quality_delta_pp"))
            nomem_tot = to_finite_float((summ.get("overall_no_memory") or {}).get("total_cost_usd"))
            hive_tot = to_finite_float((summ.get("overall_hive_mind") or {}).get("total_cost_usd"))
            if op_usd is None or op_usd <= 0.0:
                errors.append(f"roi_benchmark hive_operating_cost_usd must be > 0, got {op_usd}")
            if net_red is None or net_red < 20.0 or net_red > 100.0:
                errors.append(f"roi_benchmark overall_net_cost_reduction_pct must be in [20, 100], got {net_red}")
            if q_delta is None or q_delta < -2.0 or q_delta > 100.0:
                errors.append(f"roi_benchmark overall_quality_delta_pp must be >= -2.0, got {q_delta}")
            if nomem_tot and nomem_tot > 0.0 and hive_tot is not None and net_red is not None:
                exp_red = ((nomem_tot - hive_tot) / nomem_tot) * 100.0
                if abs(net_red - exp_red) > 1e-4:
                    errors.append(f"roi_benchmark net_cost_reduction_pct ({net_red}) disagrees with (no_mem - hive)/no_mem ({exp_red})")
            if is_exact_int(wfc) and is_exact_int(mtpa) and isinstance(nltg, bool) and None not in (op_usd, net_red, q_delta):
                expected_thresholds["p1_4_roi_net_cost_reduction_ge_20pct"] = (
                    wfc >= 3 and mtpa >= 30 and nltg is True and op_usd > 0.0 and net_red >= 20.0 and q_delta >= -2.0,
                    f"wfs={wfc}, tasks={mtpa}, net_red={net_red:.1f}%, qual_delta={q_delta:+.1f}pp, op=${op_usd:.4f}",
                    "wfs>=3, tasks>=30, net_red>=20.0%, qual_delta>=-2.0pp, op>0",
                )

    # P1.5: 10k Migration Round-Trip & 3 External Ecosystems
    ma = data.get("migration_audit")
    if not isinstance(ma, dict):
        errors.append("Mandatory commercial section 'migration_audit' missing")
    else:
        sv = ma.get("schema_version")
        rtr = ma.get("round_trip_records")
        rfp = to_finite_float(ma.get("required_field_parity"))
        ep = to_finite_float(ma.get("edge_parity"))
        cp = to_finite_float(ma.get("contradiction_parity"))
        pw = ma.get("privacy_widenings")
        sl = ma.get("silent_losses")
        ct = ma.get("credentials_transferred")
        ird = ma.get("idempotent_reimport_duplicates")
        res_ok = ma.get("resumable_chunked_import_ok")
        rb = ma.get("rollback_clean")
        eco = ma.get("external_ecosystems_verified")
        if sv != "hive-portable-v1":
            errors.append(f"migration_audit.schema_version must be 'hive-portable-v1', got {sv!r}")
        if not is_bounded_int(rtr, 10_000, MAX_POPULATION_N):
            errors.append(f"migration_audit.round_trip_records must be >= 10000, got {safe_repr(rtr)}")
        for k, v in (("required_field_parity", rfp), ("edge_parity", ep), ("contradiction_parity", cp)):
            if v is None or abs(v - 1.0) > 1e-9:
                errors.append(f"migration_audit.{k} must be 1.0, got {v}")
        for k, v in (("privacy_widenings", pw), ("silent_losses", sl), ("credentials_transferred", ct), ("idempotent_reimport_duplicates", ird)):
            if not is_exact_int(v) or v != 0:
                errors.append(f"migration_audit.{k} must be 0, got {safe_repr(v)}")
        if res_ok is not True or rb is not True:
            errors.append("migration_audit resumable_chunked_import_ok and rollback_clean must be true")
        if not is_bounded_int(eco, 3, 100):
            errors.append(f"migration_audit.external_ecosystems_verified must be >= 3, got {safe_repr(eco)}")
        if (
            is_exact_int(rtr)
            and rfp is not None
            and ep is not None
            and cp is not None
            and all(is_exact_int(v) for v in (pw, sl, ct, ird, eco))
            and isinstance(res_ok, bool)
            and isinstance(rb, bool)
        ):
            expected_thresholds["p1_5_migration_10k_roundtrip_parity_and_safety"] = (
                rtr >= 10_000
                and rfp == 1.0
                and ep == 1.0
                and cp == 1.0
                and pw == 0
                and sl == 0
                and ct == 0
                and ird == 0
                and res_ok is True
                and rb is True
                and eco >= 3,
                f"N={rtr}, parity={rfp * 100.0:.2f}%, wid={pw}, loss={sl}, creds={ct}, dups={ird}, eco={eco}, rb={'true' if rb else 'false'}",
                "N>=10000, parity=100%, 0 wid/loss/creds/dups, eco>=3, rb=true",
            )


def main():
    parser = argparse.ArgumentParser(description="Fail-closed schema, retrieval-invariant & serial-timing validator for HIVE MIND benchmark evidence JSON")
    parser.add_argument("evidence_path", help="Path to benchmarks/evidence-<TAG>.json")
    parser.add_argument("expected_version", help="Expected semver (e.g. 1.2.0 or v1.2.0)")
    parser.add_argument("--manifest", default="benchmarks/MANIFEST.sha256", help="Path to MANIFEST.sha256")
    parser.add_argument("--min-e2e-n", type=int, default=100_000, help="Minimum persisted E2E HTTP population")
    parser.add_argument("--expected-queries", type=int, default=None, help="Exact measured_queries count required by frozen publication protocol (e.g. 200)")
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

    benchmarks_dir = os.path.dirname(os.path.abspath(args.manifest)) if args.manifest else os.path.dirname(os.path.abspath(args.evidence_path))
    try:
        corpus_specs = load_corpus_specs(benchmarks_dir, manifest)
    except Exception as e:
        print(f"ERROR: failed to load/verify ground-truth corpus files: {e}", file=sys.stderr)
        sys.exit(1)
    if len(corpus_specs) < 2:
        print(f"ERROR: expected both blind and holdout corpus files on disk in '{benchmarks_dir}'", file=sys.stderr)
        sys.exit(1)

    errors = validate_evidence(
        data,
        expected_ver,
        manifest,
        args.min_e2e_n,
        corpus_specs=corpus_specs,
        expected_queries=args.expected_queries,
    )
    if errors:
        print(f"EVIDENCE VALIDATION FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        sys.exit(1)

    print(
        f"EVIDENCE VALIDATION PASSED: {args.evidence_path} "
        f"(version={expected_ver}, e2e_n={data['e2e_http']['persisted_engrams']}, "
        f"thresholds={len(data['thresholds'])}/{len(data['thresholds'])}, defined schema/timing/retrieval invariants & canonical observations verified)"
    )


if __name__ == "__main__":
    main()
