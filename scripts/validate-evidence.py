#!/usr/bin/env python3
"""Fail-closed validator for HIVE MIND release benchmark evidence bundles.

Independently validates the FULL evidence schema, finite metrics, mandatory sections,
daemon/crate version parity, 100k population (in --release mode), MANIFEST.sha256
corpus hashes, 5-arm ablation fields, mandatory multihop_causal category, and every
individual threshold entry (never trusting `all_thresholds_passed` alone).

Usage:
  python3 scripts/validate-evidence.py <evidence.json> <expected_version> [--manifest benchmarks/MANIFEST.sha256] [--min-e2e-n 100000]
"""

import argparse
import json
import math
import os
import sys


def is_finite_number(val) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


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


def validate_arm(arm, label: str, errors: list):
    if not isinstance(arm, dict):
        errors.append(f"{label} must be an object")
        return
    for k in ("recall_at_1", "recall_at_5", "mrr_at_5", "ndcg_at_5"):
        v = arm.get(k)
        if not is_finite_number(v) or v < 0.0 or v > 1.0:
            errors.append(f"{label}.{k} must be a finite probability in [0, 1], got {v!r}")


def validate_corpus_section(sec, name: str, manifest: dict, errors: list):
    if not isinstance(sec, dict):
        errors.append(f"Mandatory section '{name}' missing or not an object")
        return
    if sec.get("corpus_manifest_verified") is not True:
        errors.append(f"{name}.corpus_manifest_verified must be true")
    cpath = sec.get("corpus_path")
    csha = sec.get("corpus_sha256")
    if not isinstance(cpath, str) or not cpath:
        errors.append(f"{name}.corpus_path missing")
    norm_key = normalize_manifest_key(cpath) if isinstance(cpath, str) else ""
    if not isinstance(csha, str) or len(csha) != 64:
        errors.append(f"{name}.corpus_sha256 invalid")
    elif manifest and norm_key in manifest and manifest[norm_key] != csha:
        errors.append(f"{name}.corpus_sha256 does not match MANIFEST.sha256 for {norm_key}")
    elif manifest and norm_key not in manifest:
        errors.append(f"{name}.corpus_path '{cpath}' (key '{norm_key}') not found in MANIFEST.sha256")

    if not isinstance(sec.get("total_scenarios"), int) or sec["total_scenarios"] < 60:
        errors.append(f"{name}.total_scenarios must be integer >= 60")
    if not isinstance(sec.get("bootstrap_resamples"), int) or sec["bootstrap_resamples"] < 1000:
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
        "structured_mrr_lift",
        "equal_doc_signals_mrr_lift",
    ):
        validate_ci(sec.get(ci_key), f"{name}.{ci_key}", errors)
        ci = sec.get(ci_key)
        if isinstance(ci, dict) and is_finite_number(ci.get("ci95_low")) and ci["ci95_low"] <= 0.0:
            errors.append(f"{name}.{ci_key}.ci95_low must be > 0.0, got {ci['ci95_low']}")

    cats = sec.get("categories")
    if not isinstance(cats, list) or len(cats) == 0:
        errors.append(f"{name}.categories must be a non-empty list")
        return
    mh = next((c for c in cats if isinstance(c, dict) and c.get("category") == "multihop_causal"), None)
    if mh is None:
        errors.append(f"{name}.categories missing mandatory 'multihop_causal' category")
    else:
        validate_arm(mh.get("hive_structured"), f"{name}.multihop_causal.hive_structured", errors)
        r5 = (mh.get("hive_structured") or {}).get("recall_at_5")
        if not is_finite_number(r5) or r5 < 0.70:
            errors.append(f"{name}.multihop_causal.hive_structured.recall_at_5 must be >= 0.70, got {r5!r}")


def validate_evidence(data: dict, expected_ver: str, manifest: dict, min_e2e_n: int) -> list:
    errors = []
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
        if not isinstance(env.get("logical_cpus"), int) or env["logical_cpus"] < 1:
            errors.append("environment.logical_cpus must be positive int")

    # 2. Scale section (must include >= 100k with 25 exact & 50 semantic probes)
    scale = data.get("scale")
    if not isinstance(scale, list) or len(scale) == 0:
        errors.append("Mandatory 'scale' array missing or empty")
    else:
        last = scale[-1]
        if not isinstance(last, dict):
            errors.append("scale[-1] must be an object")
        else:
            if not isinstance(last.get("n"), int) or last["n"] < 100_000:
                errors.append(f"scale[-1].n must be >= 100000, got {last.get('n')!r}")
            for k in ("p50_ms", "p95_ms", "p99_ms", "qps", "exact_id_needle_recall_at_5", "semantic_paraphrase_recall_at_5"):
                if not is_finite_number(last.get(k)) or last[k] < 0.0:
                    errors.append(f"scale[-1].{k} must be finite non-negative number, got {last.get(k)!r}")
            if not isinstance(last.get("exact_probe_count"), int) or last["exact_probe_count"] < 25:
                errors.append(f"scale[-1].exact_probe_count must be >= 25, got {last.get('exact_probe_count')!r}")
            if not isinstance(last.get("semantic_probe_count"), int) or last["semantic_probe_count"] < 50:
                errors.append(f"scale[-1].semantic_probe_count must be >= 50, got {last.get('semantic_probe_count')!r}")
            if is_finite_number(last.get("exact_id_needle_recall_at_5")) and last["exact_id_needle_recall_at_5"] < 0.90:
                errors.append("scale[-1].exact_id_needle_recall_at_5 < 0.90")
            if is_finite_number(last.get("semantic_paraphrase_recall_at_5")) and last["semantic_paraphrase_recall_at_5"] < 0.75:
                errors.append("scale[-1].semantic_paraphrase_recall_at_5 < 0.75")

    # 3. E2E HTTP daemon section
    e2e = data.get("e2e_http")
    if not isinstance(e2e, dict):
        errors.append("Mandatory 'e2e_http' object missing")
    else:
        hv = e2e.get("hived_version")
        if hv != expected_ver:
            errors.append(f"e2e_http.hived_version mismatch: expected '{expected_ver}', got {hv!r}")
        persisted = e2e.get("persisted_engrams")
        if not isinstance(persisted, int) or persisted < min_e2e_n:
            errors.append(f"e2e_http.persisted_engrams must be >= {min_e2e_n}, got {persisted!r}")
        for k in (
            "startup_ms",
            "e2e_http_p50_ms",
            "e2e_http_p95_ms",
            "e2e_http_p99_ms",
            "e2e_http_qps",
            "e2e_exact_needle_recall_at_5",
            "e2e_semantic_paraphrase_recall_at_5",
        ):
            if not is_finite_number(e2e.get(k)) or e2e[k] < 0.0:
                errors.append(f"e2e_http.{k} must be finite non-negative number, got {e2e.get(k)!r}")
        if not isinstance(e2e.get("exact_probe_count"), int) or e2e["exact_probe_count"] < 25:
            errors.append(f"e2e_http.exact_probe_count must be >= 25, got {e2e.get('exact_probe_count')!r}")
        if not isinstance(e2e.get("semantic_probe_count"), int) or e2e["semantic_probe_count"] < 50:
            errors.append(f"e2e_http.semantic_probe_count must be >= 50, got {e2e.get('semantic_probe_count')!r}")
        if e2e.get("local_only_egress_bytes") != 0:
            errors.append(f"e2e_http.local_only_egress_bytes must be 0, got {e2e.get('local_only_egress_bytes')!r}")
        if is_finite_number(e2e.get("e2e_http_p95_ms")) and e2e["e2e_http_p95_ms"] > 50.0:
            errors.append(f"e2e_http.e2e_http_p95_ms must be <= 50.0, got {e2e['e2e_http_p95_ms']}")
        if is_finite_number(e2e.get("e2e_exact_needle_recall_at_5")) and e2e["e2e_exact_needle_recall_at_5"] < 0.90:
            errors.append("e2e_http.e2e_exact_needle_recall_at_5 < 0.90")
        if is_finite_number(e2e.get("e2e_semantic_paraphrase_recall_at_5")) and e2e["e2e_semantic_paraphrase_recall_at_5"] < 0.75:
            errors.append("e2e_http.e2e_semantic_paraphrase_recall_at_5 < 0.75")

    # 4. Frozen blind & holdout 5-arm ablation corpora
    validate_corpus_section(data.get("blind"), "blind", manifest, errors)
    validate_corpus_section(data.get("holdout"), "holdout", manifest, errors)

    # 5. Controlled privacy audit
    priv = data.get("privacy")
    if not isinstance(priv, dict):
        errors.append("Mandatory 'privacy' object missing")
    else:
        for k in ("local_only_leaks", "raw_pii_or_secret_leaks", "egress_metadata_leaks"):
            if priv.get(k) != 0:
                errors.append(f"privacy.{k} must be 0, got {priv.get(k)!r}")

    # 6. Individual thresholds array (never trust aggregate boolean alone!)
    thresholds = data.get("thresholds")
    if not isinstance(thresholds, list) or len(thresholds) < 20:
        errors.append(
            f"thresholds must contain >= 20 individual checks, got {len(thresholds) if isinstance(thresholds, list) else type(thresholds).__name__}"
        )
    else:
        seen_names = set()
        for idx, t in enumerate(thresholds):
            if not isinstance(t, dict):
                errors.append(f"thresholds[{idx}] must be an object")
                continue
            tname = t.get("name")
            if not isinstance(tname, str) or not tname:
                errors.append(f"thresholds[{idx}].name missing")
            elif tname in seen_names:
                errors.append(f"duplicate threshold entry: {tname}")
            else:
                seen_names.add(tname)
            if t.get("passed") is not True:
                errors.append(f"threshold '{tname}' failed (passed={t.get('passed')!r}, observed={t.get('observed')!r})")

        required_names = {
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
            "e2e_http_daemon_version_matches_release",
            "e2e_http_minimum_population",
            "privacy_zero_controlled_leaks",
        }
        missing = sorted(required_names - seen_names)
        if missing:
            errors.append(f"Missing mandatory threshold checks: {', '.join(missing)}")

    if data.get("all_thresholds_passed") is not True:
        errors.append(f"all_thresholds_passed must be true, got {data.get('all_thresholds_passed')!r}")

    return errors


def main():
    parser = argparse.ArgumentParser(description="Fail-closed validator for HIVE MIND benchmark evidence JSON")
    parser.add_argument("evidence_path", help="Path to benchmarks/evidence-<TAG>.json")
    parser.add_argument("expected_version", help="Expected semver (e.g. 1.1.3 or v1.1.3)")
    parser.add_argument("--manifest", default="benchmarks/MANIFEST.sha256", help="Path to MANIFEST.sha256")
    parser.add_argument("--min-e2e-n", type=int, default=100_000, help="Minimum persisted E2E HTTP population")
    args = parser.parse_args()

    expected_ver = args.expected_version.lstrip("v")
    try:
        with open(args.evidence_path, "r", encoding="utf-8") as f:
            raw = f.read()
        # Reject non-standard JSON NaN/Infinity tokens strictly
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
        f"thresholds={len(data['thresholds'])}/{len(data['thresholds'])})"
    )


if __name__ == "__main__":
    main()
