#!/usr/bin/env python3
"""Machine-verified reconciliation of README.md headline metrics against benchmarks/evidence-vX.Y.Z.json.

Prevents stale or drifted numbers in README.md from shipping by recomputing every
formatted table row, summary bullet, lift interval, multihop/non-multihop breakdown,
and controlled privacy/FL/immune audit metric directly from the validated evidence JSON
and asserting exact verbatim presence in README.md.

Usage:
  python3 scripts/check-readme-reconciliation.py benchmarks/evidence-v1.1.7.json [README.md]
  python3 scripts/check-readme-reconciliation.py benchmarks/evidence-v1.1.7.json --print-expected
"""

import argparse
import json
import os
import sys


def fmt_pct(v: float) -> str:
    return f"{v * 100.0:.1f}%"


def fmt_signed_pp(v: float) -> str:
    val = v * 100.0
    if abs(val) < 1e-9:
        return "+0.0"
    return f"{val:+.1f}"


def fmt_signed_4(v: float) -> str:
    if abs(v) < 1e-9:
        return "+0.0000"
    return f"{v:+.4f}"


def compute_non_multihop_eqdoc_diff(corpus: dict) -> float:
    num = 0.0
    den = 0
    for cat in corpus["categories"]:
        if cat["category"] == "multihop_causal":
            continue
        sc = cat["scenarios"]
        num += sc * (
            cat["hive_structured"]["mrr_at_5"] - cat["flat_equal_doc_signals"]["mrr_at_5"]
        )
        den += sc
    return num / den


def get_cat(corpus: dict, name: str) -> dict:
    for cat in corpus["categories"]:
        if cat["category"] == name:
            return cat
    raise KeyError(f"Category '{name}' missing from corpus")


def build_expected_snippets(data: dict) -> list[tuple[str, str]]:
    ver = data["environment"]["crate_version"]
    tag = f"v{ver}"
    cpus = data["environment"]["logical_cpus"]
    e2e = data["e2e_http"]
    blind = data["blind"]
    hold = data["holdout"]
    priv = data["privacy"]
    fl = data["byzantine_fl"]
    imm = data["immune_audit"]

    checks: list[tuple[str, str]] = []

    # 1. Version & top E2E headline bullet
    checks.append(("release evidence link", f"`benchmarks/evidence-{tag}.json`"))
    checks.append(("install version flag", f"bash install.sh --version {tag}"))
    checks.append(
        (
            "top E2E HTTP headline bullet",
            f"measured end-to-end HTTP `POST /v1/recall` at `p50 = {e2e['e2e_http_p50_ms']:.2f}ms` / "
            f"`p95 = {e2e['e2e_http_p95_ms']:.2f}ms` (`{e2e['e2e_http_qps']:.0f} QPS`, "
            f"`{e2e['startup_ms'] / 1000.0:.1f}s` cold SQLite boot, verified `{e2e['persisted_engrams']:,}` live persisted engrams) "
            f"on Apple Silicon (`{data['environment']['os']}/{data['environment']['arch']}`, {cpus} logical CPUs) with "
            f"`{fmt_pct(e2e['e2e_exact_needle_recall_at_5'])}` exact-ID recall@5 (`{e2e['exact_probe_count']}` probes) and "
            f"`{fmt_pct(e2e['e2e_semantic_paraphrase_recall_at_5'])}` zero-sigil pure semantic-paraphrase recall@5 (`{e2e['semantic_probe_count']}` probes).",
        )
    )

    # 2. Scale table rows (all 4 prescribed rungs)
    for pt in data["scale"]:
        checks.append(
            (
                f"scale table row N={pt['n']}",
                f"| Internal `local_auction` | `{pt['n']:,}` | `{pt['index_strategy']}` | "
                f"`p50={pt['p50_ms']:.2f}ms` · `p95={pt['p95_ms']:.2f}ms` · `p99={pt['p99_ms']:.2f}ms` (`{pt['qps']:.0f} QPS`) | "
                f"`{fmt_pct(pt['exact_id_needle_recall_at_5'])}` | `{fmt_pct(pt['semantic_paraphrase_recall_at_5'])}` |",
            )
        )

    # 3. E2E HTTP table row + hardware qualification note
    checks.append(
        (
            "E2E HTTP table row",
            f"| **End-to-End HTTP `POST /v1/recall`** | **`{e2e['persisted_engrams']:,}`** *(live `/v1/status`-verified SQLite)* | `hnsw_ann` | "
            f"**`p50={e2e['e2e_http_p50_ms']:.2f}ms` · `p95={e2e['e2e_http_p95_ms']:.2f}ms` · `p99={e2e['e2e_http_p99_ms']:.2f}ms` (`{e2e['e2e_http_qps']:.0f} QPS`)** | "
            f"**`{fmt_pct(e2e['e2e_exact_needle_recall_at_5'])}`** | **`{fmt_pct(e2e['e2e_semantic_paraphrase_recall_at_5'])}`** |",
        )
    )
    checks.append(
        (
            "E2E startup qualification",
            f"Cold startup loading `{e2e['persisted_engrams']:,}` persisted SQLite memories and rebuilding HNSW measured "
            f"`{e2e['startup_ms'] / 1000.0:.1f}s` on Apple Silicon (`{e2e['local_only_egress_bytes']} B` outbound egress in `local_only` mode; "
            f"daemon version `{e2e['hived_version']}` and persisted `total_engrams == {e2e['persisted_engrams']}` verified live via `/health` and `/v1/status`).",
        )
    )

    # 4. 5-Arm Ablation Table (blind_v1.1.1 & holdout_v1.1.2)
    def add_ablation_rows(corpus: dict, label_first: str, label_rest: str, r1_note: str):
        ft = corpus["overall_flat_text_only"]
        ht = corpus["overall_hive_text_only"]
        fs = corpus["overall_flat_structured"]
        fe = corpus["overall_flat_equal_doc_signals"]
        hs = corpus["overall_hive_structured"]
        r1_ci = corpus["equal_doc_signals_r1_lift"]
        mrr_ci = corpus["equal_doc_signals_mrr_lift"]

        # Bold the winning value(s) between Flat EqDoc and HIVE Struct for R@1 if appropriate
        fe_r1 = f"**`{fmt_pct(fe['recall_at_1'])}`**" if fe["recall_at_1"] > hs["recall_at_1"] else f"`{fmt_pct(fe['recall_at_1'])}`"
        hs_r1 = f"**`{fmt_pct(hs['recall_at_1'])}`**" if hs["recall_at_1"] >= fe["recall_at_1"] else f"`{fmt_pct(hs['recall_at_1'])}`"

        checks.append(
            (
                f"{label_rest} Recall@1 row",
                f"| {label_first} | Recall@1 | `{fmt_pct(ft['recall_at_1'])}` | `{fmt_pct(ht['recall_at_1'])}` | "
                f"`{fmt_pct(fs['recall_at_1'])}` | {fe_r1} | {hs_r1} | "
                f"`R@1 Δ = {fmt_signed_pp(r1_ci['mean'])}pp [{fmt_signed_pp(r1_ci['ci95_low'])}, {fmt_signed_pp(r1_ci['ci95_high'])}]`{r1_note} |",
            )
        )
        checks.append(
            (
                f"{label_rest} Recall@5 row",
                f"| {label_rest} | Recall@5 | `{fmt_pct(ft['recall_at_5'])}` | `{fmt_pct(ht['recall_at_5'])}` | "
                f"`{fmt_pct(fs['recall_at_5'])}` | `{fmt_pct(fe['recall_at_5'])}` | **`{fmt_pct(hs['recall_at_5'])}`** | — |",
            )
        )
        checks.append(
            (
                f"{label_rest} MRR@5 row",
                f"| {label_rest} | **MRR@5** | `{ft['mrr_at_5']:.4f}` | `{ht['mrr_at_5']:.4f}` | "
                f"`{fs['mrr_at_5']:.4f}` | `{fe['mrr_at_5']:.4f}` | **`{hs['mrr_at_5']:.4f}`** | "
                f"**`{fmt_signed_4(mrr_ci['mean'])}` `[{fmt_signed_4(mrr_ci['ci95_low'])}, {fmt_signed_4(mrr_ci['ci95_high'])}]`** |",
            )
        )

    add_ablation_rows(
        blind,
        "**`blind_v1.1.1`** (`120` + `360` dist.)",
        "**`blind_v1.1.1`**",
        "",
    )
    add_ablation_rows(
        hold,
        "**`holdout_v1.1.2`** *(disjoint, `60` + `180` dist.)*",
        "**`holdout_v1.1.2`** *(disjoint)*",
        " *(spans 0)*",
    )

    # 5. Text-only lift & multihop / non-multihop breakdown
    bt = blind["text_only_mrr_lift"]
    ht = hold["text_only_mrr_lift"]
    checks.append(
        (
            "system-level text-query lift",
            f"**System-Level Text-Query Lift (`HIVE Text - Flat Text`):** `{fmt_signed_4(bt['mean'])}` MRR "
            f"(`[{fmt_signed_4(bt['ci95_low'])}, {fmt_signed_4(bt['ci95_high'])}]`) on `blind_v1.1.1`; "
            f"`{fmt_signed_4(ht['mean'])}` MRR (`[{fmt_signed_4(ht['ci95_low'])}, {fmt_signed_4(ht['ci95_high'])}]`) on disjoint `holdout_v1.1.2`.",
        )
    )

    bmh = get_cat(blind, "multihop_causal")
    hmh = get_cat(hold, "multihop_causal")
    bmh_lift = bmh["hive_structured"]["mrr_at_5"] - bmh["flat_equal_doc_signals"]["mrr_at_5"]
    hmh_lift = hmh["hive_structured"]["mrr_at_5"] - hmh["flat_equal_doc_signals"]["mrr_at_5"]
    b_nonmh = compute_non_multihop_eqdoc_diff(blind)
    h_nonmh = compute_non_multihop_eqdoc_diff(hold)
    b_r1 = blind["equal_doc_signals_r1_lift"]
    h_r1 = hold["equal_doc_signals_r1_lift"]
    bmh_hits = int(round(bmh["hive_structured"]["recall_at_5"] * bmh["scenarios"]))
    hmh_hits = int(round(hmh["hive_structured"]["recall_at_5"] * hmh["scenarios"]))

    checks.append(
        (
            "multihop_causal breakdown",
            f"On `multihop_causal` (disjoint symptom vs remediation vocabulary), `R@1 = {fmt_pct(bmh['hive_structured']['recall_at_1'])}` while "
            f"`R@5 = {fmt_pct(bmh['hive_structured']['recall_at_5'])}` on `blind_v1.1.1` (`{bmh_hits}/{bmh['scenarios']}` scenarios retrieve the remediation in Ranks `#2–#5`, "
            f"`{bmh['scenarios'] - bmh_hits}/{bmh['scenarios']}` outside top 5; vs `{fmt_pct(bmh['flat_text_only']['recall_at_5'])}–{fmt_pct(bmh['flat_equal_doc_signals']['recall_at_5'])}` for flat arms "
            f"[`FlatTxt {fmt_pct(bmh['flat_text_only']['recall_at_5'])}`, `FlatStr {fmt_pct(bmh['flat_structured']['recall_at_5'])}`, `FlatEqDoc {fmt_pct(bmh['flat_equal_doc_signals']['recall_at_5'])}`]), "
            f"and `R@5 = {fmt_pct(hmh['hive_structured']['recall_at_5'])}` on `holdout_v1.1.2` (`{hmh_hits}/{hmh['scenarios']}` in Ranks `#2–#5`; "
            f"vs `{fmt_pct(hmh['flat_text_only']['recall_at_5'])}–{fmt_pct(hmh['flat_equal_doc_signals']['recall_at_5'])}` for flat arms "
            f"[`FlatTxt {fmt_pct(hmh['flat_text_only']['recall_at_5'])}`, `FlatStr {fmt_pct(hmh['flat_structured']['recall_at_5'])}`, `FlatEqDoc {fmt_pct(hmh['flat_equal_doc_signals']['recall_at_5'])}`]).",
        )
    )
    checks.append(
        (
            "lift concentration & R@1 caveat",
            f"The equal-document MRR@5 advantage is concentrated in `multihop_causal` (`{fmt_signed_4(bmh_lift)}` blind, `{fmt_signed_4(hmh_lift)}` holdout), "
            f"while across the remaining 5 categories combined the equal-document MRR@5 difference is `{fmt_signed_4(b_nonmh)}` on `blind_v1.1.1` "
            f"and `{fmt_signed_4(h_nonmh)}` on `holdout_v1.1.2`, and the paired 95% bootstrap CI for overall `Recall@1` spans zero on both corpora "
            f"(`[{fmt_signed_4(b_r1['ci95_low'])}, {fmt_signed_4(b_r1['ci95_high'])}]` on `blind_v1.1.1`, `[{fmt_signed_4(h_r1['ci95_low'])}, {fmt_signed_4(h_r1['ci95_high'])}]` on `holdout_v1.1.2`).",
        )
    )

    # 6. Controlled Privacy, FL & Immune Audit bullets
    checks.append(
        (
            "privacy audit bullet",
            f"**Cross-Node Privacy Audit (`{priv['recalls_executed']}` recalls / `{priv['total_bids_inspected']:,}` bids):** "
            f"`{priv['local_only_leaks']}` `LocalOnly` leaks · `{priv['raw_pii_or_secret_leaks']}` raw PII/secret leaks · "
            f"`{priv['egress_metadata_leaks']}` query metadata leaks (`strip_query_metadata=true`) · "
            f"`{priv['dp_centroids_published']}` coarse DP centroids for `{priv['shareable_engrams']}` shareable cells "
            f"(`max_cos_to_LocalOnly = {priv['max_centroid_cosine_to_local_only']:.3f}`, `mean_DP_L2 = {priv['mean_dp_perturbation_l2']:.3f}`).",
        )
    )
    checks.append(
        (
            "Byzantine FL bullet",
            f"**Byzantine FL Poisoning Defense (`Multi-Krum` / `TrimmedMean`):** "
            f"`{fl['attacker_rounds_rejected']}/{fl['rounds_tested']}` attacker rounds rejected "
            f"(`{100.0 * fl['attacker_rounds_rejected'] / fl['rounds_tested']:.0f}%`; "
            f"cold-start bid margin `{fl['cold_start_margin_before']:.4f} → {fl['cold_start_margin_after']:.4f}`).",
        )
    )
    checks.append(
        (
            "Digital Immune bullet",
            f"**Digital Immune System:** Canary dry-run `passed={'true' if imm['dry_run_passed'] else 'false'}` "
            f"(`{imm['benign_false_positives']}` benign false positives, `{imm['rules_added']}` rule added) · "
            f"`{imm['first_contact_blocked']}/{imm['first_contact_attacks']}` first-contact peer injection blocked · "
            f"scrubbed `STIX {imm['stix_spec_version']}` (`{imm['stix_object_count']}` objects) + `OSV {imm['osv_schema_version']}` verified.",
        )
    )

    # 7. Commercial P1.1–P1.5 Evidence Table rows (when commercial sections are present in v1.2.0+)
    insp = data.get("inspection_100k")
    ca = data.get("contradiction_audit")
    pa = data.get("provenance_audit")
    roi = data.get("roi_benchmark")
    ma = data.get("migration_audit")
    if all(isinstance(x, dict) for x in (insp, ca, pa, roi, ma)):
        rs = roi["summary"]
        checks.append(
            (
                "P1.1 inspection table row",
                f"| **P1.1 Memory Inspector (`{insp['persisted_engrams']:,}` SQLite + FTS5)** | "
                f"`p50={insp['p50_ms']:.2f}ms` · **`p95={insp['p95_ms']:.2f}ms`** (`<500ms`) · `{insp['secondary_index_leaks_after_delete']}` post-delete index leaks · `{insp['detail_score_breakdown_terms']}` score terms |",
            )
        )
        checks.append(
            (
                "P1.2 contradiction table row",
                f"| **P1.2 Contradiction Resolution (`{ca['total_cases']}`-pair frozen corpus)** | "
                f"**Precision `{fmt_pct(ca['precision'])}`** · **Recall `{fmt_pct(ca['recall'])}`** · Temporal `{fmt_pct(ca['temporal_distinction_accuracy'])}` · Hard-Neg `{fmt_pct(ca['no_conflict_specificity'])}` |",
            )
        )
        checks.append(
            (
                "P1.3 provenance table row",
                f"| **P1.3 Provenance & Transitive Revocation** | "
                f"**Citation support `{fmt_pct(pa['citation_support_accuracy'])}`** (`{pa['supporting_citation_matches']}/{pa['cited_memories_tested']}`) · `{pa['unauthorized_source_disclosures']}` ext leaks · `{pa['revoked_primary_leaks']}/{pa['revoked_derived_leaks']}/{pa['export_revoked_leaks']}` rev leaks |",
            )
        )
        checks.append(
            (
                "P1.4 ROI table row",
                f"| **P1.4 Matched-Task ROI (`{roi['workflow_count']}` workflows, `{roi['matched_tasks_per_arm'] // roi['workflow_count']}` tasks/workflow/arm, `{roi['matched_tasks_per_arm']}` tasks/arm, `{rs['total_telemetry_records']}` total arm executions)** | "
                f"**Modeled net cost `-{rs['overall_net_cost_reduction_pct']:.1f}%`** vs no-mem (`-{rs['overall_net_cost_reduction_vs_flat_rag_pct']:.1f}%` vs flat RAG; HIVE op `${rs['overall_hive_mind']['hive_operating_cost_usd']:.4f}`) · Quality `{rs['overall_quality_delta_pp']:+.1f}pp` |",
            )
        )
        edges_cmp = ma.get("edges_compared")
        if (
            ma.get("interleaved_cross_job_isolated") is True
            and ma.get("exact_f32_bit_parity") is True
            and isinstance(edges_cmp, int)
            and edges_cmp >= 140
        ):
            checks.append(
                (
                    "P1.5 migration table row",
                    f"| **P1.5 Cross-Agent Migration (`{ma['schema_version']}`)** | "
                    f"**`{ma['round_trip_records']:,}`-memory fixture bit-exact parity `{ma['required_field_parity']*100.0:.2f}%`** (`{edges_cmp}` edges across all `7` variants, `1`-ULP checked) · `{ma['secrets_blocked_on_export']}/{ma['canary_records_planted']}` canaries blocked (`{ma['credentials_transferred']}` leaks) · `{ma['privacy_widenings']}` widenings · cross-job ownership isolation + exhaustive `{ma['exhaustive_rollback_ids_checked']:,}`-ID rollback + cold restart · `{ma['external_ecosystems_verified']}` external adapters |",
                )
            )
        elif ma.get("exact_f32_bit_parity") is True and isinstance(edges_cmp, int) and edges_cmp >= 140:
            checks.append(
                (
                    "P1.5 migration table row",
                    f"| **P1.5 Cross-Agent Migration (`{ma['schema_version']}`)** | "
                    f"**`{ma['round_trip_records']:,}`-memory bit-exact parity `{ma['required_field_parity']*100.0:.2f}%`** (`{edges_cmp}` edges across all `7` variants, `1`-ULP checked) · `{ma['secrets_blocked_on_export']}/{ma['canary_records_planted']}` canaries blocked (`{ma['credentials_transferred']}` leaks) · `{ma['privacy_widenings']}` widenings · exhaustive `{ma['exhaustive_rollback_ids_checked']:,}`-ID rollback + cold restart · `{ma['external_ecosystems_verified']}` external adapters |",
                )
            )
        elif isinstance(edges_cmp, int) and edges_cmp >= 100:
            checks.append(
                (
                    "P1.5 migration table row",
                    f"| **P1.5 Cross-Agent Migration (`{ma['schema_version']}`)** | "
                    f"**`{ma['round_trip_records']:,}`-memory deep canonical parity `{ma['required_field_parity']*100.0:.2f}%`** (`{edges_cmp}` edges w/ timestamps & weak weights) · `{ma['privacy_widenings']}` widenings · `{ma['credentials_transferred']}` canary leaks · full `10k` rollback + cold restart · `{ma['external_ecosystems_verified']}` external adapters |",
                )
            )
        else:
            checks.append(
                (
                    "P1.5 migration table row",
                    f"| **P1.5 Cross-Agent Migration (`{ma['schema_version']}`)** | "
                    f"**`{ma['round_trip_records']:,}`-memory round-trip `{ma['required_field_parity']*100.0:.2f}%` parity** · `{ma['privacy_widenings']}` widenings · `{ma['credentials_transferred']}` creds · `{ma['external_ecosystems_verified']}` external ecosystems |",
                )
            )

    # 8. Enterprise v2.0.0 & P2.1–P2.3 Evidence Table rows (when enterprise sections are present in v2.0.0+)
    er = data.get("enterprise_rbac_audit")
    em = data.get("enterprise_multitenant_audit")
    ea = data.get("enterprise_audit_chain_audit")
    ef = data.get("enterprise_fleet_1k")
    el = data.get("enterprise_learning_analytics_audit")
    ek = data.get("enterprise_marketplace_metrics_audit")
    if all(isinstance(x, dict) for x in (er, em, ea, ef, el, ek)):
        checks.append(
            (
                "E1 Enterprise RBAC table row",
                f"| **E1 Enterprise RBAC, OIDC `EdDSA` JWT & Revocation** | "
                f"**`{er['roles_verified']}` roles** (`{er['denied_checks_enforced']}` denied `403`, `{er['unauthenticated_checks_rejected']}` unauth `401`) · `{er['query_token_vectors_rejected']}` query-token vectors `401` · key/JWT revocation `{er['api_key_revocation_ms']:.1f}ms`/`{er['jwt_revocation_ms']:.1f}ms` · `{er['plaintext_key_leaks_in_sqlite']}` plaintext leaks · cold-restart persisted |",
            )
        )
        checks.append(
            (
                "E2 Multi-Tenant Isolation table row",
                f"| **E2 Hard Multi-Tenant Isolation** | "
                f"**`{em['tenants_tested']}` tenants** · `{em['recalls_executed']}` live HTTP recalls + FTS5 + ROI + migration + scoped revocations · **`{em['cross_tenant_leaks']}` cross-tenant leaks** · spoof/probe/cross-edge blocked · cold-restart isolated |",
            )
        )
        checks.append(
            (
                "E3 Tamper-Evident Audit Chain table row",
                f"| **E3 Append-Only Tamper-Evident Audit Chain** | "
                f"`{ea['entries_appended']}` SHA-256 + Ed25519 entries · `{ea['checkpoints_verified']}` signed checkpoint · SQLite `UPDATE`/`DELETE` triggers active · **`{ea['tamper_vectors_detected']}/{ea['tamper_vectors_tested']}` offline tamper vectors detected** |",
            )
        )
        checks.append(
            (
                "P2.1 Managed Fleet 1k table row",
                f"| **P2.1 Managed Fleet Administration (`{ef['enrolled_nodes']:,}` nodes)** | "
                f"**`{ef['enrolled_nodes']:,}` Ed25519-signed nodes** (`{ef['compliant_nodes']}` compliant, `{ef['drifted_nodes_detected']}/{ef['drifted_nodes_expected']}` drifted, `{ef['offline_nodes_detected']}/{ef['offline_nodes_expected']}` offline, `{ef['revoked_nodes_rejected']}/{ef['revoked_nodes_count']}` revoked rejected) · `hb p95={ef['heartbeat_p95_ms']:.2f}ms` · `drift={ef['drift_detect_ms']:.2f}ms` |",
            )
        )
        checks.append(
            (
                "P2.2 Learning Analytics k>=5 table row",
                f"| **P2.2 Organizational Learning Analytics (`k >= {el['k_anonymity_enforced']}`)** | "
                f"Clamped `k={el['requested_k_min']} -> {el['k_anonymity_enforced']}` · `{el['large_cohorts_published']}` large cohorts published · `{el['small_cohorts_suppressed']}` small cohorts suppressed (`{el['small_cohort_leaks']}` leaks) · `{el['revoked_or_deleted_excluded']}` revoked excluded (`{el['revoked_or_deleted_leaks']}` leaks) |",
            )
        )
        checks.append(
            (
                "P2.3 Signed Marketplace & Prometheus table row",
                f"| **P2.3 Signed Commercial Marketplace & `/metrics`** | "
                f"`{ek['catalog_manifests_verified']}` Ed25519 manifests verified & installed · tampered sig/overbroad scope/bad SemVer/emergency revocation enforced · `{ek['metrics_series_checked']}` Prometheus series RBAC-gated |",
            )
        )

    return checks


def main():
    parser = argparse.ArgumentParser(description="Verify README.md matches benchmarks/evidence-vX.Y.Z.json verbatim")
    parser.add_argument("evidence", help="Path to benchmarks/evidence-vX.Y.Z.json")
    parser.add_argument("readme", nargs="?", default="README.md", help="Path to README.md")
    parser.add_argument("--print-expected", action="store_true", help="Print expected formatted snippets")
    args = parser.parse_args()

    with open(args.evidence, "r", encoding="utf-8") as f:
        data = json.load(f)

    checks = build_expected_snippets(data)
    if args.print_expected:
        for label, snippet in checks:
            print(f"=== {label} ===\n{snippet}\n")
        return

    with open(args.readme, "r", encoding="utf-8") as f:
        readme_text = f.read()

    failures = []
    for label, snippet in checks:
        count = readme_text.count(snippet)
        if count == 0:
            failures.append((label, f"expected verbatim snippet not found: {snippet}"))
        elif label in ("scale table row N=100000", "E2E HTTP table row") and count > 1:
            failures.append((label, f"duplicate table row found ({count} occurrences)"))

    for hdr_label, hdr_tok in (
        ("scale table header", "| Workload | Population (`N`) | Strategy |"),
        ("5-arm ablation table header", "| Corpus | Metric | Flat Text | HIVE Text | Flat Struct | Flat EqDoc | **HIVE Struct** |"),
    ):
        if readme_text.count(hdr_tok) != 1:
            failures.append((hdr_label, f"expected exactly 1 occurrence of {hdr_tok!r}, found {readme_text.count(hdr_tok)}"))

    if failures:
        print(f"FAIL: {len(failures)} README.md reconciliation check(s) failed against {args.evidence}:", file=sys.stderr)
        for label, detail in failures:
            print(f"  - [{label}] {detail}", file=sys.stderr)
        sys.exit(1)

    print(
        f"PASS: README.md reconciled verbatim against {os.path.basename(args.evidence)} "
        f"({len(checks)}/{len(checks)} headline metrics, tables, lifts & audit figures matched)"
    )


if __name__ == "__main__":
    main()
