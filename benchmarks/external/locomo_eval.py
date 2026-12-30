from __future__ import annotations

import hashlib
import json
import math
import pathlib
import re
import time
from typing import Any

import httpx

from metrics import answer_containment, latency_summary, norm_tokens, timed_turbo_recall

OFFICIAL_LOCOMO_URL = (
    "https://raw.githubusercontent.com/snap-research/locomo/main/data/locomo10.json"
)
CATEGORY_NAMES = {
    1: "multi_hop",
    2: "temporal",
    3: "open_domain",
    4: "single_hop",
    5: "adversarial",
}


def _load_or_fetch_locomo(
    cache_dir: pathlib.Path,
    *,
    offline: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / "locomo10.json"
    if cached.exists():
        raw = cached.read_bytes()
        return json.loads(raw.decode("utf-8")), {
            "dataset_origin": "official_public_subset",
            "dataset_name": "snap-research/locomo (locomo10.json)",
            "source_url": OFFICIAL_LOCOMO_URL,
            "dataset_sha256": hashlib.sha256(raw).hexdigest(),
        }
    if not offline:
        try:
            with httpx.Client(follow_redirects=True, timeout=30.0) as client:
                resp = client.get(OFFICIAL_LOCOMO_URL)
                resp.raise_for_status()
                cached.write_bytes(resp.content)
                return json.loads(resp.content.decode("utf-8")), {
                    "dataset_origin": "official_public_subset",
                    "dataset_name": "snap-research/locomo (locomo10.json)",
                    "source_url": OFFICIAL_LOCOMO_URL,
                    "dataset_sha256": hashlib.sha256(resp.content).hexdigest(),
                }
        except httpx.HTTPError:
            pass
    return _synthetic_locomo_mirror(), {
        "dataset_origin": "protocol_faithful_synthetic",
        "dataset_name": "locomo_protocol_mirror_v1",
        "source_url": None,
        "dataset_sha256": None,
    }


def _synthetic_locomo_mirror() -> list[dict[str, Any]]:
    turns_s1 = [
        {"speaker": "Elena", "dia_id": "D1:1", "text": "I joined the Seattle alpine climbing club on 12 March 2024."},
        {"speaker": "Marcus", "dia_id": "D1:2", "text": "Nice! My sister Priya works as a pediatric neurologist in Boston."},
        {"speaker": "Elena", "dia_id": "D1:3", "text": "I am training for Mount Rainier in July and bought crampons from REI."},
    ]
    turns_s2 = [
        {"speaker": "Elena", "dia_id": "D2:1", "text": "After my Rainier climb on 19 July 2024, I switched my marathon shoes to Altra Lone Peak."},
        {"speaker": "Marcus", "dia_id": "D2:2", "text": "Priya moved her neurology clinic from Boston to Cambridge in October 2024."},
        {"speaker": "Elena", "dia_id": "D2:3", "text": "I started studying wilderness first responder certification because of the climbing club."},
    ]
    return [
        {
            "sample_id": "synthetic-conv-1",
            "conversation": {
                "speaker_a": "Elena",
                "speaker_b": "Marcus",
                "session_1_date_time": "15 March 2024",
                "session_1": turns_s1,
                "session_2_date_time": "22 October 2024",
                "session_2": turns_s2,
            },
            "qa": [
                {"question": "What gear did Elena buy from REI?", "answer": "crampons", "evidence": ["D1:3"], "category": 4},
                {"question": "When did Elena join the Seattle alpine climbing club?", "answer": "12 March 2024", "evidence": ["D1:1"], "category": 2},
                {"question": "Where did Marcus's sister relocate her neurology clinic?", "answer": "Cambridge", "evidence": ["D1:2", "D2:2"], "category": 1},
                {"question": "What certification is Elena pursuing related to outdoor rescue?", "answer": "wilderness first responder", "evidence": ["D1:1", "D2:3"], "category": 3},
                {"question": "What instrument did Elena play at Mount Rainier?", "evidence": ["D2:1"], "category": 5, "adversarial_answer": "violin"},
            ],
        }
    ]


def _extract_turns(conv_obj: dict[str, Any]) -> list[dict[str, str]]:
    conv = conv_obj.get("conversation", {})
    session_nums = sorted(
        {int(m.group(1)) for k in conv if (m := re.fullmatch(r"session_(\d+)", k)) is not None}
    )
    rows: list[dict[str, str]] = []
    for num in session_nums:
        dt = str(conv.get(f"session_{num}_date_time", f"session_{num}"))
        for turn in conv.get(f"session_{num}", []):
            dia_id = str(turn.get("dia_id", "")).strip()
            speaker = str(turn.get("speaker", "Speaker")).strip()
            text = str(turn.get("text", "")).strip()
            if dia_id and text:
                rows.append(
                    {
                        "dia_id": dia_id,
                        "session": f"session_{num}",
                        "date_time": dt,
                        "content": f"[{dt}] {speaker}: {text}",
                    }
                )
    return rows


def _select_stratified_qa(qa_list: list[dict[str, Any]], per_category: int) -> list[dict[str, Any]]:
    buckets: dict[int, list[dict[str, Any]]] = {c: [] for c in CATEGORY_NAMES}
    for item in qa_list:
        cat = int(item.get("category", 4))
        if cat in buckets and len(buckets[cat]) < per_category:
            buckets[cat].append(item)
    return [qa for cat in sorted(buckets) for qa in buckets[cat]]


def _parse_evidence_ids(raw_evidence: list[Any]) -> set[str]:
    return {
        part.strip()
        for entry in raw_evidence
        for part in str(entry).split(";")
        if part.strip()
    }


def _rank_metrics(hit_dias: list[str], evidence_ids: set[str]) -> tuple[float, float, float, float, float]:
    r1 = 1.0 if hit_dias[:1] and hit_dias[0] in evidence_ids else 0.0
    r5 = 1.0 if any(d in evidence_ids for d in hit_dias[:5]) else 0.0
    r10 = 1.0 if any(d in evidence_ids for d in hit_dias[:10]) else 0.0
    mrr = 0.0
    dcg = 0.0
    for idx, dia in enumerate(hit_dias[:10], start=1):
        if dia not in evidence_ids:
            continue
        if mrr == 0.0:
            mrr = 1.0 / idx
        dcg += 1.0 / math.log2(idx + 1)
    ideal_hits = min(len(evidence_ids), 10)
    idcg = sum(1.0 / math.log2(i + 1) for i in range(1, ideal_hits + 1))
    ndcg = (dcg / idcg) if idcg > 0 else 0.0
    return r1, r5, r10, mrr, ndcg


def _answer_or_adversarial_score(
    hits: list[dict[str, Any]],
    qa: dict[str, Any],
) -> float:
    if int(qa.get("category", 4)) == 5:
        adv_toks = norm_tokens(str(qa.get("adversarial_answer", "")))
        top1_toks = norm_tokens(str(hits[0].get("content", ""))) if hits else set()
        return 0.0 if (adv_toks and adv_toks.issubset(top1_toks)) else 1.0
    return answer_containment(hits, str(qa.get("answer", "")), k=5)


def _score_hits(
    hits: list[dict[str, Any]],
    engram_to_dia: dict[str, str],
    qa: dict[str, Any],
) -> dict[str, float]:
    hit_dias = [engram_to_dia.get(str(h.get("engram_id", "")), "") for h in hits]
    ev_ids = _parse_evidence_ids(qa.get("evidence", []))
    r1, r5, r10, mrr, ndcg = _rank_metrics(hit_dias, ev_ids)
    ans_hit = _answer_or_adversarial_score(hits, qa)
    return {"r1": r1, "r5": r5, "r10": r10, "mrr10": mrr, "ndcg10": ndcg, "ans_top5": ans_hit}


def _summarize_categories(by_cat: dict[str, list[dict[str, float]]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for cname, rows in sorted(by_cat.items()):
        cn = len(rows)
        out[cname] = {
            "queries": cn,
            "evidence_recall_at_1": round(sum(r["r1"] for r in rows) / cn, 4),
            "evidence_recall_at_5": round(sum(r["r5"] for r in rows) / cn, 4),
            "evidence_recall_at_10": round(sum(r["r10"] for r in rows) / cn, 4),
            "evidence_mrr_at_10": round(sum(r["mrr10"] for r in rows) / cn, 4),
            "evidence_ndcg_at_10": round(sum(r["ndcg10"] for r in rows) / cn, 4),
            "answer_or_adversarial_safety_at_5": round(sum(r["ans_top5"] for r in rows) / cn, 4),
        }
    return out


def _evaluate_arm(
    client: httpx.Client,
    qa_items: list[dict[str, Any]],
    engram_to_dia: dict[str, str],
    *,
    arm_id: str,
    weights: dict[str, float] | None = None,
    prefer_blood: bool = True,
) -> dict[str, Any]:
    latencies: list[float] = []
    totals = {"r1": 0.0, "r5": 0.0, "r10": 0.0, "mrr10": 0.0, "ndcg10": 0.0, "ans_top5": 0.0}
    by_cat: dict[str, list[dict[str, float]]] = {}
    engine_seen = ""

    for qa in qa_items:
        body, elapsed_ms = timed_turbo_recall(
            client, str(qa["question"]), top_k=10, weights=weights, prefer_blood=prefer_blood
        )
        latencies.append(elapsed_ms)
        engine_seen = str(body.get("engine", engine_seen))
        scores = _score_hits(body.get("hits", []), engram_to_dia, qa)
        for k, v in scores.items():
            totals[k] += v
        cat_name = CATEGORY_NAMES.get(int(qa.get("category", 4)), "other")
        by_cat.setdefault(cat_name, []).append(scores)

    n = max(1, len(qa_items))
    return {
        "arm_id": arm_id,
        "engine_reported": engine_seen,
        "queries_evaluated": len(qa_items),
        "evidence_recall_at_1": round(totals["r1"] / n, 4),
        "evidence_recall_at_5": round(totals["r5"] / n, 4),
        "evidence_recall_at_10": round(totals["r10"] / n, 4),
        "evidence_mrr_at_10": round(totals["mrr10"] / n, 4),
        "evidence_ndcg_at_10": round(totals["ndcg10"] / n, 4),
        "answer_or_adversarial_safety_at_5": round(totals["ans_top5"] / n, 4),
        "latency_http": latency_summary(latencies),
        "categories": _summarize_categories(by_cat),
    }


def ingest_locomo_turns(
    client: httpx.Client,
    turns: list[dict[str, str]],
) -> tuple[dict[str, str], float]:
    engram_to_dia: dict[str, str] = {}
    t0 = time.perf_counter()
    prev_id: str | None = None
    prev_session: str | None = None
    for row in turns:
        resp = client.post(
            "/v1/ingest",
            json={
                "content": row["content"],
                "kind": "episodic",
                "privacy_tier": "local_only",
                "tags": [row["session"]],
            },
        )
        resp.raise_for_status()
        eid = str(resp.json()["id"])
        engram_to_dia[eid] = row["dia_id"]
        if prev_id is not None and prev_session == row["session"]:
            client.post(
                "/v1/link",
                json={"from_id": prev_id, "to_id": eid, "edge_type": "associates", "weight": 0.55},
            )
        prev_id = eid
        prev_session = row["session"]
    return engram_to_dia, round((time.perf_counter() - t0) * 1000.0, 2)


def run_locomo_benchmark(
    blood_base_url: str,
    rust_base_url: str,
    cache_dir: pathlib.Path,
    *,
    offline: bool = False,
    per_category: int = 20,
) -> dict[str, Any]:
    data, meta = _load_or_fetch_locomo(cache_dir, offline=offline)
    conv_obj = data[0]
    turns = _extract_turns(conv_obj)
    qa_items = _select_stratified_qa(conv_obj.get("qa", []), per_category=per_category)

    with httpx.Client(base_url=blood_base_url, timeout=30.0) as b_client:
        b_map, b_ingest_ms = ingest_locomo_turns(b_client, turns)
        arm_blood = _evaluate_arm(
            b_client, qa_items, b_map, arm_id="hive_blood_ffi", prefer_blood=True
        )

    with httpx.Client(base_url=rust_base_url, timeout=30.0) as r_client:
        r_map, r_ingest_ms = ingest_locomo_turns(r_client, turns)
        arm_rust = _evaluate_arm(
            r_client, qa_items, r_map, arm_id="hive_rust_fallback", prefer_blood=False
        )
        arm_bm25 = _evaluate_arm(
            r_client,
            qa_items,
            r_map,
            arm_id="bm25_lexical_baseline",
            weights={"vector": 0.0, "bm25": 1.0, "graph_ppr": 0.0, "recency": 0.0, "q_utility": 0.0},
            prefer_blood=False,
        )

    return {
        "benchmark": "locomo",
        "provenance": meta,
        "subset_spec": {
            "sample_id": conv_obj.get("sample_id", "conv-0"),
            "turns_ingested": len(turns),
            "queries_evaluated": len(qa_items),
            "per_category_cap": per_category,
            "evaluation_mode": "deterministic_evidence_and_containment_retrieval_only",
        },
        "ingest_ms": {"blood_ffi": b_ingest_ms, "rust_fallback": r_ingest_ms},
        "arms": [arm_blood, arm_rust, arm_bm25],
    }
