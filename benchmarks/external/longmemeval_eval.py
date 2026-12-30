from __future__ import annotations

import hashlib
import json
import pathlib
import time
from typing import Any

import httpx

from metrics import (
    answer_containment,
    first_reciprocal_rank,
    latency_summary,
    timed_turbo_recall,
)

OFFICIAL_LONGMEMEVAL_URL = (
    "https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/main/"
    "longmemeval_oracle.json"
)
QUESTION_TYPES = [
    "single-session-user",
    "single-session-assistant",
    "single-session-preference",
    "multi-session",
    "temporal-reasoning",
    "knowledge-update",
]


def _load_or_fetch_longmemeval(
    cache_dir: pathlib.Path,
    *,
    offline: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / "longmemeval_oracle.json"
    if cached.exists():
        raw = cached.read_bytes()
        return json.loads(raw.decode("utf-8")), {
            "dataset_origin": "official_public_subset",
            "dataset_name": "xiaowu0162/longmemeval-cleaned (longmemeval_oracle.json)",
            "source_url": OFFICIAL_LONGMEMEVAL_URL,
            "dataset_sha256": hashlib.sha256(raw).hexdigest(),
        }
    if not offline:
        try:
            with httpx.Client(follow_redirects=True, timeout=60.0) as client:
                resp = client.get(OFFICIAL_LONGMEMEVAL_URL)
                resp.raise_for_status()
                cached.write_bytes(resp.content)
                return json.loads(resp.content.decode("utf-8")), {
                    "dataset_origin": "official_public_subset",
                    "dataset_name": "xiaowu0162/longmemeval-cleaned (longmemeval_oracle.json)",
                    "source_url": OFFICIAL_LONGMEMEVAL_URL,
                    "dataset_sha256": hashlib.sha256(resp.content).hexdigest(),
                }
        except httpx.HTTPError:
            pass
    return _synthetic_longmemeval_mirror(), {
        "dataset_origin": "protocol_faithful_synthetic",
        "dataset_name": "longmemeval_protocol_mirror_v1",
        "source_url": None,
        "dataset_sha256": None,
    }


def _synthetic_longmemeval_mirror() -> list[dict[str, Any]]:
    return [
        {
            "question_id": "syn_user_1",
            "question_type": "single-session-user",
            "question": "What espresso grinder did I buy for my home kitchen?",
            "answer": "Niche Zero",
            "haystack_dates": ["2024/02/10"],
            "haystack_sessions": [
                [{"role": "user", "content": "I just ordered a Niche Zero grinder for my espresso bar.", "has_answer": True}]
            ],
        },
        {
            "question_id": "syn_pref_1",
            "question_type": "single-session-preference",
            "question": "What code editor font do I prefer?",
            "answer": "JetBrains Mono",
            "haystack_dates": ["2024/03/01"],
            "haystack_sessions": [
                [{"role": "user", "content": "Always format examples assuming I use JetBrains Mono in my editor.", "has_answer": True}]
            ],
        },
        {
            "question_id": "syn_update_1",
            "question_type": "knowledge-update",
            "question": "Which cloud region hosts my staging API now?",
            "answer": "eu-central-1",
            "haystack_dates": ["2024/01/05", "2024/06/18"],
            "haystack_sessions": [
                [{"role": "user", "content": "My staging API currently runs in us-east-1.", "has_answer": False}],
                [{"role": "user", "content": "Update: I migrated the staging API to eu-central-1 this week.", "has_answer": True}],
            ],
        },
        {
            "question_id": "syn_abs_1_abs",
            "question_type": "temporal-reasoning",
            "question": "What date did I buy a sailboat in Lisbon?",
            "answer": "Not mentioned in history.",
            "haystack_dates": ["2024/04/02"],
            "haystack_sessions": [
                [{"role": "user", "content": "I visited Porto for a weekend conference.", "has_answer": False}]
            ],
        },
    ]


def _select_stratified_tasks(
    records: list[dict[str, Any]],
    per_type: int,
    abstention_count: int,
) -> list[dict[str, Any]]:
    answerable: dict[str, list[tuple[int, dict[str, Any]]]] = {qt: [] for qt in QUESTION_TYPES}
    abstentions: list[tuple[int, dict[str, Any]]] = []
    for rec in records:
        qid = str(rec.get("question_id", ""))
        qtype = str(rec.get("question_type", ""))
        turn_count = sum(len(s) for s in rec.get("haystack_sessions", []))
        if turn_count == 0:
            continue
        if "_abs" in qid:
            abstentions.append((turn_count, rec))
        elif qtype in answerable:
            answerable[qtype].append((turn_count, rec))
    selected = [
        rec
        for qt in QUESTION_TYPES
        for _, rec in sorted(answerable[qt], key=lambda item: item[0])[:per_type]
    ]
    selected.extend(
        rec for _, rec in sorted(abstentions, key=lambda item: item[0])[:abstention_count]
    )
    return selected


def _ingest_haystack(
    client: httpx.Client,
    tasks: list[dict[str, Any]],
) -> tuple[dict[str, set[str]], int, float]:
    qid_to_answer_engrams: dict[str, set[str]] = {}
    turns_ingested = 0
    t0 = time.perf_counter()

    for task in tasks:
        qid = str(task["question_id"])
        qid_to_answer_engrams[qid] = set()
        dates = task.get("haystack_dates", [])
        for s_idx, session in enumerate(task.get("haystack_sessions", [])):
            s_date = str(dates[s_idx]) if s_idx < len(dates) else f"session_{s_idx}"
            for turn in session:
                text = str(turn.get("content", "")).strip()
                if not text:
                    continue
                role = str(turn.get("role", "user"))
                resp = client.post(
                    "/v1/ingest",
                    json={
                        "content": f"[{s_date}] ({role}) {text[:750]}",
                        "kind": "episodic",
                        "privacy_tier": "local_only",
                        "tags": [f"session:{s_idx}"],
                    },
                )
                resp.raise_for_status()
                eid = str(resp.json()["id"])
                turns_ingested += 1
                if turn.get("has_answer") is True:
                    qid_to_answer_engrams[qid].add(eid)
    return qid_to_answer_engrams, turns_ingested, round((time.perf_counter() - t0) * 1000.0, 2)


def _score_answerable(
    hits: list[dict[str, Any]],
    gold_ids: set[str],
    answer_text: str,
) -> dict[str, float]:
    hit_ids = [str(h.get("engram_id", "")) for h in hits]
    r1 = 1.0 if (hit_ids and hit_ids[0] in gold_ids) else 0.0
    r5 = 1.0 if set(hit_ids[:5]) & gold_ids else 0.0
    r10 = 1.0 if set(hit_ids[:10]) & gold_ids else 0.0
    mrr = first_reciprocal_rank(hit_ids, gold_ids, k=10)
    ans_hit = answer_containment(hits, answer_text, k=5)
    return {"r1": r1, "r5": r5, "r10": r10, "mrr10": mrr, "ans_top5": ans_hit}


def _summarize_types(
    by_type: dict[str, list[dict[str, float]]],
    ans_scores_top1: list[float],
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    mean_ans = sum(ans_scores_top1) / max(1, len(ans_scores_top1))
    for qt, rows in sorted(by_type.items()):
        if qt == "abstention":
            mean_abs = sum(r["top1_score"] for r in rows) / max(1, len(rows))
            out[qt] = {
                "queries": len(rows),
                "mean_top1_score_abstention": round(mean_abs, 4),
                "mean_top1_score_answerable": round(mean_ans, 4),
                "score_margin_answerable_minus_abstention": round(mean_ans - mean_abs, 4),
            }
            continue
        cn = len(rows)
        out[qt] = {
            "queries": cn,
            "turn_recall_at_1": round(sum(r["r1"] for r in rows) / cn, 4),
            "turn_recall_at_5": round(sum(r["r5"] for r in rows) / cn, 4),
            "turn_recall_at_10": round(sum(r["r10"] for r in rows) / cn, 4),
            "turn_mrr_at_10": round(sum(r["mrr10"] for r in rows) / cn, 4),
            "answer_containment_at_5": round(sum(r["ans_top5"] for r in rows) / cn, 4),
        }
    return out


def _mean_metric(rows: list[dict[str, float]], key: str) -> float:
    return round(sum(r[key] for r in rows) / max(1, len(rows)), 4)


def _evaluate_arm(
    client: httpx.Client,
    tasks: list[dict[str, Any]],
    qid_to_answer_engrams: dict[str, set[str]],
    *,
    arm_id: str,
    weights: dict[str, float] | None = None,
    prefer_blood: bool = True,
) -> dict[str, Any]:
    latencies: list[float] = []
    by_type: dict[str, list[dict[str, float]]] = {}
    ans_scores_top1: list[float] = []
    abs_count = 0
    engine_seen = ""

    for task in tasks:
        qid = str(task["question_id"])
        body, elapsed_ms = timed_turbo_recall(
            client, str(task["question"]), top_k=10, weights=weights, prefer_blood=prefer_blood
        )
        latencies.append(elapsed_ms)
        engine_seen = str(body.get("engine", engine_seen))
        hits = body.get("hits", [])
        top1_score = float(hits[0]["score"]) if hits else 0.0
        if "_abs" in qid:
            abs_count += 1
            by_type.setdefault("abstention", []).append({"top1_score": top1_score})
        else:
            ans_scores_top1.append(top1_score)
            scored = _score_answerable(
                hits, qid_to_answer_engrams.get(qid, set()), str(task.get("answer", ""))
            )
            by_type.setdefault(str(task.get("question_type", "other")), []).append(scored)

    all_ans = [row for k, rows in by_type.items() if k != "abstention" for row in rows]
    return {
        "arm_id": arm_id,
        "engine_reported": engine_seen,
        "answerable_queries": len(all_ans),
        "abstention_queries": abs_count,
        "turn_recall_at_1": _mean_metric(all_ans, "r1"),
        "turn_recall_at_5": _mean_metric(all_ans, "r5"),
        "turn_recall_at_10": _mean_metric(all_ans, "r10"),
        "turn_mrr_at_10": _mean_metric(all_ans, "mrr10"),
        "answer_containment_at_5": _mean_metric(all_ans, "ans_top5"),
        "latency_http": latency_summary(latencies),
        "question_types": _summarize_types(by_type, ans_scores_top1),
    }


def run_longmemeval_benchmark(
    blood_base_url: str,
    rust_base_url: str,
    cache_dir: pathlib.Path,
    *,
    offline: bool = False,
    per_type: int = 5,
    abstention_count: int = 5,
) -> dict[str, Any]:
    records, meta = _load_or_fetch_longmemeval(cache_dir, offline=offline)
    tasks = _select_stratified_tasks(records, per_type=per_type, abstention_count=abstention_count)

    with httpx.Client(base_url=blood_base_url, timeout=30.0) as b_client:
        b_gold, n_turns, b_ing_ms = _ingest_haystack(b_client, tasks)
        arm_blood = _evaluate_arm(
            b_client, tasks, b_gold, arm_id="hive_blood_ffi", prefer_blood=True
        )

    with httpx.Client(base_url=rust_base_url, timeout=30.0) as r_client:
        r_gold, _, r_ing_ms = _ingest_haystack(r_client, tasks)
        arm_rust = _evaluate_arm(
            r_client, tasks, r_gold, arm_id="hive_rust_fallback", prefer_blood=False
        )
        arm_bm25 = _evaluate_arm(
            r_client,
            tasks,
            r_gold,
            arm_id="bm25_lexical_baseline",
            weights={"vector": 0.0, "bm25": 1.0, "graph_ppr": 0.0, "recency": 0.0, "q_utility": 0.0},
            prefer_blood=False,
        )

    return {
        "benchmark": "longmemeval",
        "provenance": meta,
        "subset_spec": {
            "tasks_selected": len(tasks),
            "turns_ingested_unified_pool": n_turns,
            "per_question_type_cap": per_type,
            "abstention_cap": abstention_count,
            "evaluation_mode": "deterministic_cross_session_retrieval_only",
        },
        "ingest_ms": {"blood_ffi": b_ing_ms, "rust_fallback": r_ing_ms},
        "arms": [arm_blood, arm_rust, arm_bm25],
    }
