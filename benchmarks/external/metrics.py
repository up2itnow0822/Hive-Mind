from __future__ import annotations

import math
import re
import time
from typing import Any

import httpx


def norm_tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(len(ordered) * (pct / 100.0)) - 1))
    return round(ordered[idx], 4)


def latency_summary(samples_ms: list[float]) -> dict[str, float]:
    if not samples_ms:
        return {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "mean_ms": 0.0}
    return {
        "p50_ms": percentile(samples_ms, 50.0),
        "p95_ms": percentile(samples_ms, 95.0),
        "p99_ms": percentile(samples_ms, 99.0),
        "mean_ms": round(sum(samples_ms) / len(samples_ms), 4),
    }


def answer_containment(hits: list[dict[str, Any]], answer_text: str, k: int = 5) -> float:
    ans_toks = norm_tokens(answer_text)
    if not ans_toks:
        return 0.0
    top_toks = norm_tokens(" ".join(str(h.get("content", "")) for h in hits[:k]))
    return 1.0 if (len(ans_toks & top_toks) / len(ans_toks)) >= 0.5 else 0.0


def first_reciprocal_rank(ranked_ids: list[str], gold_ids: set[str], k: int = 10) -> float:
    for idx, item_id in enumerate(ranked_ids[:k], start=1):
        if item_id in gold_ids:
            return 1.0 / idx
    return 0.0


def timed_turbo_recall(
    client: httpx.Client,
    query_text: str,
    *,
    top_k: int = 10,
    weights: dict[str, float] | None = None,
    prefer_blood: bool = True,
) -> tuple[dict[str, Any], float]:
    payload: dict[str, Any] = {
        "query_text": query_text,
        "top_k": top_k,
        "include_peers": False,
        "prefer_blood": prefer_blood,
    }
    if weights is not None:
        payload["weights"] = weights
    t0 = time.perf_counter()
    resp = client.post("/v1/recall/turbo", json=payload)
    resp.raise_for_status()
    return resp.json(), (time.perf_counter() - t0) * 1000.0
