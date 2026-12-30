from __future__ import annotations

import time
from typing import Any

import httpx

from metrics import latency_summary

T1_TS = 1736899200  # 2025-01-15
T_MID_TS = 1760000000  # 2025-10-09
T2_TS = 1796083200  # 2026-12-01

TIMELINES: list[dict[str, str]] = [
    {
        "id": "db_primary",
        "query": "primary production database",
        "old_turn": "Primary production database is MySQL 8.0 since 2025-01-15.",
        "new_turn": "We migrated our primary production database from MySQL 8.0 to PostgreSQL 16 on 2026-12-01.",
        "old_token": "MySQL 8.0",
        "new_token": "PostgreSQL 16",
    },
    {
        "id": "cloud_region",
        "query": "primary cloud deployment region",
        "old_turn": "Primary cloud deployment region is us-east-1 since 2025-01-15.",
        "new_turn": "We migrated our primary cloud deployment region from us-east-1 to eu-central-1 on 2026-12-01.",
        "old_token": "us-east-1",
        "new_token": "eu-central-1",
    },
    {
        "id": "message_broker",
        "query": "event streaming message broker",
        "old_turn": "Event streaming message broker is RabbitMQ 3.12 since 2025-01-15.",
        "new_turn": "We switched our event streaming message broker from RabbitMQ 3.12 to Redpanda 24.2 on 2026-12-01.",
        "old_token": "RabbitMQ 3.12",
        "new_token": "Redpanda 24.2",
    },
    {
        "id": "cache_layer",
        "query": "distributed session cache store",
        "old_turn": "Distributed session cache store is Memcached 1.6 since 2025-01-15.",
        "new_turn": "We replaced our distributed session cache store from Memcached 1.6 to Valkey 8.0 on 2026-12-01.",
        "old_token": "Memcached 1.6",
        "new_token": "Valkey 8.0",
    },
    {
        "id": "auth_provider",
        "query": "enterprise identity provider",
        "old_turn": "Enterprise identity provider is Auth0 Classic since 2025-01-15.",
        "new_turn": "We migrated our enterprise identity provider from Auth0 Classic to Okta Workforce on 2026-12-01.",
        "old_token": "Auth0 Classic",
        "new_token": "Okta Workforce",
    },
    {
        "id": "search_engine",
        "query": "full text search cluster",
        "old_turn": "Full text search cluster is Elasticsearch 7.17 since 2025-01-15.",
        "new_turn": "We migrated our full text search cluster from Elasticsearch 7.17 to OpenSearch 2.18 on 2026-12-01.",
        "old_token": "Elasticsearch 7.17",
        "new_token": "OpenSearch 2.18",
    },
    {
        "id": "ci_runner",
        "query": "release build CI runner",
        "old_turn": "Release build CI runner is Jenkins LTS since 2025-01-15.",
        "new_turn": "We migrated our release build CI runner from Jenkins LTS to Buildkite Elastic on 2026-12-01.",
        "old_token": "Jenkins LTS",
        "new_token": "Buildkite Elastic",
    },
    {
        "id": "observability_metrics",
        "query": "long term metrics backend",
        "old_turn": "Long term metrics backend is Graphite Whisper since 2025-01-15.",
        "new_turn": "We migrated our long term metrics backend from Graphite Whisper to VictoriaMetrics Cluster on 2026-12-01.",
        "old_token": "Graphite Whisper",
        "new_token": "VictoriaMetrics Cluster",
    },
    {
        "id": "billing_gateway",
        "query": "subscription billing processor",
        "old_turn": "Subscription billing processor is Braintree Legacy since 2025-01-15.",
        "new_turn": "We migrated our subscription billing processor from Braintree Legacy to Stripe Billing on 2026-12-01.",
        "old_token": "Braintree Legacy",
        "new_token": "Stripe Billing",
    },
    {
        "id": "edge_proxy",
        "query": "ingress edge reverse proxy",
        "old_turn": "Ingress edge reverse proxy is HAProxy 2.6 since 2025-01-15.",
        "new_turn": "We switched our ingress edge reverse proxy from HAProxy 2.6 to Envoy 1.32 on 2026-12-01.",
        "old_token": "HAProxy 2.6",
        "new_token": "Envoy 1.32",
    },
    {
        "id": "ml_serving",
        "query": "inference model serving runtime",
        "old_turn": "Inference model serving runtime is TorchServe 0.8 since 2025-01-15.",
        "new_turn": "We replaced our inference model serving runtime from TorchServe 0.8 to vLLM 0.6 on 2026-12-01.",
        "old_token": "TorchServe 0.8",
        "new_token": "vLLM 0.6",
    },
    {
        "id": "container_orch",
        "query": "production container orchestrator",
        "old_turn": "Production container orchestrator is HashiCorp Nomad since 2025-01-15.",
        "new_turn": "We migrated our production container orchestrator from HashiCorp Nomad to Kubernetes 1.31 on 2026-12-01.",
        "old_token": "HashiCorp Nomad",
        "new_token": "Kubernetes 1.31",
    },
]

DISTRACTORS = [
    "Weekly engineering standup takes place every Tuesday at 09:30 Pacific.",
    "Quarterly disaster recovery game day checks cold standby DNS failover.",
    "Frontend design tokens are published from Figma to Tailwind config.",
    "Security team rotates hardware YubiKey backup codes every six months.",
    "Documentation portal builds with mdBook and checks broken links in CI.",
    "Mobile QA lab maintains six physical test devices for release signoff.",
]


def _ingest_timelines(client: httpx.Client) -> tuple[int, float]:
    t0 = time.perf_counter()
    for idx, dist in enumerate(DISTRACTORS):
        client.post(
            "/v1/ingest",
            json={"content": dist, "kind": "fact", "privacy_tier": "local_only", "tags": [f"dist:{idx}"]},
        ).raise_for_status()

    supersessions = 0
    for item in TIMELINES:
        client.post(
            "/v1/ingest/conversation",
            json={
                "session_id": f"beam-{item['id']}-t1",
                "turns": [{"role": "user", "content": item["old_turn"], "timestamp": T1_TS}],
            },
        ).raise_for_status()
        r2 = client.post(
            "/v1/ingest/conversation",
            json={
                "session_id": f"beam-{item['id']}-t2",
                "turns": [{"role": "user", "content": item["new_turn"], "timestamp": T2_TS}],
            },
        )
        r2.raise_for_status()
        if int(r2.json().get("counts", {}).get("supersede", 0)) >= 1:
            supersessions += 1
    return supersessions, round((time.perf_counter() - t0) * 1000.0, 2)


def _query_timelines(
    client: httpx.Client,
    *,
    prefer_blood: bool,
) -> tuple[str, dict[str, int], list[float]]:
    counts = {"curr_r1": 0, "stale_r1": 0, "hist_r1": 0, "hist_r3": 0}
    latencies: list[float] = []
    engine_seen = ""

    for item in TIMELINES:
        t0 = time.perf_counter()
        rc = client.post(
            "/v1/recall/turbo",
            json={"query_text": item["query"], "top_k": 5, "include_peers": False, "prefer_blood": prefer_blood},
        )
        rc.raise_for_status()
        latencies.append((time.perf_counter() - t0) * 1000.0)
        c_body = rc.json()
        engine_seen = str(c_body.get("engine", engine_seen))
        c_hits = c_body.get("hits", [])
        top1 = str(c_hits[0]["content"]) if c_hits else ""
        if item["new_token"] in top1:
            counts["curr_r1"] += 1
        elif item["old_token"] in top1:
            counts["stale_r1"] += 1

        t1 = time.perf_counter()
        rh = client.post(
            "/v1/recall/turbo",
            json={"query_text": item["query"], "top_k": 5, "as_of": T_MID_TS, "include_peers": False, "prefer_blood": prefer_blood},
        )
        rh.raise_for_status()
        latencies.append((time.perf_counter() - t1) * 1000.0)
        h_hits = rh.json().get("hits", [])
        if h_hits and item["old_token"] in str(h_hits[0]["content"]):
            counts["hist_r1"] += 1
        if any(item["old_token"] in str(h["content"]) for h in h_hits[:3]):
            counts["hist_r3"] += 1
    return engine_seen, counts, latencies


def _run_arm(client: httpx.Client, *, arm_id: str, prefer_blood: bool) -> dict[str, Any]:
    supersessions, ingest_ms = _ingest_timelines(client)
    engine_seen, counts, latencies = _query_timelines(client, prefer_blood=prefer_blood)
    n = len(TIMELINES)
    return {
        "arm_id": arm_id,
        "engine_reported": engine_seen,
        "timelines_evaluated": n,
        "ingest_ms": ingest_ms,
        "supersession_detection_rate": round(supersessions / n, 4),
        "current_truth_recall_at_1": round(counts["curr_r1"] / n, 4),
        "stale_leak_rate_at_1": round(counts["stale_r1"] / n, 4),
        "historical_as_of_recall_at_1": round(counts["hist_r1"] / n, 4),
        "historical_as_of_recall_at_3": round(counts["hist_r3"] / n, 4),
        "latency_http": latency_summary(latencies),
    }


def run_beam_benchmark(blood_base_url: str, rust_base_url: str) -> dict[str, Any]:
    with httpx.Client(base_url=blood_base_url, timeout=30.0) as b_client:
        arm_blood = _run_arm(b_client, arm_id="hive_blood_ffi", prefer_blood=True)
    with httpx.Client(base_url=rust_base_url, timeout=30.0) as r_client:
        arm_rust = _run_arm(r_client, arm_id="hive_rust_fallback", prefer_blood=False)
    return {
        "benchmark": "beam_bitemporal_updates",
        "provenance": {
            "dataset_origin": "protocol_faithful_synthetic",
            "dataset_name": "beam_bitemporal_supersession_v1",
            "note": "Protocol-faithful BEAM-style updating facts, contradiction supersession, and as_of time-travel.",
        },
        "subset_spec": {
            "timelines": len(TIMELINES),
            "distractors": len(DISTRACTORS),
            "timestamps": {"t1": T1_TS, "as_of_mid": T_MID_TS, "t2": T2_TS},
        },
        "arms": [arm_blood, arm_rust],
    }
