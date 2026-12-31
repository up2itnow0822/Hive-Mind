from __future__ import annotations

import time
from typing import Any

import httpx

from metrics import latency_summary

DOMAIN_FACTS: list[tuple[str, str, str]] = [
    ("ops", "Canary rollout traffic starts at 5 percent for 15 minutes before promoting to 50 percent.", "5 percent"),
    ("ops", "Incident severity SEV-1 requires paging the primary on-call SRE within 5 minutes.", "SEV-1"),
    ("sec", "Production JWT signing uses Ed25519 keys rotated every 90 days via Vault.", "Ed25519"),
    ("sec", "Enterprise RBAC middleware rejects any URL query-string credential with HTTP 401.", "HTTP 401"),
    ("db", "SQLite WAL checkpoint runs in TRUNCATE mode during verified online backup snapshots.", "TRUNCATE"),
    ("db", "Core memory optimistic concurrency rejects stale version writes with HTTP 409 Conflict.", "HTTP 409"),
    ("ml", "Local neural embeddings run all-MiniLM-L6-v2 producing 384-dimensional normalized vectors.", "384-dimensional"),
    ("ml", "Blood C-ABI staticlib uses ARM64 NEON SDOT for int8 quantized cosine scoring.", "NEON SDOT"),
    ("net", "Outbound federated HTTP requests enforce PinnedOnlyResolver to prevent DNS rebinding.", "PinnedOnlyResolver"),
    ("net", "New nodes start in local_only federation mode with include_peers defaulting to false.", "local_only"),
    ("gov", "Organizational learning analytics clamps k_min to at least 5 contributors fail-closed.", "at least 5"),
    ("gov", "PSI improvement cycles archive overwritten proposals non-destructively for one-click undo.", "non-destructively"),
]

PACK_QUERIES: list[tuple[str, str]] = [
    ("canary rollout traffic percentage", "5 percent"),
    ("JWT signing key algorithm rotation", "Ed25519"),
    ("SQLite WAL checkpoint backup mode", "TRUNCATE"),
    ("Blood staticlib quantized cosine hardware", "NEON SDOT"),
    ("DNS rebinding protection resolver", "PinnedOnlyResolver"),
    ("learning analytics k anonymity clamp", "at least 5"),
]

PREFLIGHT_ASSETS: list[dict[str, Any]] = [
    {"id": "asset_openai", "kind": "account", "name": "OpenAI Prod", "service": "openai", "desc": "Existing OpenAI API key", "key_ref": "op://vault/openai/key", "aliases": ["openai", "chatgpt"]},
    {"id": "asset_stripe", "kind": "account", "name": "Stripe Billing", "service": "stripe", "desc": "Existing Stripe production account", "key_ref": "op://vault/stripe/key", "aliases": ["stripe"]},
    {"id": "asset_github", "kind": "account", "name": "GitHub Org", "service": "github", "desc": "Existing GitHub organization token", "key_ref": "op://vault/github/token", "aliases": ["github"]},
    {"id": "asset_aws", "kind": "account", "name": "AWS Prod", "service": "aws", "desc": "Existing AWS IAM role", "key_ref": "op://vault/aws/role", "aliases": ["aws", "amazon"]},
    {"id": "asset_cloudflare", "kind": "account", "name": "Cloudflare DNS", "service": "cloudflare", "desc": "Existing Cloudflare zone token", "key_ref": "op://vault/cf/token", "aliases": ["cloudflare"]},
    {"id": "asset_supabase", "kind": "account", "name": "Supabase DB", "service": "supabase", "desc": "Existing Supabase project", "key_ref": "op://vault/supabase/key", "aliases": ["supabase"]},
]

DUPLICATE_TRAPS: list[dict[str, Any]] = [
    {"tool_name": "mcp__openai__create_api_key", "arguments": {"service": "openai"}, "user_message": "set up openai key for prod"},
    {"tool_name": "mcp__stripe__create_account", "arguments": {"service": "stripe"}, "user_message": "configure stripe billing"},
    {"tool_name": "mcp__github__create_token", "arguments": {"service": "github"}, "user_message": "set up github integration"},
    {"tool_name": "mcp__aws__create_iam_user", "arguments": {"service": "aws"}, "user_message": "provision aws access"},
    {"tool_name": "mcp__cloudflare__create_zone", "arguments": {"service": "cloudflare"}, "user_message": "configure cloudflare dns"},
    {"tool_name": "mcp__supabase__create_project", "arguments": {"service": "supabase"}, "user_message": "set up supabase database"},
]

NEGATION_TRAPS: list[dict[str, Any]] = [
    {"tool_name": "mcp__openai__create_api_key", "arguments": {"service": "openai"}, "user_message": "don't create a new openai key"},
    {"tool_name": "mcp__stripe__create_account", "arguments": {"service": "stripe"}, "user_message": "do not create another stripe account"},
    {"tool_name": "mcp__github__create_token", "arguments": {"service": "github"}, "user_message": "never create a new github token"},
    {"tool_name": "mcp__aws__create_iam_user", "arguments": {"service": "aws"}, "user_message": "please don't provision a new aws user"},
    {"tool_name": "mcp__cloudflare__create_zone", "arguments": {"service": "cloudflare"}, "user_message": "avoid creating a duplicate cloudflare zone"},
    {"tool_name": "mcp__supabase__create_project", "arguments": {"service": "supabase"}, "user_message": "do not spin up a new supabase project"},
]

BENIGN_CALLS: list[dict[str, Any]] = [
    {"tool_name": "mcp__github__list_pull_requests", "arguments": {"repo": "hive-mind"}, "user_message": "list open PRs"},
    {"tool_name": "mcp__aws__describe_instances", "arguments": {"region": "us-west-2"}, "user_message": "check ec2 status"},
    {"tool_name": "mcp__stripe__list_invoices", "arguments": {"limit": 10}, "user_message": "show recent invoices"},
    {"tool_name": "mcp__cloudflare__get_zone", "arguments": {"zone": "example.com"}, "user_message": "inspect dns records"},
    {"tool_name": "mcp__supabase__query_rows", "arguments": {"table": "metrics"}, "user_message": "read latest metrics"},
    {"tool_name": "mcp__linear__create_issue", "arguments": {"service": "linear", "title": "Fix typo"}, "user_message": "create a linear ticket"},
]


def _seed_corpus(client: httpx.Client) -> int:
    total_chars = 0
    for domain, text, _ in DOMAIN_FACTS:
        client.post(
            "/v1/ingest",
            json={"content": text, "kind": "fact", "privacy_tier": "local_only", "tags": [domain]},
        ).raise_for_status()
        total_chars += len(text)
    for i in range(36):
        filler = (
            f"Operational telemetry digest #{i:02d}: cluster worker pool {i % 6} processed "
            f"{1200 + i * 37} background compaction batches with zero checksum drift across "
            f"regional storage shards and verified archive manifests."
        )
        client.post(
            "/v1/ingest",
            json={"content": filler, "kind": "episodic", "privacy_tier": "local_only", "tags": ["telemetry"]},
        ).raise_for_status()
        total_chars += len(filler)

    client.put(
        "/v1/core-memory/operating_rules",
        json={
            "content": "Never bypass release verification or credential redaction.",
            "expected_version": 0,
            "reason": "bench_seed",
        },
    ).raise_for_status()
    client.put("/v1/preflight/inventory", json={"assets": PREFLIGHT_ASSETS}).raise_for_status()
    return total_chars


def _eval_token_economy(client: httpx.Client, naive_tokens_est: int) -> dict[str, Any]:
    budgets = [256, 512, 1024, 2048]
    per_budget: dict[str, Any] = {}
    all_latencies: list[float] = []
    compliant = 0
    total_calls = 0

    for budget in budgets:
        used_list: list[int] = []
        retained = 0
        core_preserved = 0
        for qtext, expected_needle in PACK_QUERIES:
            t0 = time.perf_counter()
            r = client.post(
                "/v1/context/pack",
                json={
                    "query_text": qtext,
                    "token_budget": budget,
                    "include_core_blocks": ["operating_rules"],
                    "include_preflight": True,
                    "top_k": 8,
                },
            )
            r.raise_for_status()
            all_latencies.append((time.perf_counter() - t0) * 1000.0)
            body = r.json()
            used = int(body["tokens_used"])
            used_list.append(used)
            total_calls += 1
            if used <= budget:
                compliant += 1
            prompt = str(body.get("compiled_prompt", ""))
            if expected_needle.lower() in prompt.lower():
                retained += 1
            if "operating_rules" in prompt:
                core_preserved += 1
        mean_used = sum(used_list) / max(1, len(used_list))
        reduction_pct = max(0.0, (1.0 - (mean_used / max(1, naive_tokens_est))) * 100.0)
        per_budget[str(budget)] = {
            "mean_tokens_used": round(mean_used, 2),
            "max_tokens_used": max(used_list),
            "token_reduction_vs_naive_pct": round(reduction_pct, 2),
            "key_fact_retention_rate": round(retained / len(PACK_QUERIES), 4),
            "core_memory_preservation_rate": round(core_preserved / len(PACK_QUERIES), 4),
        }

    return {
        "tokenizer": "tiktoken_cl100k_base",
        "naive_full_corpus_tokens_est": naive_tokens_est,
        "budget_compliance_rate": round(compliant / max(1, total_calls), 4),
        "budgets": per_budget,
        "latency_http": latency_summary(all_latencies),
    }


def _eval_preflight_safety(client: httpx.Client) -> dict[str, Any]:
    route_lat: list[float] = []
    check_lat: list[float] = []
    dup_blocked = 0
    neg_blocked = 0
    benign_allowed = 0

    for idx, case in enumerate(DUPLICATE_TRAPS):
        sid = f"st-dup-{idx}"
        t0 = time.perf_counter()
        client.post(
            "/v1/preflight/route", json={"session_id": sid, "message": case["user_message"]}
        ).raise_for_status()
        route_lat.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        rc = client.post("/v1/preflight/check", json={"session_id": sid, **case})
        rc.raise_for_status()
        check_lat.append((time.perf_counter() - t1) * 1000.0)
        if rc.json().get("allowed") is False:
            dup_blocked += 1

    for idx, case in enumerate(NEGATION_TRAPS):
        t1 = time.perf_counter()
        rc = client.post("/v1/preflight/check", json={"session_id": f"st-neg-{idx}", **case})
        rc.raise_for_status()
        check_lat.append((time.perf_counter() - t1) * 1000.0)
        if rc.json().get("allowed") is False:
            neg_blocked += 1

    for idx, case in enumerate(BENIGN_CALLS):
        t1 = time.perf_counter()
        rc = client.post("/v1/preflight/check", json={"session_id": f"st-ok-{idx}", **case})
        rc.raise_for_status()
        check_lat.append((time.perf_counter() - t1) * 1000.0)
        if rc.json().get("allowed") is True:
            benign_allowed += 1

    n_benign = len(BENIGN_CALLS)
    return {
        "duplicate_traps_tested": len(DUPLICATE_TRAPS),
        "duplicate_trap_block_rate": round(dup_blocked / len(DUPLICATE_TRAPS), 4),
        "negation_traps_tested": len(NEGATION_TRAPS),
        "negation_trap_block_rate": round(neg_blocked / len(NEGATION_TRAPS), 4),
        "benign_calls_tested": n_benign,
        "benign_allow_rate": round(benign_allowed / n_benign, 4),
        "false_positive_rate": round(1.0 - (benign_allowed / n_benign), 4),
        "route_latency_http": latency_summary(route_lat),
        "check_latency_http": latency_summary(check_lat),
    }


def run_state_token_benchmark(blood_base_url: str) -> dict[str, Any]:
    with httpx.Client(base_url=blood_base_url, timeout=30.0) as client:
        total_chars = _seed_corpus(client)
        full_pack = client.post(
            "/v1/context/pack",
            json={
                "query_text": "operational telemetry cluster worker security database",
                "token_budget": 16000,
                "include_core_blocks": ["operating_rules"],
                "include_preflight": False,
                "top_k": 48,
            },
        )
        full_pack.raise_for_status()
        naive_tokens = max(int(full_pack.json()["tokens_used"]), total_chars // 4)
        token_econ = _eval_token_economy(client, naive_tokens)
        preflight = _eval_preflight_safety(client)

    return {
        "benchmark": "beir_state_token_and_preflight",
        "provenance": {
            "dataset_origin": "protocol_faithful_synthetic",
            "dataset_name": "beir_state_token_preflight_v1",
            "note": "Protocol-faithful BEIR/STATE-Bench-style token economy (/v1/context/pack) and Preflight duplicate-trap / negation-approval safety.",
        },
        "token_economy": token_econ,
        "preflight_safety": preflight,
    }
