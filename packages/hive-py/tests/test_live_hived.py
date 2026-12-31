from __future__ import annotations

import asyncio
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator

import httpx
import pytest

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from hive_mind import (  # noqa: E402
    AsyncHiveClient,
    HiveClient,
    HiveCrewAIMemory,
    HiveHttpError,
    HiveLangGraphStore,
    HiveOpenAIAgentsSession,
    PreflightCheckRequest,
    PreflightInventoryPutRequest,
    PreflightRecordRequest,
    PreflightRouteRequest,
    SelfImproveCycleRequest,
    VaultSyncRequest,
    build_openai_agent_tools,
    stream_events,
    stream_turbo_recall,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
HIVED_BIN = REPO_ROOT / "target" / "release" / "hived"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_ready(base_url: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"{base_url}/health", timeout=1.0)
            if resp.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"hived did not become healthy at {base_url}")


@pytest.fixture(scope="module")
def live_hived_env() -> Iterator[tuple[str, pathlib.Path]]:
    if not HIVED_BIN.exists():
        pytest.fail(f"Release hived binary missing at {HIVED_BIN}")
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="hive_py_live_") as tmpdir:
        tmp_path = pathlib.Path(tmpdir)
        db_path = tmp_path / "hive.db"
        proc = subprocess.Popen(
            [
                str(HIVED_BIN),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--db",
                str(db_path),
                "--import-dir",
                str(tmp_path),
                "--embedder",
                "local",
                "--gossip-interval-secs",
                "0",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            _wait_ready(base_url)
            yield base_url, tmp_path
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


@pytest.fixture(scope="module")
def live_hived_url(live_hived_env: tuple[str, pathlib.Path]) -> str:
    return live_hived_env[0]


def test_security_rejects_query_string_credentials(live_hived_url: str) -> None:
    with pytest.raises(ValueError, match="Query parameters"):
        HiveClient(f"{live_hived_url}?token=forbidden")
    with pytest.raises(ValueError, match="Query parameters"):
        AsyncHiveClient(f"{live_hived_url}?api_key=forbidden")


def test_sync_client_core_and_cortex_with_blood_ffi(
    live_hived_env: tuple[str, pathlib.Path],
) -> None:
    live_hived_url, tmp_path = live_hived_env
    with HiveClient(live_hived_url) as client:
        health = client.health()
        assert health.ok is True
        assert health.service == "hived"

        blood = client.blood_status()
        assert blood.enabled is True
        assert blood.active_backend == "blood_ffi"
        assert blood.self_test_passed is True

        a = client.ingest("Rust memory engine uses Blood C-ABI staticlib.", kind="fact", tags=["arch"])
        b = client.ingest("Zero-copy NEON SDOT accelerates quantized cosine search.", kind="fact", tags=["arch"])
        assert a.privacy_tier == "local_only"
        client.link(a.id, b.id, edge_type="associates", weight=0.9)

        coalition = client.recall("Blood C-ABI staticlib", top_k=5)
        assert coalition.peers_queried == 0
        assert len(coalition.winners) >= 1

        turbo = client.turbo_recall("Blood C-ABI staticlib", top_k=5, prefer_blood=True)
        assert len(turbo.hits) >= 1
        assert "blood" in turbo.engine.lower()

        snap = client.graph_snapshot(limit=50, include_layout=True)
        assert snap.total_nodes >= 2
        assert snap.total_edges >= 1

        layout = client.graph_layout()
        assert layout.node_count >= 2

        vault_dir = tmp_path / "vault"
        vault_dir.mkdir(exist_ok=True)
        sync = client.vault_sync(VaultSyncRequest(vault_path=str(vault_dir), direction="export"))
        assert sync.exported_notes >= 2

        ser = client.serendipity(limit=6)
        assert isinstance(ser.bridges, list)


def test_bitemporal_supersession_and_as_of_time_travel(live_hived_url: str) -> None:
    with HiveClient(live_hived_url) as client:
        r1 = client.ingest_conversation(
            session_id="bitemp-1",
            turns=[
                {
                    "role": "user",
                    "content": "Primary production database is MySQL 8.0 since 2025-01-15.",
                    "timestamp": 1736899200,
                }
            ],
        )
        assert r1.counts.get("add", 0) >= 1

        r2 = client.ingest_conversation(
            session_id="bitemp-2",
            turns=[
                {
                    "role": "user",
                    "content": "We migrated our primary production database from MySQL 8.0 to PostgreSQL 16 on 2026-12-01.",
                    "timestamp": 1796083200,
                }
            ],
        )
        assert r2.counts.get("supersede", 0) >= 1

        hist = client.turbo_recall("primary production database", as_of=1760000000, top_k=3)
        assert hist.hits and "MySQL 8.0" in hist.hits[0].content

        curr = client.turbo_recall("primary production database", top_k=3)
        assert curr.hits and "PostgreSQL 16" in curr.hits[0].content


def test_core_memory_optimistic_concurrency_and_context_pack(live_hived_url: str) -> None:
    with HiveClient(live_hived_url) as client:
        blk = client.core_memory_put(
            "operating_rules",
            "Always run release verification gate before tagging.",
            expected_version=0,
            reason="initial_policy",
        )
        assert blk.version == 1

        with pytest.raises(HiveHttpError) as exc_info:
            client.core_memory_put(
                "operating_rules",
                "Stale overwrite attempt",
                expected_version=0,
            )
        assert exc_info.value.status_code == 409

        fetched = client.core_memory_get("operating_rules")
        assert fetched.version == 1
        v2 = client.core_memory_put(
            "operating_rules",
            "Always run release verification gate and Anvil security check before tagging.",
            expected_version=1,
            reason="add_anvil_gate",
        )
        assert v2.version == 2
        blocks = client.core_memory_list()
        assert any(b.block == "operating_rules" for b in blocks)
        hist = client.core_memory_history("operating_rules")
        assert len(hist) >= 1
        assert hist[0].version == 1

        packed = client.context_pack(
            "release verification gate",
            token_budget=160,
            include_core_blocks=["operating_rules"],
        )
        assert packed.tokens_used <= 160
        assert "operating_rules" in packed.compiled_prompt


def test_preflight_duplicate_trap_and_negation_approval(live_hived_url: str) -> None:
    with HiveClient(live_hived_url) as client:
        inv_put = client.preflight_inventory_put(
            PreflightInventoryPutRequest(
                assets=[
                    {
                        "id": "asset_openai_prod",
                        "kind": "account",
                        "name": "OpenAI Production",
                        "service": "openai",
                        "desc": "Existing OpenAI API key in 1Password",
                        "key_ref": "op://vault/openai/api_key",
                        "aliases": ["openai", "chatgpt"],
                    }
                ]
            )
        )
        assert inv_put.upserted_assets >= 1

        inv = client.preflight_inventory_get()
        assert inv.total_assets >= 1

        route = client.preflight_route(
            PreflightRouteRequest(
                session_id="pf-live-1",
                message="Set up OpenAI API key for production",
            )
        )
        assert route.turn_sha256

        neg_check = client.preflight_check(
            PreflightCheckRequest(
                session_id="pf-live-1",
                tool_name="mcp__openai__create_api_key",
                arguments={"service": "openai"},
                user_message="don't create a new openai key",
            )
        )
        assert neg_check.allowed is False

        dup_check = client.preflight_check(
            PreflightCheckRequest(
                session_id="pf-live-1",
                tool_name="mcp__openai__create_api_key",
                arguments={"service": "openai"},
                user_message="set up openai for production",
            )
        )
        assert dup_check.allowed is False

        rec = client.preflight_record(
            PreflightRecordRequest(
                session_id="pf-live-1",
                tool_name="mcp__flyio__signup",
                arguments={},
                tool_response={"ok": True, "errors": []},
                kind="account",
                name="Fly.io",
                service="flyio",
                desc="Fly.io production org",
                key_ref="op://vault/flyio/token",
            )
        )
        assert rec.status == "recorded"


def test_psi_rsi_cycle_go_gate_and_undo_archive_restore(live_hived_url: str) -> None:
    with HiveClient(live_hived_url) as client:
        # Seed cross-cluster notes so serendipity bridges produce pending PSI proposals
        n1 = client.ingest(
            "Telemetry collector pipeline optimizes prometheus histogram buckets for latency alerting.",
            kind="insight",
            tags=["cluster-a", "observability"],
        )
        n2 = client.ingest(
            "Edge inference router reduces tail latency spikes via adaptive batching queues.",
            kind="insight",
            tags=["cluster-b", "inference"],
        )
        n3 = client.ingest(
            "Adaptive batching queues emit prometheus histogram buckets during latency alerting.",
            kind="insight",
            tags=["cluster-c", "bridge"],
        )
        client.link(n1.id, n3.id, edge_type="associates", weight=0.6)
        client.link(n3.id, n2.id, edge_type="associates", weight=0.6)

        st = client.self_improve_status()
        assert st.ok is True
        assert st.psi_enabled is True

        # Fail-closed GO gate for level 3 without explicit_go + cost_cap_usd
        with pytest.raises(HiveHttpError) as blocked:
            client.self_improve_cycle(
                SelfImproveCycleRequest(rsi_level=3, action_kind="weight_rewrite")
            )
        assert blocked.value.status_code == 403

        # Run two sandbox PSI cycles so any pending proposal is archived non-destructively
        c1 = client.self_improve_cycle(
            SelfImproveCycleRequest(
                rsi_level=1,
                sandbox=True,
                observed_tasks=["sync-vault", "sync-vault", "sync-vault"],
            )
        )
        assert c1.ok is True
        assert len(c1.psi_phases) == 4

        c2 = client.self_improve_cycle(SelfImproveCycleRequest(rsi_level=1, sandbox=True))
        assert c2.ok is True

        arch = client.self_improve_archive()
        assert arch.count == len(arch.archives)
        if arch.archives:
            restored = client.self_improve_restore(arch.archives[0]["id"])
            assert restored.ok is True
            assert restored.restored_at > 0
        else:
            with pytest.raises(HiveHttpError) as nf:
                client.self_improve_restore("nonexistent_archive_id")
            assert nf.value.status_code == 404


@pytest.mark.asyncio
async def test_async_client_streaming_and_adapters(live_hived_url: str) -> None:
    async with AsyncHiveClient(live_hived_url) as aclient:
        health = await aclient.health()
        assert health.ok is True

        received = []

        async def _listen() -> None:
            async for ev in stream_events(live_hived_url, max_events=1, recv_timeout=4.0):
                received.append(ev)

        listener = asyncio.create_task(_listen())
        await asyncio.sleep(0.2)
        await aclient.ingest("Streaming event verification engram.", kind="fact", tags=["ws-test"])
        await listener
        assert len(received) == 1

        streamed_hits = [
            hit async for hit in stream_turbo_recall(aclient, "Streaming event verification", top_k=3)
        ]
        assert len(streamed_hits) >= 1

    with HiveClient(live_hived_url) as client:
        # LangGraph adapter
        lg = HiveLangGraphStore(client)
        put_item = lg.put(("users", "alice"), "pref_editor", {"text": "Alice prefers Neovim with LSP."})
        assert put_item.engram_id is not None
        got = lg.get(("users", "alice"), "pref_editor")
        assert got is not None and "Neovim" in got.value["text"]
        found = lg.search(("users", "alice"), query="Neovim editor preference", limit=5)
        assert any("Neovim" in item.value.get("text", "") for item in found)
        assert lg.delete(("users", "alice"), "pref_editor") is True

        # CrewAI adapter
        crew = HiveCrewAIMemory(client, crew_id="ops-crew")
        saved = crew.save("Incident runbook requires canary rollback before DB failover.", agent="sre")
        assert saved["privacy_tier"] == "local_only"
        hits = crew.search("canary rollback failover", limit=5)
        assert any("canary rollback" in h["context"] for h in hits)
        packed = crew.compile_context("canary rollback", token_budget=256)
        assert packed.tokens_used <= 256
        assert crew.reset() == 1

        # OpenAI Agents SDK adapter + tools
        sess = HiveOpenAIAgentsSession(client, session_id="oa-sess-1")
        await sess.add_items(
            [{"role": "user", "content": "Deployment target region is us-west-2 on Kubernetes."}]
        )
        items = await sess.get_items()
        assert len(items) == 1
        sys_ctx = sess.get_system_context("Kubernetes deployment region", token_budget=256)
        assert sys_ctx.tokens_used <= 256

        tools = build_openai_agent_tools(client, session_id="oa-sess-1")
        tool_map = {t.name: t for t in tools}
        assert set(tool_map) == {
            "hive_recall",
            "hive_remember",
            "hive_context_pack",
            "hive_preflight_check",
        }
        schema = tool_map["hive_recall"].to_openai_tool()
        assert schema["type"] == "function"
        rem_out = tool_map["hive_remember"].handler(
            {"content": "OpenAI tool handler stores local facts cleanly.", "tags": ["oa-tool"]}
        )
        assert rem_out["privacy_tier"] == "local_only"
        rec_out = tool_map["hive_recall"].handler({"query": "OpenAI tool handler", "top_k": 3})
        assert len(rec_out["hits"]) >= 1
        popped = await sess.pop_item()
        assert popped is not None
        await sess.clear_session()
        assert await sess.get_items() == []
