from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from typing import Any

import httpx
from pydantic import Field

from hive_mind.async_client import AsyncHiveClient
from hive_mind.types import (
    HiveModel,
    TurboRecallHit,
    build_auth_headers,
    validate_base_url,
)


class HiveEvent(HiveModel):
    event_type: str = "event"
    payload: dict[str, Any] = Field(default_factory=dict)
    raw: str = ""


def _to_ws_events_url(base_url: str) -> str:
    clean = validate_base_url(base_url)
    if clean.startswith("https://"):
        ws_base = "wss://" + clean[len("https://") :]
    elif clean.startswith("http://"):
        ws_base = "ws://" + clean[len("http://") :]
    else:
        ws_base = clean
    return f"{ws_base}/v1/events"


def _parse_event_payload(raw_text: str) -> HiveEvent:
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        return HiveEvent(event_type="raw", payload={"text": raw_text}, raw=raw_text)
    if isinstance(parsed, dict):
        ev_type = str(
            parsed.get("type")
            or parsed.get("event")
            or parsed.get("kind")
            or next(iter(parsed.keys()), "event")
        )
        return HiveEvent(event_type=ev_type, payload=parsed, raw=raw_text)
    return HiveEvent(event_type="value", payload={"value": parsed}, raw=raw_text)


def _flush_sse_buffer(event_name: str, data_lines: list[str]) -> HiveEvent | None:
    if not data_lines:
        return None
    parsed = _parse_event_payload("\n".join(data_lines))
    if parsed.event_type == "event":
        parsed.event_type = event_name
    return parsed


def _consume_sse_line(
    line: str,
    event_name: str,
    data_lines: list[str],
) -> tuple[str, HiveEvent | None]:
    if line.startswith("event:"):
        return (line[6:].strip() or "message"), None
    if line.startswith("data:"):
        data_lines.append(line[5:].lstrip())
        return event_name, None
    if line == "":
        emitted = _flush_sse_buffer(event_name, data_lines)
        data_lines.clear()
        return "message", emitted
    return event_name, None


async def stream_events(
    base_url: str = "http://127.0.0.1:7701",
    *,
    api_token: str | None = None,
    tenant_id: str | None = None,
    max_events: int | None = None,
    recv_timeout: float | None = None,
) -> AsyncIterator[HiveEvent]:
    """Stream live events from `hived` `/v1/events` over WebSocket.

    Bearer credentials are passed strictly via HTTP upgrade headers (never query strings).
    """
    import websockets

    token = api_token if api_token is not None else os.environ.get("HIVE_API_TOKEN")
    tenant = tenant_id if tenant_id is not None else os.environ.get("HIVE_TENANT_ID")
    headers = build_auth_headers(token, tenant)
    yielded = 0
    async with websockets.connect(_to_ws_events_url(base_url), additional_headers=headers) as ws:
        while max_events is None or yielded < max_events:
            try:
                coro = ws.recv()
                msg = await (asyncio.wait_for(coro, timeout=recv_timeout) if recv_timeout else coro)
            except asyncio.TimeoutError:
                break
            text = msg.decode("utf-8", errors="replace") if isinstance(msg, bytes) else str(msg)
            yield _parse_event_payload(text)
            yielded += 1


async def stream_sse_events(
    base_url: str,
    path: str = "/v1/events/sse",
    *,
    api_token: str | None = None,
    tenant_id: str | None = None,
    max_events: int | None = None,
) -> AsyncIterator[HiveEvent]:
    """Consume an HTTP Server-Sent Events (SSE) stream using Bearer headers only."""
    clean = validate_base_url(base_url)
    token = api_token if api_token is not None else os.environ.get("HIVE_API_TOKEN")
    tenant = tenant_id if tenant_id is not None else os.environ.get("HIVE_TENANT_ID")
    headers = {**build_auth_headers(token, tenant), "Accept": "text/event-stream"}
    yielded = 0
    event_name = "message"
    data_lines: list[str] = []

    async with httpx.AsyncClient(base_url=clean, headers=headers, timeout=30.0) as client:
        async with client.stream("GET", path) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                event_name, emitted = _consume_sse_line(line, event_name, data_lines)
                if emitted is None:
                    continue
                yield emitted
                yielded += 1
                if max_events is not None and yielded >= max_events:
                    break


async def stream_turbo_recall(
    client: AsyncHiveClient,
    query_text: str,
    *,
    top_k: int = 10,
    as_of: int | None = None,
    include_peers: bool = False,
) -> AsyncIterator[TurboRecallHit]:
    """Yield ranked Turbo Recall hits incrementally for streaming agent pipelines."""
    resp = await client.turbo_recall(
        query_text, top_k=top_k, as_of=as_of, include_peers=include_peers
    )
    for hit in resp.hits:
        yield hit
