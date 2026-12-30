from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any

from hive_mind.client import HiveClient
from hive_mind.types import (
    ContextPackResponse,
    PreflightCheckRequest,
    PreflightCheckResponse,
    PrivacyTier,
)


@dataclass(frozen=True)
class StoreItem:
    """LangGraph-compatible memory item returned by `HiveLangGraphStore`."""

    namespace: tuple[str, ...]
    key: str
    value: dict[str, Any]
    engram_id: str | None = None
    score: float | None = None
    tags: list[str] = field(default_factory=list)


def _ns_tag(namespace: tuple[str, ...]) -> str:
    return "lg_ns:" + "/".join(namespace)


def _key_tag(namespace: tuple[str, ...], key: str) -> str:
    return f"lg_key:{'/'.join(namespace)}::{key}"


def _encode_value(namespace: tuple[str, ...], key: str, value: dict[str, Any]) -> str:
    summary = value.get("text") or value.get("content") or value.get("summary") or ""
    blob = json.dumps(value, ensure_ascii=False, sort_keys=True)
    header = f"[langgraph:{'/'.join(namespace)}/{key}]"
    return f"{header} {summary}\n__lg_json__:{blob}" if summary else f"{header}\n__lg_json__:{blob}"


def _decode_value(content: str) -> dict[str, Any]:
    marker = "\n__lg_json__:"
    if marker in content:
        _, raw = content.rsplit(marker, 1)
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {"content": content}


class HiveLangGraphStore:
    """Drop-in LangGraph `BaseStore`-compatible adapter backed by HIVE MIND (`hived`).

    Works with zero mandatory `langgraph` dependency. Defaults to `local_only`
    privacy and `include_peers=False`.
    """

    def __init__(
        self,
        client: HiveClient,
        *,
        privacy_tier: PrivacyTier = "local_only",
        include_peers: bool = False,
    ) -> None:
        self._client = client
        self._privacy_tier: PrivacyTier = privacy_tier
        self._include_peers = include_peers
        self._index: dict[tuple[tuple[str, ...], str], tuple[str, dict[str, Any]]] = {}

    def put(self, namespace: tuple[str, ...], key: str, value: dict[str, Any]) -> StoreItem:
        ns = tuple(namespace)
        existing = self._index.get((ns, key))
        if existing is not None:
            self._client.delete_engram(existing[0], hard=False)
        tags = [_ns_tag(ns), _key_tag(ns, key)]
        ing = self._client.ingest(
            content=_encode_value(ns, key, value),
            kind="fact",
            privacy_tier=self._privacy_tier,
            tags=tags,
        )
        self._index[(ns, key)] = (ing.id, dict(value))
        return StoreItem(namespace=ns, key=key, value=dict(value), engram_id=ing.id, tags=tags)

    def get(self, namespace: tuple[str, ...], key: str) -> StoreItem | None:
        ns = tuple(namespace)
        cached = self._index.get((ns, key))
        if cached is not None:
            return StoreItem(namespace=ns, key=key, value=dict(cached[1]), engram_id=cached[0])
        res = self._client.turbo_recall(
            f"{'/'.join(ns)} {key}",
            top_k=5,
            tags=[_key_tag(ns, key)],
            include_peers=self._include_peers,
        )
        if not res.hits:
            return None
        hit = res.hits[0]
        decoded = _decode_value(hit.content)
        self._index[(ns, key)] = (hit.engram_id, decoded)
        return StoreItem(
            namespace=ns,
            key=key,
            value=decoded,
            engram_id=hit.engram_id,
            score=hit.score,
        )

    def search(
        self,
        namespace_prefix: tuple[str, ...],
        *,
        query: str | None = None,
        limit: int = 10,
        as_of: int | None = None,
    ) -> list[StoreItem]:
        ns = tuple(namespace_prefix)
        query_text = query.strip() if query and query.strip() else "/".join(ns) or "memory"
        res = self._client.turbo_recall(
            query_text,
            top_k=limit,
            tags=[_ns_tag(ns)] if ns else None,
            as_of=as_of,
            include_peers=self._include_peers,
        )
        out: list[StoreItem] = []
        for hit in res.hits:
            decoded = _decode_value(hit.content)
            out.append(
                StoreItem(
                    namespace=ns,
                    key=hit.engram_id,
                    value=decoded,
                    engram_id=hit.engram_id,
                    score=hit.score,
                )
            )
        return out

    def delete(self, namespace: tuple[str, ...], key: str) -> bool:
        ns = tuple(namespace)
        cached = self._index.pop((ns, key), None)
        if cached is not None:
            self._client.delete_engram(cached[0], hard=False)
            return True
        found = self.get(ns, key)
        if found and found.engram_id:
            self._index.pop((ns, key), None)
            self._client.delete_engram(found.engram_id, hard=False)
            return True
        return False

    async def aput(self, namespace: tuple[str, ...], key: str, value: dict[str, Any]) -> StoreItem:
        return await asyncio.to_thread(self.put, namespace, key, value)

    async def aget(self, namespace: tuple[str, ...], key: str) -> StoreItem | None:
        return await asyncio.to_thread(self.get, namespace, key)

    async def asearch(
        self,
        namespace_prefix: tuple[str, ...],
        *,
        query: str | None = None,
        limit: int = 10,
        as_of: int | None = None,
    ) -> list[StoreItem]:
        return await asyncio.to_thread(
            self.search, namespace_prefix, query=query, limit=limit, as_of=as_of
        )

    async def adelete(self, namespace: tuple[str, ...], key: str) -> bool:
        return await asyncio.to_thread(self.delete, namespace, key)

    def compile_context(
        self,
        query: str,
        *,
        token_budget: int = 2000,
        session_id: str | None = None,
        as_of: int | None = None,
    ) -> ContextPackResponse:
        return self._client.context_pack(
            query,
            token_budget=token_budget,
            session_id=session_id,
            as_of=as_of,
        )

    def check_tool_preflight(
        self,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        user_message: str | None = None,
    ) -> PreflightCheckResponse:
        return self._client.preflight_check(
            PreflightCheckRequest(
                session_id=session_id,
                tool_name=tool_name,
                arguments=arguments,
                user_message=user_message,
            )
        )
