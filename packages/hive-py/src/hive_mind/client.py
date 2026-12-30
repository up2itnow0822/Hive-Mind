from __future__ import annotations

import os
import uuid
from typing import Any
from urllib.parse import quote

import httpx

from hive_mind import types as t


def _clean_params(params: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in params.items() if v is not None}


def _parse_core_list(raw: Any) -> list[t.CoreMemoryBlock]:
    items = raw if isinstance(raw, list) else raw.get("blocks", [])
    return [t.CoreMemoryBlock.model_validate(item) for item in items]


def _parse_core_history(raw: Any) -> list[t.CoreMemoryHistoryEntry]:
    items = raw if isinstance(raw, list) else raw.get("history", [])
    return [t.CoreMemoryHistoryEntry.model_validate(item) for item in items]


def _build_conversation_req(
    req: t.IngestConversationRequest | None,
    session_id: str | None,
    turns: list[t.ConversationTurn | dict[str, Any]] | None,
    options: dict[str, Any],
) -> t.IngestConversationRequest:
    if req is not None:
        return req
    if not session_id or not turns:
        raise ValueError("Provide either req or both session_id and turns")
    parsed = [
        item if isinstance(item, t.ConversationTurn) else t.ConversationTurn.model_validate(item)
        for item in turns
    ]
    return t.IngestConversationRequest(session_id=session_id, turns=parsed, **options)


class HiveClient:
    """Synchronous typed client for HIVE MIND (`hived`)."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:7701",
        *,
        api_token: str | None = None,
        tenant_id: str | None = None,
        timeout: float = 15.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = t.validate_base_url(base_url)
        token = api_token if api_token is not None else os.environ.get("HIVE_API_TOKEN")
        tenant = tenant_id if tenant_id is not None else os.environ.get("HIVE_TENANT_ID")
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            base_url=self.base_url,
            headers=t.build_auth_headers(token, tenant),
            timeout=timeout,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> HiveClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _req(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        resp = self._client.request(
            method, path, json=json_body, params=_clean_params(params) if params else None
        )
        if resp.status_code >= 400:
            raise t.HiveHttpError(method, path, resp.status_code, resp.text)
        return resp.json()

    # -- Core API --

    def health(self) -> t.HealthResponse:
        return t.HealthResponse.model_validate(self._req("GET", "/health"))

    def status(self) -> t.NodeStatus:
        return t.NodeStatus.model_validate(self._req("GET", "/v1/status"))

    def ingest(
        self,
        content: str | t.IngestRequest,
        *,
        kind: t.MemoryKind = "fact",
        privacy_tier: t.PrivacyTier = "local_only",
        tags: list[str] | None = None,
        **options: Any,
    ) -> t.IngestResponse:
        req = content if isinstance(content, t.IngestRequest) else t.IngestRequest(
            content=content, kind=kind, privacy_tier=privacy_tier, tags=tags or [], **options
        )
        return t.IngestResponse.model_validate(
            self._req("POST", "/v1/ingest", json_body=req.model_dump(exclude_none=True))
        )

    def link(
        self, from_id: str, to_id: str, edge_type: t.EdgeType = "associates", weight: float = 0.8
    ) -> dict[str, Any]:
        body = {"from_id": from_id, "to_id": to_id, "edge_type": edge_type, "weight": weight}
        return self._req("POST", "/v1/link", json_body=body)

    def recall(
        self,
        query_text: str,
        *,
        top_k: int = 8,
        session_id: str = "default-session",
        include_peers: bool = False,
        **options: Any,
    ) -> t.RecallCoalition:
        body = {
            "query_id": str(uuid.uuid4()),
            "query_text": query_text,
            "desired_kind": options.get("desired_kind"),
            "tags": options.get("tags") or [],
            "session_id": session_id,
            "caller_zone": "local",
            "sla": options.get("sla", "standard"),
            "top_k": top_k,
            "include_peers": include_peers,
        }
        return t.RecallCoalition.model_validate(self._req("POST", "/v1/recall", json_body=body))

    def feedback(self, ev: t.FeedbackInput) -> dict[str, Any]:
        return self._req("POST", "/v1/feedback", json_body=ev.model_dump())

    def list_engrams(
        self,
        *,
        q: str | None = None,
        tier: str | None = None,
        limit: int = 50,
        offset: int = 0,
        **filters: Any,
    ) -> dict[str, Any]:
        params = {"q": q, "tier": tier, "limit": limit, "offset": offset, **filters}
        return self._req("GET", "/v1/engrams", params=params)

    def delete_engram(self, engram_id: str, *, hard: bool = False) -> dict[str, Any]:
        params = {"hard": "true"} if hard else None
        return self._req("DELETE", f"/v1/engrams/{quote(engram_id, safe='')}", params=params)

    # -- Cortex API --

    def turbo_recall(
        self,
        query_text: str | t.TurboRecallRequest,
        *,
        top_k: int | None = None,
        as_of: int | None = None,
        include_peers: bool = False,
        **options: Any,
    ) -> t.TurboRecallResponse:
        req = query_text if isinstance(query_text, t.TurboRecallRequest) else t.TurboRecallRequest(
            query_text=query_text, top_k=top_k, as_of=as_of, include_peers=include_peers, **options
        )
        return t.TurboRecallResponse.model_validate(
            self._req("POST", "/v1/recall/turbo", json_body=req.model_dump(exclude_none=True))
        )

    def graph_snapshot(
        self,
        *,
        limit: int | None = None,
        as_of: int | None = None,
        include_layout: bool | None = None,
        **filters: Any,
    ) -> t.GraphSnapshotResponse:
        params = {"limit": limit, "as_of": as_of, "include_layout": include_layout, **filters}
        return t.GraphSnapshotResponse.model_validate(
            self._req("GET", "/v1/graph/snapshot", params=params)
        )

    def graph_layout(self, req: t.GraphLayoutRequest | None = None) -> t.GraphLayoutResponse:
        body = (req or t.GraphLayoutRequest()).model_dump(exclude_none=True)
        return t.GraphLayoutResponse.model_validate(
            self._req("POST", "/v1/graph/layout", json_body=body)
        )

    def vault_sync(self, req: t.VaultSyncRequest) -> t.VaultSyncResponse:
        return t.VaultSyncResponse.model_validate(
            self._req("POST", "/v1/vault/sync", json_body=req.model_dump(exclude_none=True))
        )

    def inbox_list(
        self,
        *,
        category: str | None = None,
        status: str | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> t.InboxListResponse:
        params = {"category": category, "status": status, "offset": offset, "limit": limit}
        return t.InboxListResponse.model_validate(self._req("GET", "/v1/inbox", params=params))

    def inbox_decide(
        self, item_id: str, action: t.InboxAction, *, reason: str | None = None
    ) -> t.InboxDecideResponse:
        body = _clean_params({"action": action, "reason": reason})
        return t.InboxDecideResponse.model_validate(
            self._req("POST", f"/v1/inbox/{quote(item_id, safe='')}/decide", json_body=body)
        )

    def serendipity(
        self, *, mode: str | None = None, limit: int | None = None, min_score: float | None = None
    ) -> t.SerendipityResponse:
        params = {"mode": mode, "limit": limit, "min_score": min_score}
        return t.SerendipityResponse.model_validate(
            self._req("GET", "/v1/serendipity", params=params)
        )

    def discover_serendipity(
        self, *, limit: int = 8, enqueue_to_inbox: bool = False
    ) -> t.SerendipityResponse:
        body = {"limit": limit, "enqueue_to_inbox": enqueue_to_inbox}
        return t.SerendipityResponse.model_validate(
            self._req("POST", "/v1/serendipity", json_body=body)
        )

    def blood_status(self) -> t.BloodStatusResponse:
        return t.BloodStatusResponse.model_validate(self._req("GET", "/v1/blood/status"))

    # -- Phase 2 SOTA API --

    def ingest_conversation(
        self,
        req: t.IngestConversationRequest | None = None,
        *,
        session_id: str | None = None,
        turns: list[t.ConversationTurn | dict[str, Any]] | None = None,
        **options: Any,
    ) -> t.IngestConversationResponse:
        built = _build_conversation_req(req, session_id, turns, options)
        return t.IngestConversationResponse.model_validate(
            self._req("POST", "/v1/ingest/conversation", json_body=built.model_dump(exclude_none=True))
        )

    def core_memory_list(self) -> list[t.CoreMemoryBlock]:
        return _parse_core_list(self._req("GET", "/v1/core-memory"))

    def core_memory_get(self, block: str) -> t.CoreMemoryBlock:
        return t.CoreMemoryBlock.model_validate(
            self._req("GET", f"/v1/core-memory/{quote(block, safe='')}")
        )

    def core_memory_put(
        self,
        block: str,
        content: str,
        *,
        expected_version: int | None = None,
        reason: str | None = None,
        max_chars: int | None = None,
    ) -> t.CoreMemoryBlock:
        req = t.CoreMemoryPutRequest(
            content=content, expected_version=expected_version, max_chars=max_chars, reason=reason
        )
        return t.CoreMemoryBlock.model_validate(
            self._req(
                "PUT",
                f"/v1/core-memory/{quote(block, safe='')}",
                json_body=req.model_dump(exclude_none=True),
            )
        )

    def core_memory_history(self, block: str) -> list[t.CoreMemoryHistoryEntry]:
        return _parse_core_history(
            self._req("GET", f"/v1/core-memory/{quote(block, safe='')}/history")
        )

    def context_pack(
        self,
        query_text: str | t.ContextPackRequest,
        *,
        token_budget: int = 4000,
        session_id: str | None = None,
        as_of: int | None = None,
        **options: Any,
    ) -> t.ContextPackResponse:
        req = query_text if isinstance(query_text, t.ContextPackRequest) else t.ContextPackRequest(
            query_text=query_text,
            token_budget=token_budget,
            session_id=session_id,
            as_of=as_of,
            **options,
        )
        return t.ContextPackResponse.model_validate(
            self._req("POST", "/v1/context/pack", json_body=req.model_dump(exclude_none=True))
        )

    def preflight_route(self, req: t.PreflightRouteRequest) -> t.PreflightRouteResponse:
        return t.PreflightRouteResponse.model_validate(
            self._req("POST", "/v1/preflight/route", json_body=req.model_dump(exclude_none=True))
        )

    def preflight_check(self, req: t.PreflightCheckRequest) -> t.PreflightCheckResponse:
        return t.PreflightCheckResponse.model_validate(
            self._req("POST", "/v1/preflight/check", json_body=req.model_dump(exclude_none=True))
        )

    def preflight_record(self, req: t.PreflightRecordRequest) -> t.PreflightRecordResponse:
        return t.PreflightRecordResponse.model_validate(
            self._req("POST", "/v1/preflight/record", json_body=req.model_dump(exclude_none=True))
        )

    def preflight_inventory_get(self) -> t.PreflightInventoryResponse:
        return t.PreflightInventoryResponse.model_validate(
            self._req("GET", "/v1/preflight/inventory")
        )

    def preflight_inventory_put(
        self, req: t.PreflightInventoryPutRequest
    ) -> t.PreflightInventoryPutResponse:
        return t.PreflightInventoryPutResponse.model_validate(
            self._req("PUT", "/v1/preflight/inventory", json_body=req.model_dump(exclude_none=True))
        )

    def self_improve_status(self) -> t.SelfImproveStatusResponse:
        return t.SelfImproveStatusResponse.model_validate(
            self._req("GET", "/v1/self-improve/status")
        )

    def self_improve_cycle(
        self, req: t.SelfImproveCycleRequest | None = None
    ) -> t.SelfImproveCycleResponse:
        body = (req or t.SelfImproveCycleRequest()).model_dump(exclude_none=True)
        return t.SelfImproveCycleResponse.model_validate(
            self._req("POST", "/v1/self-improve/cycle", json_body=body)
        )

    def self_improve_archive(self) -> t.SelfImproveArchiveResponse:
        return t.SelfImproveArchiveResponse.model_validate(
            self._req("GET", "/v1/self-improve/archive")
        )

    def self_improve_restore(self, archive_id: str) -> t.SelfImproveRestoreResponse:
        return t.SelfImproveRestoreResponse.model_validate(
            self._req("POST", f"/v1/self-improve/restore/{quote(archive_id, safe='')}")
        )
