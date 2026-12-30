from __future__ import annotations

from typing import Any

from hive_mind.client import HiveClient
from hive_mind.types import (
    ContextPackResponse,
    IngestConversationResponse,
    PreflightCheckRequest,
    PreflightCheckResponse,
    PrivacyTier,
)


class HiveCrewAIMemory:
    """Drop-in CrewAI external/short-term/long-term memory adapter backed by HIVE MIND.

    Compatible with CrewAI's `save`/`search`/`reset` memory protocol without requiring
    `crewai` to be installed. Defaults to `local_only` and `include_peers=False`.
    """

    def __init__(
        self,
        client: HiveClient,
        *,
        crew_id: str = "default-crew",
        privacy_tier: PrivacyTier = "local_only",
        include_peers: bool = False,
    ) -> None:
        self._client = client
        self.crew_id = crew_id
        self._privacy_tier: PrivacyTier = privacy_tier
        self._include_peers = include_peers
        self._saved_ids: list[str] = []

    def save(
        self,
        value: str,
        metadata: dict[str, Any] | None = None,
        agent: str | None = None,
    ) -> dict[str, Any]:
        meta = dict(metadata or {})
        tags = [f"crew:{self.crew_id}"]
        if agent:
            tags.append(f"agent:{agent}")
        for k, v in meta.items():
            if isinstance(v, (str, int, float, bool)):
                tags.append(f"meta:{k}={v}")
        importance = int(meta.get("importance", 6)) if str(meta.get("importance", "")).isdigit() else 6
        importance = max(1, min(10, importance))
        ing = self._client.ingest(
            content=value,
            kind="episodic",
            privacy_tier=self._privacy_tier,
            tags=tags,
            importance=importance,
        )
        self._saved_ids.append(ing.id)
        return {
            "id": ing.id,
            "tier": ing.tier,
            "privacy_tier": ing.privacy_tier,
            "crew_id": self.crew_id,
            "agent": agent,
            "metadata": meta,
        }

    def search(
        self,
        query: str,
        limit: int = 5,
        score_threshold: float = 0.0,
        *,
        as_of: int | None = None,
    ) -> list[dict[str, Any]]:
        res = self._client.turbo_recall(
            query,
            top_k=max(1, limit),
            tags=[f"crew:{self.crew_id}"],
            as_of=as_of,
            include_peers=self._include_peers,
        )
        results: list[dict[str, Any]] = []
        for hit in res.hits:
            if hit.score < score_threshold:
                continue
            results.append(
                {
                    "id": hit.engram_id,
                    "context": hit.content,
                    "score": hit.score,
                    "tier": hit.tier,
                    "kind": hit.kind,
                    "metadata": hit.provenance,
                }
            )
        return results

    def reset(self) -> int:
        deleted = 0
        for eid in list(self._saved_ids):
            self._client.delete_engram(eid, hard=False)
            deleted += 1
        self._saved_ids.clear()
        return deleted

    def ingest_turn(
        self,
        role: str,
        content: str,
        *,
        timestamp: int | None = None,
    ) -> IngestConversationResponse:
        safe_role = role if role in ("user", "assistant", "system", "tool") else "user"
        return self._client.ingest_conversation(
            session_id=self.crew_id,
            turns=[{"role": safe_role, "content": content, "timestamp": timestamp}],
            privacy_tier=self._privacy_tier,
        )

    def compile_context(
        self,
        query: str,
        *,
        token_budget: int = 2000,
        include_preflight: bool = True,
    ) -> ContextPackResponse:
        return self._client.context_pack(
            query,
            token_budget=token_budget,
            session_id=self.crew_id,
            include_preflight=include_preflight,
        )

    def preflight_guard(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        user_message: str | None = None,
    ) -> PreflightCheckResponse:
        return self._client.preflight_check(
            PreflightCheckRequest(
                session_id=self.crew_id,
                tool_name=tool_name,
                arguments=arguments,
                user_message=user_message,
            )
        )
