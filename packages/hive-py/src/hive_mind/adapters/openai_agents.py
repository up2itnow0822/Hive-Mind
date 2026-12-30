from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from hive_mind.client import HiveClient
from hive_mind.types import (
    ContextPackResponse,
    PreflightCheckRequest,
    PreflightCheckResponse,
    PrivacyTier,
)


@dataclass(frozen=True)
class HiveToolSpec:
    """OpenAI function-tool schema paired with its local callable handler."""

    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[[dict[str, Any]], dict[str, Any]]

    def to_openai_tool(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


_TOOL_META: list[tuple[str, str, dict[str, Any]]] = [
    (
        "hive_recall",
        "Search HIVE MIND memory with hybrid vector, BM25, and graph PPR recall.",
        {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 50},
                "as_of": {"type": "integer"},
            },
            "required": ["query"],
        },
    ),
    (
        "hive_remember",
        "Persist a local-only memory engram in HIVE MIND.",
        {
            "type": "object",
            "properties": {
                "content": {"type": "string"},
                "kind": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["content"],
        },
    ),
    (
        "hive_context_pack",
        "Compile a token-budgeted prompt combining preflight, core memory, and recalled facts.",
        {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "token_budget": {"type": "integer", "minimum": 64},
                "as_of": {"type": "integer"},
            },
            "required": ["query"],
        },
    ),
    (
        "hive_preflight_check",
        "Verify whether a mutating tool call is safe or duplicates an existing inventory asset.",
        {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string"},
                "arguments": {"type": "object"},
                "user_message": {"type": "string"},
            },
            "required": ["tool_name"],
        },
    ),
]


class HiveOpenAIAgentsSession:
    """OpenAI Agents SDK `Session`-compatible memory session backed by HIVE MIND."""

    def __init__(
        self,
        client: HiveClient,
        session_id: str,
        *,
        privacy_tier: PrivacyTier = "local_only",
        include_peers: bool = False,
    ) -> None:
        self._client = client
        self.session_id = session_id
        self._privacy_tier: PrivacyTier = privacy_tier
        self._include_peers = include_peers
        self._items: list[dict[str, Any]] = []

    async def get_items(self, limit: int | None = None) -> list[dict[str, Any]]:
        if limit is None:
            return list(self._items)
        return list(self._items[-max(0, limit) :])

    async def add_items(self, items: list[dict[str, Any]]) -> None:
        turns = self._extract_turns(items)
        if turns:
            self._client.ingest_conversation(
                session_id=self.session_id,
                turns=turns,
                privacy_tier=self._privacy_tier,
            )

    def _extract_turns(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        turns: list[dict[str, Any]] = []
        for item in items:
            self._items.append(dict(item))
            content = item.get("content", "")
            if isinstance(content, list):
                content = " ".join(
                    str(part.get("text", "")) for part in content if isinstance(part, dict)
                )
            text = str(content).strip()
            if not text:
                continue
            role = str(item.get("role", "user"))
            safe_role = role if role in ("user", "assistant", "system", "tool") else "user"
            turn: dict[str, Any] = {"role": safe_role, "content": text}
            if isinstance(item.get("timestamp"), int):
                turn["timestamp"] = item["timestamp"]
            turns.append(turn)
        return turns

    async def pop_item(self) -> dict[str, Any] | None:
        return self._items.pop() if self._items else None

    async def clear_session(self) -> None:
        self._items.clear()

    def get_system_context(
        self, query: str, *, token_budget: int = 2000, as_of: int | None = None
    ) -> ContextPackResponse:
        return self._client.context_pack(
            query, token_budget=token_budget, session_id=self.session_id, as_of=as_of
        )

    def check_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        user_message: str | None = None,
    ) -> PreflightCheckResponse:
        return self._client.preflight_check(
            PreflightCheckRequest(
                session_id=self.session_id,
                tool_name=tool_name,
                arguments=arguments,
                user_message=user_message,
            )
        )


def _make_tool_handlers(
    client: HiveClient,
    session_id: str,
    privacy_tier: PrivacyTier,
) -> dict[str, Callable[[dict[str, Any]], dict[str, Any]]]:
    return {
        "hive_recall": lambda a: client.turbo_recall(
            str(a["query"]), top_k=int(a.get("top_k", 5)), as_of=a.get("as_of"), include_peers=False
        ).model_dump(),
        "hive_remember": lambda a: client.ingest(
            str(a["content"]),
            kind=a.get("kind", "fact"),
            privacy_tier=privacy_tier,
            tags=list(a.get("tags", [])),
        ).model_dump(),
        "hive_context_pack": lambda a: client.context_pack(
            str(a["query"]),
            token_budget=int(a.get("token_budget", 2000)),
            session_id=session_id,
            as_of=a.get("as_of"),
        ).model_dump(),
        "hive_preflight_check": lambda a: client.preflight_check(
            PreflightCheckRequest(
                session_id=session_id,
                tool_name=str(a["tool_name"]),
                arguments=dict(a.get("arguments", {})),
                user_message=a.get("user_message"),
            )
        ).model_dump(),
    }


def build_openai_agent_tools(
    client: HiveClient,
    *,
    session_id: str = "openai-agent",
    privacy_tier: PrivacyTier = "local_only",
) -> list[HiveToolSpec]:
    """Build standard OpenAI function-calling tools for HIVE MIND memory operations."""
    handlers = _make_tool_handlers(client, session_id, privacy_tier)
    return [
        HiveToolSpec(name=name, description=desc, parameters=params, handler=handlers[name])
        for name, desc, params in _TOOL_META
    ]
