# `hive-mind-py` — Python SDK & Agent Framework Adapters for HIVE MIND

Typed, zero-bloat Python 3.10+ SDK for the HIVE MIND (`hived`) memory daemon, covering Core memory, Cortex (Turbo Recall, Bi-Temporal Graph, Vault Sync, Inbox, Serendipity, Blood FFI status), and Phase 2 SOTA endpoints (Conversation Extraction, Core Memory Blocks, Budget-Aware Context Pack, Preflight Guardrails, PSI/RSI Self-Improve & Undo Archive).

## Installation

```bash
pip install -e packages/hive-py
# With WebSocket streaming support:
pip install -e "packages/hive-py[streaming]"
```

## Security & Privacy Defaults

- **Zero query-string tokens:** Bearer credentials are sent strictly via `Authorization: Bearer <token>` headers (and optional `X-Hive-Tenant-Id`). Passing credentials in URLs raises `ValueError`.
- **Privacy by default:** `privacy_tier="local_only"` and `include_peers=False` are enforced on all ingest and recall methods unless explicitly opted in.

## Quick Start

```python
from hive_mind import HiveClient, AsyncHiveClient

with HiveClient("http://127.0.0.1:7701") as client:
    ing = client.ingest(content="Primary DB migrated to PostgreSQL 16.", kind="fact")
    res = client.turbo_recall("primary database", top_k=5)
    packed = client.context_pack("primary database", token_budget=1024)
    print(packed.tokens_used, packed.compiled_prompt)
```

## Agent Framework Adapters (Zero Mandatory Heavy Installs)

- **LangGraph:** `hive_mind.adapters.HiveLangGraphStore` — drop-in `put`/`get`/`search`/`delete` + async variants + `compile_context` & `check_tool_preflight`.
- **CrewAI:** `hive_mind.adapters.HiveCrewAIMemory` — drop-in `save`/`search`/`reset` + `compile_context` & `preflight_guard`.
- **OpenAI Agents SDK:** `hive_mind.adapters.HiveOpenAIAgentsSession` & `build_openai_agent_tools(client)` — `Session`-compatible history & OpenAI function-calling tools.

## Live Tests

```bash
python3 -B -m pytest packages/hive-py/tests -v
```
