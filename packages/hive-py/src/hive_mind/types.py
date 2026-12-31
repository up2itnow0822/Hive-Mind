from __future__ import annotations

from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

MemoryKind = Literal[
    "episodic", "semantic", "procedural", "fact", "preference",
    "event", "insight", "task", "relationship",
]
MemoryTier = Literal["archived", "temp", "short", "medium", "long", "perm"]
PrivacyTier = Literal["local_only", "abstract_only", "federated_skill"]
RecallFusionMode = Literal["rrf", "linear"]
ConversationRole = Literal["user", "assistant", "system", "tool"]
ExtractorMode = Literal["deterministic", "ollama", "auto"]
VaultDirection = Literal["export", "import", "bidirectional"]
InboxAction = Literal["approve", "promote", "reject", "dismiss", "snooze", "save"]
EdgeType = Literal[
    "associates", "causes", "refines", "contradicts",
    "co_useful", "derived_from", "shortcut",
]


class HiveModel(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class HiveHttpError(RuntimeError):
    def __init__(self, method: str, path: str, status_code: int, body: str) -> None:
        super().__init__(f"hived {method} {path} failed ({status_code}): {body}")
        self.method = method
        self.path = path
        self.status_code = status_code
        self.body = body


def validate_base_url(base_url: str) -> str:
    parsed = urlsplit(base_url.strip())
    if parsed.scheme not in ("http", "https", "ws", "wss") or not parsed.netloc:
        raise ValueError(f"Invalid hived base URL: {base_url!r}")
    if parsed.query:
        raise ValueError(
            "Query parameters (including credentials) are forbidden in base_url; "
            "pass api_token for Bearer header auth."
        )
    return base_url.strip().rstrip("/")


def build_auth_headers(
    api_token: str | None = None,
    tenant_id: str | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"
    if tenant_id:
        headers["X-Hive-Tenant-Id"] = tenant_id
    return headers


class HealthResponse(HiveModel):
    ok: bool
    service: str
    version: str | None = None

class NodeStatus(HiveModel):
    node_id: str
    public_key_hex: str | None = None
    total_engrams: int = 0
    active_engrams: int = 0
    tier_counts: dict[str, int] = Field(default_factory=dict)
    fl_round: int = 0
    antibody_count: int = 0
    egress_event_count: int | None = None

class IngestRequest(HiveModel):
    content: str = Field(min_length=1)
    abstract_form: str | None = None
    kind: MemoryKind = "fact"
    tier: MemoryTier = "short"
    privacy_tier: PrivacyTier = "local_only"
    tags: list[str] = Field(default_factory=list)
    importance: int = Field(default=5, ge=1, le=10)
    tenant_id: str | None = None
    provenance: dict[str, Any] | None = None

class IngestResponse(HiveModel):
    id: str
    tier: str
    privacy_tier: str
    q_value: float = 0.0
    edge_count: int = 0
    privacy_capped: bool | None = None
    warning: str | None = None

class RecallBid(HiveModel):
    engram_id: str
    origin_node: str
    kind: str
    tier: str
    privacy_tier: str
    content: str
    redacted: bool = False
    bid_score: float = 0.0
    q_value: float = 0.0
    semantic_sim: float = 0.0
    hop_depth: int = 0

class RecallCoalition(HiveModel):
    query_id: str
    winners: list[RecallBid] = Field(default_factory=list)
    contradictions: list[dict[str, Any]] = Field(default_factory=list)
    woken_local_actors: int = 0
    peers_queried: int = 0
    latency_ms: float = 0.0
    index_strategy: str = ""
    federation_blocked_reason: str | None = None

class FeedbackInput(HiveModel):
    query_id: str
    engram_id: str
    origin_node: str
    reward: float
    session_id: str = "default-session"
    co_recalled_ids: list[str] = Field(default_factory=list)

class TurboRecallWeights(HiveModel):
    vector: float | None = None
    bm25: float | None = None
    graph_ppr: float | None = None
    recency: float | None = None
    q_utility: float | None = None

class TurboRecallRequest(HiveModel):
    query_text: str = Field(min_length=1)
    top_k: int | None = Field(default=None, ge=1, le=100)
    session_id: str | None = None
    tags: list[str] | None = None
    as_of: int | None = None
    include_peers: bool = False
    fusion: RecallFusionMode | None = None
    rrf_k: int | None = Field(default=None, ge=1, le=1000)
    ppr_damping: float | None = None
    ppr_iterations: int | None = None
    min_score: float | None = None
    prefer_blood: bool | None = None
    weights: TurboRecallWeights | None = None

class TurboRecallHit(HiveModel):
    engram_id: str
    kind: str
    tier: str
    privacy_tier: str
    content: str
    score: float
    age_damp: float | None = None
    ranks: dict[str, int | None] = Field(default_factory=dict)
    breakdown: dict[str, float] = Field(default_factory=dict)
    contributions: dict[str, float] = Field(default_factory=dict)
    provenance: dict[str, Any] = Field(default_factory=dict)

class TurboRecallResponse(HiveModel):
    query_id: str
    tenant_id: str = "default"
    engine: str
    fusion: str
    rrf_k: int = 60
    as_of: int | None = None
    latency_ms: float = 0.0
    signals: dict[str, Any] = Field(default_factory=dict)
    candidates_evaluated: dict[str, int] = Field(default_factory=dict)
    hits: list[TurboRecallHit] = Field(default_factory=list)

class GraphSnapshotResponse(HiveModel):
    generated_at: str
    tenant_id: str = "default"
    as_of: int | None = None
    total_nodes: int = 0
    total_edges: int = 0
    truncated: bool = False
    engine: str = ""
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)
    clusters: list[dict[str, Any]] = Field(default_factory=list)

class GraphLayoutRequest(HiveModel):
    node_ids: list[str] | None = None
    iterations: int | None = Field(default=None, ge=1, le=500)
    theta: float | None = None
    prefer_blood: bool | None = None
    seed: int | None = None

class GraphLayoutResponse(HiveModel):
    engine: str
    iterations_run: int = 0
    final_alpha: float = 0.0
    elapsed_ms: float = 0.0
    node_count: int = 0
    edge_count: int = 0
    positions: dict[str, dict[str, Any]] = Field(default_factory=dict)
    bounds: dict[str, float] = Field(default_factory=dict)

class VaultSyncRequest(HiveModel):
    vault_path: str = Field(min_length=1)
    direction: VaultDirection = "bidirectional"
    tenant_id: str | None = None
    dry_run: bool | None = None
    emit_canvas: bool | None = None
    emit_bases: bool | None = None
    default_privacy_tier: PrivacyTier = "local_only"

class VaultSyncResponse(HiveModel):
    direction: str
    dry_run: bool = False
    tenant_id: str = "default"
    vault_path: str
    imported_notes: int = 0
    exported_notes: int = 0
    updated_notes: int = 0
    skipped_unchanged: int = 0
    wikilinks_resolved: int = 0
    credentials_redacted: int = 0
    warnings: list[str] = Field(default_factory=list)

class InboxListResponse(HiveModel):
    tenant_id: str = "default"
    total: int = 0
    unread: int = 0
    offset: int = 0
    limit: int = 50
    counts: dict[str, int] = Field(default_factory=dict)
    items: list[dict[str, Any]] = Field(default_factory=list)

class InboxDecideResponse(HiveModel):
    id: str
    action: str
    new_status: str
    affected_engram_ids: list[str] = Field(default_factory=list)
    created_engram_id: str | None = None
    decided_by: str = ""
    decided_at: float = 0.0

class SerendipityResponse(HiveModel):
    generated_at: str
    tenant_id: str = "default"
    engine: str = ""
    enqueued_inbox_ids: list[str] = Field(default_factory=list)
    bridges: list[dict[str, Any]] = Field(default_factory=list)

class BloodStatusResponse(HiveModel):
    enabled: bool
    active_backend: str
    ffi_version: int | None = None
    ffi_calls: int | None = None
    engine: str
    engine_version: str
    protocol: str
    blood_compiler_version: str
    self_test_passed: bool
    fallback_reason: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    stats: dict[str, Any] = Field(default_factory=dict)

class ConversationTurn(HiveModel):
    role: ConversationRole
    content: str = Field(min_length=1)
    timestamp: int | None = None

class IngestConversationRequest(HiveModel):
    session_id: str = Field(min_length=1)
    turns: list[ConversationTurn] = Field(min_length=1)
    tenant_id: str | None = None
    extractor: ExtractorMode = "auto"
    privacy_tier: PrivacyTier = "local_only"
    dry_run: bool = False
    tags: list[str] = Field(default_factory=list)

class IngestConversationResponse(HiveModel):
    session_id: str
    tenant_id: str = "default"
    extractor_used: str = ""
    dry_run: bool = False
    actions: list[dict[str, Any]] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)

class CoreMemoryBlock(HiveModel):
    tenant_id: str = "default"
    block: str
    content: str
    max_chars: int
    version: int
    read_only: bool = False
    updated_by: str = ""
    updated_at: float = 0.0
    content_sha256: str = ""

class CoreMemoryPutRequest(HiveModel):
    content: str
    max_chars: int | None = None
    reason: str | None = None
    expected_version: int | None = None

class CoreMemoryHistoryEntry(HiveModel):
    version: int
    content: str
    content_sha256: str
    updated_by: str
    updated_at: float
    reason: str

class ContextPackRequest(HiveModel):
    query_text: str = Field(min_length=1)
    session_id: str | None = None
    token_budget: int = Field(default=4000, ge=1)
    include_core_blocks: list[str] | None = None
    include_preflight: bool = True
    include_recent_turns: int | None = None
    as_of: int | None = None
    top_k: int | None = Field(default=None, ge=1, le=100)

class ContextPackResponse(HiveModel):
    tenant_id: str = "default"
    token_budget: int
    tokens_used: int
    tokenizer: str = "tiktoken_cl100k_base"
    sections: dict[str, int] = Field(default_factory=dict)
    included_engram_ids: list[str] = Field(default_factory=list)
    omitted_engram_ids: list[str] = Field(default_factory=list)
    compiled_prompt: str

class PreflightRouteRequest(HiveModel):
    session_id: str = Field(min_length=1)
    message: str = Field(min_length=1)
    budget: int | None = Field(default=None, ge=1)

class PreflightRouteResponse(HiveModel):
    session_id: str
    turn_sha256: str
    engine: str = ""
    elapsed_ms: float = 0.0
    picks: list[dict[str, Any]] = Field(default_factory=list)
    rules: list[dict[str, Any]] = Field(default_factory=list)
    block: str = ""

class PreflightCheckRequest(HiveModel):
    session_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    user_message: str | None = None
    prior_calls: list[Any] | None = None
    explicit_go_token: str | None = None
    cost_cap_usd: float | None = None

class PreflightCheckResponse(HiveModel):
    allowed: bool
    fail_closed: bool = True
    rule_id: str | None = None
    reuse_asset: dict[str, Any] | None = None
    message: str = ""

class PreflightRecordRequest(HiveModel):
    session_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    tool_response: Any = Field(default_factory=dict)
    kind: str = Field(min_length=1)
    name: str = Field(min_length=1)
    service: str = Field(min_length=1)
    desc: str = ""
    key_ref: str = ""

class PreflightRecordResponse(HiveModel):
    status: str
    asset: dict[str, Any] | None = None
    inbox_item_id: str | None = None

class PreflightInventoryResponse(HiveModel):
    tenant_id: str = "default"
    assets: list[dict[str, Any]] = Field(default_factory=list)
    rules: list[dict[str, Any]] = Field(default_factory=list)
    total_assets: int = 0
    total_rules: int = 0

class PreflightInventoryPutRequest(HiveModel):
    assets: list[dict[str, Any]] | None = None
    rules: list[dict[str, Any]] | None = None
    yaml: str | None = None
    replace: bool | None = None

class PreflightInventoryPutResponse(HiveModel):
    tenant_id: str = "default"
    upserted_assets: int = 0
    upserted_rules: int = 0
    total_assets: int = 0
    total_rules: int = 0
    assets: list[dict[str, Any]] = Field(default_factory=list)
    rules: list[dict[str, Any]] = Field(default_factory=list)

class SelfImproveStatusResponse(HiveModel):
    ok: bool
    mode: str
    psi_enabled: bool
    rsi_max_level: int
    go_required_gates: list[str] = Field(default_factory=list)
    cycles_total: int = 0
    pending_proposals: int = 0
    reuse_candidates: list[dict[str, Any]] = Field(default_factory=list)
    last_cycle: dict[str, Any] | None = None
    undo_archive_count: int = 0

class SelfImproveCycleRequest(HiveModel):
    run_psi: bool | None = None
    run_rsi: bool | None = None
    rsi_level: int | None = Field(default=None, ge=1, le=3)
    sandbox: bool | None = None
    action_kind: str | None = None
    explicit_go: bool | None = None
    cost_cap_usd: float | None = None
    observed_tasks: list[str] | None = None
    note: str | None = None

class SelfImproveCycleResponse(HiveModel):
    ok: bool
    cycle: dict[str, Any] = Field(default_factory=dict)
    psi_phases: list[dict[str, Any]] = Field(default_factory=list)
    rsi_review: dict[str, Any] = Field(default_factory=dict)
    blocked_reason: str | None = None

class SelfImproveArchiveResponse(HiveModel):
    tenant_id: str = "default"
    count: int = 0
    archives: list[dict[str, Any]] = Field(default_factory=list)

class SelfImproveRestoreResponse(HiveModel):
    ok: bool
    id: str
    target_kind: str
    target_key: str
    restored_at: int
