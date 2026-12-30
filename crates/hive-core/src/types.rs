use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const FEATURE_DIM: usize = 12;
pub const DEFAULT_EMBED_DIM: usize = 64;

#[derive(Debug, Error)]
pub enum HiveError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("engram not found: {0}")]
    NotFound(String),
    #[error("security rejection: {0}")]
    Security(String),
    #[error("invalid transition: {0}")]
    InvalidTransition(String),
    #[error("federation error: {0}")]
    Federation(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for HiveError {
    fn from(err: rusqlite::Error) -> Self {
        HiveError::Storage(err.to_string())
    }
}

pub type HiveResult<T> = Result<T, HiveError>;

/// Superset of CoALA cognitive tiers and the `memory-system` skill's 6 entry types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    Episodic,
    Semantic,
    Procedural,
    Fact,
    Preference,
    Event,
    Insight,
    Task,
    Relationship,
}

impl MemoryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Episodic => "episodic",
            Self::Semantic => "semantic",
            Self::Procedural => "procedural",
            Self::Fact => "fact",
            Self::Preference => "preference",
            Self::Event => "event",
            Self::Insight => "insight",
            Self::Task => "task",
            Self::Relationship => "relationship",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "episodic" => Self::Episodic,
            "semantic" => Self::Semantic,
            "procedural" => Self::Procedural,
            "fact" => Self::Fact,
            "preference" => Self::Preference,
            "event" => Self::Event,
            "insight" => Self::Insight,
            "task" => Self::Task,
            "relationship" => Self::Relationship,
            _ => Self::Fact,
        }
    }
}

/// Self-evolving lifecycle memory tiers with explicit hard-switch anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryTier {
    Archived,
    Temp,
    Short,
    Medium,
    Long,
    Perm,
}

impl MemoryTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Archived => "archived",
            Self::Temp => "temp",
            Self::Short => "short",
            Self::Medium => "medium",
            Self::Long => "long",
            Self::Perm => "perm",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "archived" => Self::Archived,
            "temp" => Self::Temp,
            "short" => Self::Short,
            "medium" => Self::Medium,
            "long" => Self::Long,
            "perm" | "permanent" => Self::Perm,
            _ => Self::Short,
        }
    }
}

/// Strict per-engram privacy boundary controlling federated recall export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyTier {
    /// Never leaves the owning node under any circumstances.
    LocalOnly,
    /// Only its PrivacySentry-scrubbed abstract form may leave on cross-node queries.
    AbstractOnly,
    /// Generalized procedural knowledge eligible for Track-B quorum skill sharing.
    FederatedSkill,
}

impl PrivacyTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::AbstractOnly => "abstract_only",
            Self::FederatedSkill => "federated_skill",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "abstract_only" => Self::AbstractOnly,
            "federated_skill" => Self::FederatedSkill,
            _ => Self::LocalOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeType {
    Associates,
    Causes,
    Refines,
    Contradicts,
    CoUseful,
    DerivedFrom,
    Shortcut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngramEdge {
    pub target_id: String,
    pub edge_type: EdgeType,
    pub weight: f32,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_to: Option<i64>,
    #[serde(default)]
    pub recorded_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidated_at: Option<i64>,
}

impl EngramEdge {
    pub fn effective_recorded_at(&self) -> i64 {
        if self.recorded_at > 0 { self.recorded_at } else { self.updated_at }
    }

    pub fn is_valid_at(&self, as_of: Option<i64>, now: i64) -> bool {
        if let Some(t) = as_of {
            let started = self.effective_recorded_at() <= t
                || self.valid_from.is_some_and(|vf| vf <= t);
            started
                && self.invalidated_at.is_none_or(|inv| t < inv)
                && self.valid_from.is_none_or(|vf| t >= vf)
                && self.valid_to.is_none_or(|vt| t < vt)
        } else {
            self.invalidated_at.is_none() && self.valid_to.is_none_or(|vt| now < vt)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlaBudget {
    Reflex,
    Standard,
    Deep,
    CustomMs(u64),
}

impl SlaBudget {
    pub fn target_ms(&self) -> u64 {
        match self {
            Self::Reflex => 10,
            Self::Standard => 50,
            Self::Deep => 250,
            Self::CustomMs(ms) => (*ms).max(1),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustZone {
    Local,
    TrustedPeer(String),
    External(String),
}

impl TrustZone {
    pub fn is_local(&self) -> bool {
        matches!(self, Self::Local)
    }

    pub fn peer_id(&self) -> Option<&str> {
        match self {
            Self::Local => None,
            Self::TrustedPeer(p) | Self::External(p) => Some(p.as_str()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TlpMarking {
    TlpClear,
    TlpGreen,
    TlpAmber,
    TlpRed,
}

impl TlpMarking {
    pub fn stix_label(&self) -> &'static str {
        match self {
            Self::TlpClear => "TLP:CLEAR",
            Self::TlpGreen => "TLP:GREEN",
            Self::TlpAmber => "TLP:AMBER",
            Self::TlpRed => "TLP:RED",
        }
    }
}

fn default_session_id() -> String {
    "default-session".to_string()
}

fn default_caller_zone() -> TrustZone {
    TrustZone::Local
}

fn default_sla() -> SlaBudget {
    SlaBudget::Standard
}

fn default_top_k() -> usize {
    8
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationMode {
    /// Zero outbound peer recall, gossip, or FL traffic (strictly sovereign local operation).
    LocalOnly,
    /// Outbound peer recall permitted ONLY when the caller explicitly sets `include_peers: true`.
    ExplicitOptIn,
    /// Full peer mesh enabled for opted-in peer recall, FL rounds, and background gossip with pinned peers.
    MeshEnabled,
}

impl FederationMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::ExplicitOptIn => "explicit_opt_in",
            Self::MeshEnabled => "mesh_enabled",
        }
    }

    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local-only" | "local_only" | "local" => Some(Self::LocalOnly),
            "explicit-opt-in" | "explicit_opt_in" | "opt-in" | "opt_in" => {
                Some(Self::ExplicitOptIn)
            }
            "mesh" | "mesh-enabled" | "mesh_enabled" => Some(Self::MeshEnabled),
            _ => None,
        }
    }
}

/// Operator-controlled federation consent policy governing every outbound network boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationPolicy {
    pub mode: FederationMode,
    pub allow_peer_recall: bool,
    pub allow_fl_updates: bool,
    pub allow_gossip: bool,
    /// Explicitly gates outbound `GET <peer>/v1/federation/manifest` during peer registration.
    #[serde(default)]
    pub allow_peer_discovery: bool,
    /// When true (default), tags, desired_kind, and session_id are stripped before any outbound peer query.
    #[serde(default = "default_strip_metadata")]
    pub strip_query_metadata: bool,
    pub updated_at: i64,
    pub updated_by: String,
}

fn default_strip_metadata() -> bool {
    true
}

impl FederationPolicy {
    pub fn local_only() -> Self {
        Self {
            mode: FederationMode::LocalOnly,
            allow_peer_recall: false,
            allow_fl_updates: false,
            allow_gossip: false,
            allow_peer_discovery: false,
            strip_query_metadata: true,
            updated_at: now_unix_secs(),
            updated_by: "default".to_string(),
        }
    }

    /// Explicitly opts into per-query peer recall ONLY (`allow_fl_updates=false`, `allow_gossip=false`).
    pub fn explicit_opt_in() -> Self {
        Self {
            mode: FederationMode::ExplicitOptIn,
            allow_peer_recall: true,
            allow_fl_updates: false,
            allow_gossip: false,
            allow_peer_discovery: true,
            strip_query_metadata: true,
            updated_at: now_unix_secs(),
            updated_by: "operator".to_string(),
        }
    }

    pub fn mesh_enabled() -> Self {
        Self {
            mode: FederationMode::MeshEnabled,
            allow_peer_recall: true,
            allow_fl_updates: true,
            allow_gossip: true,
            allow_peer_discovery: true,
            strip_query_metadata: true,
            updated_at: now_unix_secs(),
            updated_by: "operator".to_string(),
        }
    }

    pub fn for_mode(mode: FederationMode, updated_by: impl Into<String>) -> Self {
        let mut pol = match mode {
            FederationMode::LocalOnly => Self::local_only(),
            FederationMode::ExplicitOptIn => Self::explicit_opt_in(),
            FederationMode::MeshEnabled => Self::mesh_enabled(),
        };
        pol.updated_by = updated_by.into();
        pol.updated_at = now_unix_secs();
        pol
    }
}

impl Default for FederationPolicy {
    fn default() -> Self {
        Self::local_only()
    }
}

fn default_outcome() -> String {
    "sent".to_string()
}

/// Monotonic lifetime counters across all outbound egress events (never shrinks on ring/table pruning).
/// `total_bytes_sent` tracks authorized pre-send payload bytes; `confirmed_bytes_sent` tracks bytes
/// confirmed delivered with HTTP 2xx status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressLifetimeStats {
    pub total_events: u64,
    pub allowed_events: u64,
    pub blocked_events: u64,
    pub total_bytes_sent: u64,
    #[serde(default)]
    pub confirmed_bytes_sent: u64,
}

/// Operator-visible record of every allowed or blocked outbound payload crossing the node boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressAuditEntry {
    pub id: String,
    pub timestamp: i64,
    pub direction: String,
    pub kind: String,
    pub target_peer: String,
    pub endpoint: String,
    pub bytes_sent: usize,
    pub fields_sent: Vec<String>,
    pub payload_preview: String,
    pub metadata_stripped: bool,
    pub allowed: bool,
    /// Lifecycle outcome: `pending` (pre-send intent) -> `sent` | `blocked` | `http_error` | `network_error`.
    #[serde(default = "default_outcome")]
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Tenant scope that triggered this outbound egress event (`None` for node-global background gossip/FL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryPacket {
    #[serde(default)]
    pub query_id: String,
    pub query_text: String,
    #[serde(default)]
    pub desired_kind: Option<MemoryKind>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "default_session_id")]
    pub session_id: String,
    #[serde(default = "default_caller_zone")]
    pub caller_zone: TrustZone,
    #[serde(default = "default_sla")]
    pub sla: SlaBudget,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    /// Strictly local-only by default; callers must explicitly opt into peer recall.
    #[serde(default)]
    pub include_peers: bool,
    /// Optional multi-tenant workspace isolation scope (`None` = unfiltered in single-tenant mode) (v2.0.0 E2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

impl QueryPacket {
    pub fn local(query_text: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            query_id: uuid::Uuid::new_v4().to_string(),
            query_text: query_text.into(),
            desired_kind: None,
            tags: Vec::new(),
            session_id: session_id.into(),
            caller_zone: TrustZone::Local,
            sla: SlaBudget::Standard,
            top_k: 8,
            include_peers: false,
            tenant_id: None,
        }
    }
}

/// Signed recall bid returned by an individual awake micro-actor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecallBid {
    pub engram_id: String,
    pub origin_node: String,
    pub kind: MemoryKind,
    pub tier: MemoryTier,
    pub privacy_tier: PrivacyTier,
    pub content: String,
    pub redacted: bool,
    pub bid_score: f32,
    pub q_value: f32,
    pub semantic_sim: f32,
    pub hop_depth: u8,
    pub provenance_sig: String,
    pub corroboration_count: u32,
    pub untrusted_envelope: bool,
    pub features: [f32; FEATURE_DIM],
    /// Structured source citation & provenance metadata (origin record, NOT truth proof).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<MemoryProvenance>,
    /// Named per-feature contribution breakdown explaining why this memory won or was penalized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_breakdown: Option<ScoreBreakdown>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContradictionAlert {
    pub winning_engram_id: String,
    pub conflicting_engram_id: String,
    pub winning_origin: String,
    pub conflicting_origin: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecallCoalition {
    pub query_id: String,
    pub winners: Vec<RecallBid>,
    pub contradictions: Vec<ContradictionAlert>,
    pub woken_local_actors: usize,
    pub peers_queried: usize,
    pub latency_ms: f64,
    pub index_strategy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federation_blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackEvent {
    #[serde(default)]
    pub query_id: String,
    pub engram_id: String,
    #[serde(default)]
    pub origin_node: String,
    /// Task outcome reward in [-1.0, 1.0].
    pub reward: f32,
    #[serde(default = "default_session_id")]
    pub session_id: String,
    #[serde(default)]
    pub co_recalled_ids: Vec<String>,
    #[serde(default)]
    pub features: Option<[f32; FEATURE_DIM]>,
    #[serde(default)]
    pub bid_score: Option<f32>,
}

/// Differential-privacy protected policy delta (< 2 KB) exchanged during FL rounds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyUpdatePacket {
    pub node_id: String,
    pub round: u64,
    pub sample_count: u64,
    pub delta_theta: [f32; FEATURE_DIM],
    pub dp_epsilon: f32,
    pub signature: String,
}

/// Coarse, DP-noised topic summary published for federated routing (never raw per-memory embeddings).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoarseRoutingManifest {
    pub node_id: String,
    #[serde(default)]
    pub public_key_hex: String,
    pub endpoint: Option<String>,
    pub dp_centroids: Vec<Vec<f32>>,
    pub topic_tags: Vec<String>,
    pub active_shareable_count: usize,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForageCandidate {
    pub claim: String,
    pub source_url: String,
    pub source_domain: String,
    pub quote_hash: String,
    pub tags: Vec<String>,
    pub kind: MemoryKind,
    pub yield_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForageAdmissionItem {
    pub claim: String,
    pub source_domain: String,
    pub admitted: bool,
    pub engram_id: Option<String>,
    pub assigned_tier: Option<MemoryTier>,
    pub corroborating_domains: usize,
    pub rejection_reason: Option<String>,
    pub antibody_logged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForageAdmissionReport {
    pub submitted: usize,
    pub admitted: usize,
    pub quarantined_injections: usize,
    pub deduplicated: usize,
    pub items: Vec<ForageAdmissionItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum HiveEvent {
    EngramIngested {
        engram_id: String,
        tier: MemoryTier,
        kind: MemoryKind,
    },
    TierTransition {
        engram_id: String,
        from: MemoryTier,
        to: MemoryTier,
        hard_switch: bool,
        reason: String,
    },
    Reconfigured {
        index_strategy: String,
        k_wake: usize,
        max_hops: u8,
        rolled_back: bool,
        reason: String,
    },
    ThreatQuarantined {
        source: String,
        antibody_id: String,
        reason: String,
    },
    FlRoundCompleted {
        round: u64,
        participants: usize,
        rejected_outliers: usize,
    },
    VaccineApplied {
        vaccine_id: String,
        rules_added: usize,
    },
    FederationConsentChanged {
        mode: FederationMode,
        allow_peer_recall: bool,
        allow_fl_updates: bool,
        allow_gossip: bool,
        strip_query_metadata: bool,
    },
    EgressRecorded {
        kind: String,
        target_peer: String,
        bytes_sent: usize,
        allowed: bool,
    },
    VaultSynced {
        direction: String,
        imported: usize,
        exported: usize,
    },
    InboxItemCreated {
        item_id: String,
        category: String,
    },
    InboxItemDecided {
        item_id: String,
        action: String,
        new_status: String,
    },
    SerendipityDiscovered {
        bridge_count: usize,
    },
    GraphLayoutComputed {
        engine: String,
        node_count: usize,
        elapsed_ms: f64,
    },
}

pub fn now_unix_secs() -> i64 {
    Utc::now().timestamp()
}

// ============================================================================
// v1.2.0 Commercial Release Types (P1.1 – P1.5)
// ============================================================================

/// Origin category of a memory's primary source (manual/unknown explicitly labeled).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    Manual,
    File,
    Url,
    Conversation,
    ToolOutput,
    Migration,
    Derived,
    FederatedPeer,
    Unknown,
}

impl Default for SourceType {
    fn default() -> Self {
        Self::Unknown
    }
}

impl SourceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::File => "file",
            Self::Url => "url",
            Self::Conversation => "conversation",
            Self::ToolOutput => "tool_output",
            Self::Migration => "migration",
            Self::Derived => "derived",
            Self::FederatedPeer => "federated_peer",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "manual" => Self::Manual,
            "file" => Self::File,
            "url" => Self::Url,
            "conversation" => Self::Conversation,
            "tool_output" => Self::ToolOutput,
            "migration" => Self::Migration,
            "derived" => Self::Derived,
            "federated_peer" => Self::FederatedPeer,
            _ => Self::Unknown,
        }
    }
}

pub const CANONICAL_VERIFICATION_STATUS: &str = "recorded_origin_unverified_truth";
pub const REVOKED_VERIFICATION_STATUS: &str = "revoked";

fn default_verification_status() -> String {
    CANONICAL_VERIFICATION_STATUS.to_string()
}

fn default_author_agent() -> String {
    "unknown".to_string()
}

/// Structured citation & provenance record attached to every memory (P1.3).
/// Explicitly distinguishes recorded source/signature integrity from factual truth verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryProvenance {
    pub source_id: String,
    #[serde(default)]
    pub source_type: SourceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_uri: Option<String>,
    pub content_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub acquired_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default = "default_author_agent")]
    pub author_agent: String,
    #[serde(default)]
    pub derived_from_ids: Vec<String>,
    #[serde(default)]
    pub is_inferred: bool,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    /// Always explicitly states canonical recorded-origin semantics (`recorded_origin_unverified_truth`)
    /// or `revoked` when revoked — never stronger unverified factual-truth claims.
    #[serde(default = "default_verification_status")]
    pub verification_status: String,
}

impl MemoryProvenance {
    /// Returns true only when `verification_status` matches the canonical trust boundary.
    pub fn has_canonical_verification_status(&self) -> bool {
        if self.revoked {
            self.verification_status == REVOKED_VERIFICATION_STATUS
        } else {
            self.verification_status == CANONICAL_VERIFICATION_STATUS
        }
    }

    /// Forces `verification_status` to the canonical trust-boundary value so neither
    /// external adapters nor imported metadata can confer stronger factual-truth claims.
    pub fn enforce_canonical_verification_status(&mut self) {
        self.verification_status = if self.revoked {
            REVOKED_VERIFICATION_STATUS.to_string()
        } else {
            CANONICAL_VERIFICATION_STATUS.to_string()
        };
    }
}

impl Default for MemoryProvenance {
    fn default() -> Self {
        Self {
            source_id: "unknown".to_string(),
            source_type: SourceType::Unknown,
            source_uri: None,
            content_digest: String::new(),
            revision: None,
            acquired_at: 0,
            location: None,
            author_agent: "unknown".to_string(),
            derived_from_ids: Vec::new(),
            is_inferred: false,
            revoked: false,
            revoked_at: None,
            revoked_reason: None,
            verification_status: default_verification_status(),
        }
    }
}

/// Optional provenance metadata supplied at ingest time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProvenanceInput {
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub source_type: Option<SourceType>,
    #[serde(default)]
    pub source_uri: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub author_agent: Option<String>,
    #[serde(default)]
    pub derived_from_ids: Vec<String>,
    #[serde(default)]
    pub is_inferred: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceChainNode {
    pub engram_id: String,
    pub depth: usize,
    pub kind: MemoryKind,
    pub tier: MemoryTier,
    pub content_preview: String,
    pub provenance: MemoryProvenance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRevocationRecord {
    pub source_id: String,
    pub revoked_at: i64,
    pub reason: String,
    pub actor: String,
    pub affected_engram_ids: Vec<String>,
    pub derived_engram_ids: Vec<String>,
    #[serde(default = "crate::enterprise_types::default_tenant_id")]
    pub tenant_id: String,
}

/// Single named feature term in a recall score explanation (P1.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureContribution {
    pub name: String,
    pub raw_value: f32,
    pub weight: f32,
    pub contribution: f32,
}

/// Transparent breakdown of why a micro-actor achieved its bid score (P1.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    pub contributions: Vec<FeatureContribution>,
    pub raw_logit: f32,
    pub final_bid_score: f32,
    pub relevance_gate: f32,
    pub explanation: String,
    /// Explicitly distinguishes `"actual_query"` (live recall) from `"hypothetical_self_match"` (inspection).
    #[serde(default)]
    pub score_context: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReinforcementRecord {
    pub timestamp: i64,
    pub reward: f32,
    pub q_before: f32,
    pub q_after: f32,
    pub session_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TierHistoryEntry {
    pub timestamp: i64,
    pub from_tier: MemoryTier,
    pub to_tier: MemoryTier,
    pub reason: String,
    pub actor: String,
    pub hard_switch: bool,
}

/// Durable operator audit record for every memory correction, pin, quarantine, forget, delete, restore, or revocation (P1.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMutationAudit {
    pub id: String,
    pub timestamp: i64,
    pub engram_id: String,
    pub action: String,
    pub actor: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_summary: Option<String>,
}

/// Server-side query parameters for 100k+ memory inspection (P1.1).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngramQueryFilter {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub privacy: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub quarantined: Option<bool>,
    #[serde(default)]
    pub include_archived: bool,
    #[serde(default)]
    pub include_deleted: bool,
    #[serde(default)]
    pub sort_by: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngramSummary {
    pub id: String,
    pub node_id: String,
    #[serde(default = "crate::enterprise_types::default_tenant_id")]
    pub tenant_id: String,
    pub kind: MemoryKind,
    pub tier: MemoryTier,
    pub tier_locked: bool,
    pub privacy_tier: PrivacyTier,
    pub content: String,
    pub tags: Vec<String>,
    pub importance: u8,
    pub q_value: f32,
    pub access_count: u32,
    pub corroboration_count: u32,
    pub quarantined: bool,
    pub is_active: bool,
    pub deleted_at: Option<i64>,
    pub superseded_by: Option<String>,
    pub created_at: i64,
    pub last_activated_at: i64,
    pub provenance: MemoryProvenance,
    pub edge_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngramListPage {
    pub total_matching: usize,
    pub total_in_store: usize,
    pub limit: usize,
    pub offset: usize,
    pub has_more: bool,
    pub query_ms: f64,
    pub items: Vec<EngramSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngramDependencyRef {
    pub direction: String,
    pub engram_id: String,
    pub edge_type: EdgeType,
    pub weight: f32,
    pub content_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngramInspectionDetail {
    pub summary: EngramSummary,
    pub abstract_form: Option<String>,
    pub provenance_sig: String,
    pub provenance_trust: f32,
    pub source_peer: Option<String>,
    pub last_tier_change_at: i64,
    pub distinct_sessions: Vec<String>,
    pub score_breakdown: ScoreBreakdown,
    pub provenance_chain: Vec<ProvenanceChainNode>,
    pub reinforcement_history: Vec<ReinforcementRecord>,
    pub tier_history: Vec<TierHistoryEntry>,
    pub dependencies: Vec<EngramDependencyRef>,
    pub contradictions: Vec<ContradictionResolution>,
    pub recent_mutations: Vec<MemoryMutationAudit>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngramCorrectionRequest {
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub importance: Option<u8>,
    #[serde(default)]
    pub kind: Option<MemoryKind>,
    #[serde(default)]
    pub privacy_tier: Option<PrivacyTier>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

// --- P1.2 Contradiction Resolution Types ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    DirectContradiction,
    TemporalSupersession,
    UncertainHypothesis,
    NoConflict,
}

impl ConflictKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DirectContradiction => "direct_contradiction",
            Self::TemporalSupersession => "temporal_supersession",
            Self::UncertainHypothesis => "uncertain_hypothesis",
            Self::NoConflict => "no_conflict",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContradictionStatus {
    Open,
    Superseded,
    Merged,
    RetainedBoth,
    Deferred,
}

impl ContradictionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Superseded => "superseded",
            Self::Merged => "merged",
            Self::RetainedBoth => "retained_both",
            Self::Deferred => "deferred",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContradictionResolutionAction {
    Supersede,
    Merge,
    RetainBoth,
    Defer,
    Reverse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContradictionDecisionHistoryEntry {
    pub timestamp: i64,
    pub action: ContradictionResolutionAction,
    pub actor: String,
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_engram_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_engram_id: Option<String>,
}

/// Durable contradiction record preserving both competing assertions side-by-side (P1.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContradictionResolution {
    pub id: String,
    pub engram_a_id: String,
    pub engram_b_id: String,
    pub conflict_kind: ConflictKind,
    pub reason: String,
    pub status: ContradictionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_engram_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_engram_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
    pub detected_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<i64>,
    #[serde(default)]
    pub history: Vec<ContradictionDecisionHistoryEntry>,
    #[serde(default = "crate::enterprise_types::default_tenant_id")]
    pub tenant_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContradictionSideBySide {
    pub resolution: ContradictionResolution,
    pub engram_a: Option<EngramSummary>,
    pub engram_b: Option<EngramSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_engram: Option<EngramSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveContradictionRequest {
    pub action: ContradictionResolutionAction,
    #[serde(default)]
    pub winning_engram_id: Option<String>,
    #[serde(default)]
    pub merged_content: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

// --- P1.4 Token & Cost Savings ROI Types ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoiPricingAssumptions {
    pub effective_date: String,
    pub model_name: String,
    pub input_usd_per_1m_tokens: f64,
    pub cached_input_usd_per_1m_tokens: f64,
    pub output_usd_per_1m_tokens: f64,
    pub embedding_usd_per_1m_tokens: f64,
    pub hive_infra_usd_per_1k_ops: f64,
}

impl Default for RoiPricingAssumptions {
    fn default() -> Self {
        Self {
            effective_date: "2026-12-13".to_string(),
            model_name: "matched-frontier-coding-agent".to_string(),
            input_usd_per_1m_tokens: 3.00,
            cached_input_usd_per_1m_tokens: 0.30,
            output_usd_per_1m_tokens: 15.00,
            embedding_usd_per_1m_tokens: 0.02,
            hive_infra_usd_per_1k_ops: 0.05,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageTelemetryRecord {
    pub id: String,
    pub timestamp: i64,
    pub workflow: String,
    pub task_id: String,
    pub arm: String, // "no_memory" | "flat_rag" | "hive_mind"
    pub input_tokens: u64,
    pub cached_input_tokens: u64,
    pub output_tokens: u64,
    pub embedding_tokens: u64,
    pub hive_ops: u64,
    pub retries: u32,
    pub latency_ms: f64,
    pub task_succeeded: bool,
    pub llm_cost_usd: f64,
    pub hive_operating_cost_usd: f64,
    pub total_cost_usd: f64,
    #[serde(default = "crate::enterprise_types::default_tenant_id")]
    pub tenant_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoiArmAggregate {
    pub arm: String,
    pub tasks_evaluated: usize,
    pub tasks_succeeded: usize,
    pub success_rate: f64,
    pub total_input_tokens: u64,
    pub total_cached_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_embedding_tokens: u64,
    pub total_retries: u64,
    pub mean_latency_ms: f64,
    pub llm_cost_usd: f64,
    pub hive_operating_cost_usd: f64,
    pub total_cost_usd: f64,
    pub cost_per_successful_task_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoiWorkflowComparison {
    pub workflow: String,
    pub no_memory: RoiArmAggregate,
    pub flat_rag: RoiArmAggregate,
    pub hive_mind: RoiArmAggregate,
    pub gross_savings_vs_no_memory_usd: f64,
    pub net_savings_vs_no_memory_usd: f64,
    pub net_cost_reduction_vs_no_memory_pct: f64,
    pub net_cost_reduction_vs_flat_rag_pct: f64,
    pub quality_delta_vs_no_memory_pp: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoiSummaryReport {
    pub pricing: RoiPricingAssumptions,
    pub workflows: Vec<RoiWorkflowComparison>,
    pub overall_no_memory: RoiArmAggregate,
    pub overall_flat_rag: RoiArmAggregate,
    pub overall_hive_mind: RoiArmAggregate,
    pub overall_gross_savings_usd: f64,
    pub overall_net_savings_usd: f64,
    pub overall_net_cost_reduction_pct: f64,
    pub overall_net_cost_reduction_vs_flat_rag_pct: f64,
    pub overall_quality_delta_pp: f64,
    pub total_telemetry_records: usize,
}

// --- P1.5 Cross-Agent Migration Types (`hive-portable-v1`) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationFormat {
    HivePortableV1,
    ClaudeCode,
    CursorRules,
    Mem0Jsonl,
}

impl MigrationFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HivePortableV1 => "hive_portable_v1",
            Self::ClaudeCode => "claude_code",
            Self::CursorRules => "cursor_rules",
            Self::Mem0Jsonl => "mem0_jsonl",
        }
    }

    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hive-portable-v1" | "hive_portable_v1" | "portable" => Some(Self::HivePortableV1),
            "claude-code" | "claude_code" | "claude" => Some(Self::ClaudeCode),
            "cursor" | "cursor-rules" | "cursor_rules" => Some(Self::CursorRules),
            "mem0" | "mem0-jsonl" | "mem0_jsonl" => Some(Self::Mem0Jsonl),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableEngramV1 {
    pub id: String,
    pub kind: MemoryKind,
    pub tier: MemoryTier,
    pub tier_locked: bool,
    pub privacy_tier: PrivacyTier,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abstract_form: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub importance: u8,
    pub q_value: f32,
    pub access_count: u32,
    pub corroboration_count: u32,
    pub quarantined: bool,
    pub is_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    pub created_at: i64,
    pub last_activated_at: i64,
    pub last_tier_change_at: i64,
    pub provenance: MemoryProvenance,
    #[serde(default)]
    pub edges: Vec<EngramEdge>,
    #[serde(default)]
    pub reinforcement_history: Vec<ReinforcementRecord>,
    #[serde(default)]
    pub tier_history: Vec<TierHistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableBundleV1 {
    pub schema_version: String, // "hive-portable-v1"
    pub exported_at: i64,
    pub source_ecosystem: String,
    pub source_node_id: String,
    pub record_count: usize,
    pub bundle_sha256: String,
    /// Explicitly asserts ZERO credentials or private keys are included.
    pub credentials_excluded: bool,
    pub engrams: Vec<PortableEngramV1>,
    #[serde(default)]
    pub contradictions: Vec<ContradictionResolution>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationLossyMapping {
    pub source_ref: String,
    pub field: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationJobRecord {
    pub job_id: String,
    pub format: MigrationFormat,
    pub direction: String, // "import" | "export"
    pub status: String,    // "dry_run" | "in_progress" | "completed" | "rolled_back" | "failed"
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub payload_sha256: String,
    pub total_records: usize,
    pub processed_records: usize,
    pub imported_count: usize,
    pub skipped_duplicates: usize,
    pub rejected_secrets_or_revoked: usize,
    pub contradiction_count: usize,
    pub imported_engram_ids: Vec<String>,
    pub imported_contradiction_ids: Vec<String>,
    pub id_mappings: std::collections::HashMap<String, String>,
    pub lossy_mappings: Vec<MigrationLossyMapping>,
    pub privacy_widening_blocked: usize,
    #[serde(default = "crate::enterprise_types::default_tenant_id")]
    pub tenant_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationImportRequest {
    pub format: MigrationFormat,
    pub payload: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub max_privacy_tier: Option<PrivacyTier>,
    #[serde(default)]
    pub resume_job_id: Option<String>,
    #[serde(default)]
    pub resume_offset: Option<usize>,
    #[serde(default)]
    pub max_items_per_batch: Option<usize>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationExportResponse {
    pub format: MigrationFormat,
    pub exported_count: usize,
    pub excluded_revoked_or_deleted: usize,
    pub credentials_excluded: bool,
    pub payload: String,
    pub payload_sha256: String,
    pub lossy_mappings: Vec<MigrationLossyMapping>,
}
