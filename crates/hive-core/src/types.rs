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
}

pub fn now_unix_secs() -> i64 {
    Utc::now().timestamp()
}
