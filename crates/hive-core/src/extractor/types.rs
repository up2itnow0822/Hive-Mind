use serde::{Deserialize, Serialize};

use crate::types::{MemoryKind, PrivacyTier};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationTurn {
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub timestamp: Option<i64>,
}

fn default_extractor_mode() -> String {
    "auto".to_string()
}

fn default_privacy_local() -> PrivacyTier {
    PrivacyTier::LocalOnly
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationIngestRequest {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default, alias = "messages")]
    pub turns: Vec<ConversationTurn>,
    #[serde(default = "default_extractor_mode")]
    pub extractor: String,
    #[serde(default)]
    pub use_slm: bool,
    #[serde(default)]
    pub stage_to_inbox: bool,
    #[serde(default = "default_privacy_local")]
    pub privacy_tier: PrivacyTier,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedFactCandidate {
    pub content: String,
    pub kind: MemoryKind,
    pub valid_from: Option<i64>,
    pub valid_to: Option<i64>,
    pub tags: Vec<String>,
    pub turn_index: usize,
    pub role: String,
    pub turn_timestamp: Option<i64>,
    pub turn_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractionAction {
    pub op: String,
    pub engram_id: Option<String>,
    pub superseded_engram_id: Option<String>,
    pub kind: MemoryKind,
    pub valid_from: Option<i64>,
    pub content_preview: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtractionCounts {
    pub add: usize,
    pub update: usize,
    pub supersede: usize,
    pub noop: usize,
    pub quarantined: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationIngestResponse {
    pub session_id: String,
    pub tenant_id: String,
    pub extractor_used: String,
    pub dry_run: bool,
    pub actions: Vec<ExtractionAction>,
    pub counts: ExtractionCounts,
}
