use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CANONICAL_CORE_BLOCKS: &[&str] = &[
    "persona",
    "user_profile",
    "active_project",
    "operating_rules",
    "constraints",
    "scratchpad",
];

pub const DEFAULT_CORE_BLOCK_MAX_CHARS: usize = 4000;
pub const HARD_CORE_BLOCK_MAX_CHARS: usize = 32_000;

#[derive(Debug, Error)]
pub enum CoreMemoryError {
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("internal: {0}")]
    Internal(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreMemoryBlock {
    pub tenant_id: String,
    pub block: String,
    pub content: String,
    pub max_chars: usize,
    pub version: u64,
    pub read_only: bool,
    pub updated_by: String,
    pub updated_at: i64,
    pub content_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreMemoryPutRequest {
    #[serde(default)]
    pub block: Option<String>,
    pub content: String,
    #[serde(default)]
    pub max_chars: Option<usize>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub expected_version: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreMemoryHistoryEntry {
    pub version: u64,
    pub content: String,
    pub content_sha256: String,
    pub updated_by: String,
    pub updated_at: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreMemoryListResponse {
    pub tenant_id: String,
    pub blocks: Vec<CoreMemoryBlock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreMemoryHistoryResponse {
    pub tenant_id: String,
    pub block: String,
    pub history: Vec<CoreMemoryHistoryEntry>,
}

fn default_token_budget() -> usize {
    4000
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextPackRequest {
    pub query_text: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default = "default_token_budget", alias = "max_tokens")]
    pub token_budget: usize,
    #[serde(default)]
    pub include_core_blocks: Option<Vec<String>>,
    #[serde(default = "default_true")]
    pub include_preflight: bool,
    #[serde(default)]
    pub include_recent_turns: Option<usize>,
    #[serde(default)]
    pub as_of: Option<i64>,
    #[serde(default)]
    pub top_k: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContextPackSections {
    pub preflight_tokens: usize,
    pub core_memory_tokens: usize,
    pub recalled_tokens: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextPackResponse {
    pub tenant_id: String,
    pub token_budget: usize,
    pub tokens_used: usize,
    pub tokenizer: String,
    pub sections: ContextPackSections,
    pub included_engram_ids: Vec<String>,
    pub omitted_engram_ids: Vec<String>,
    pub compiled_prompt: String,
}
