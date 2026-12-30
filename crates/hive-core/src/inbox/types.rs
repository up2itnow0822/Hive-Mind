use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: String,
    pub tenant_id: String,
    pub category: String,
    pub status: String,
    pub title: String,
    pub summary: String,
    pub confidence: f64,
    pub created_at: i64,
    pub updated_at: i64,
    pub snoozed_until: Option<i64>,
    pub engram_ids: Vec<String>,
    pub allowed_actions: Vec<String>,
    pub evidence_sha256: String,
    pub payload: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InboxCounts {
    pub discovery: usize,
    pub memory: usize,
    pub link: usize,
    pub contradiction: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxListResponse {
    pub tenant_id: String,
    pub total: usize,
    pub unread: usize,
    pub offset: usize,
    pub limit: usize,
    pub counts: InboxCounts,
    pub items: Vec<InboxItem>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct InboxListQuery {
    pub category: Option<String>,
    pub status: Option<String>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxDecideRequest {
    pub action: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub snooze_seconds: Option<i64>,
    #[serde(default)]
    pub target_tier: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxDecideResponse {
    pub id: String,
    pub action: String,
    pub new_status: String,
    pub affected_engram_ids: Vec<String>,
    pub created_engram_id: Option<String>,
    pub decided_by: String,
    pub decided_at: i64,
}

#[derive(Debug)]
pub enum InboxError {
    NotFound(String),
    Conflict(String),
    BadRequest(String),
    Internal(String),
}

impl std::fmt::Display for InboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(s) | Self::Conflict(s) | Self::BadRequest(s) | Self::Internal(s) => {
                f.write_str(s)
            }
        }
    }
}
