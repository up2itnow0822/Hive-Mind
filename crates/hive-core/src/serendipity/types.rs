use serde::{Deserialize, Serialize};

pub const MAX_ANCHORS: usize = 4;
pub const MAX_NEIGHBORS_PER_ANCHOR: usize = 24;
pub const MAX_BRIDGES: usize = 12;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SerendipityQuery {
    pub mode: Option<String>,
    pub limit: Option<usize>,
    pub min_score: Option<f64>,
}

fn default_limit() -> usize {
    12
}
fn default_min_bridge_distance() -> usize {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerendipityDiscoverRequest {
    #[serde(default)]
    pub anchor_ids: Vec<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default = "default_min_bridge_distance")]
    pub min_bridge_distance: usize,
    #[serde(default)]
    pub enqueue_to_inbox: bool,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

impl Default for SerendipityDiscoverRequest {
    fn default() -> Self {
        Self {
            anchor_ids: Vec::new(),
            limit: 12,
            min_bridge_distance: 2,
            enqueue_to_inbox: false,
            tenant_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerendipityEvidence {
    pub engram_id: String,
    pub quote: String,
    pub content_sha256: String,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerendipityBridge {
    pub id: String,
    pub mode: String,
    pub score: f64,
    pub graph_distance: usize,
    pub source_cluster: usize,
    pub target_cluster: usize,
    pub shared_terms: Vec<String>,
    pub title: String,
    pub summary: String,
    pub why_now: String,
    pub limitations: Vec<String>,
    pub evidence: Vec<SerendipityEvidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerendipityResponse {
    pub generated_at: String,
    pub tenant_id: String,
    pub engine: String,
    pub enqueued_inbox_ids: Vec<String>,
    pub bridges: Vec<SerendipityBridge>,
}
