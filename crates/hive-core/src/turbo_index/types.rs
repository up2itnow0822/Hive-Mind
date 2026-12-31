use serde::{Deserialize, Serialize};

fn default_top_k() -> usize { 10 }
fn default_session_id() -> String { "default-session".to_string() }
fn default_fusion() -> String { "rrf".to_string() }
fn default_rrf_k() -> usize { 60 }
fn default_ppr_damping() -> f64 { 0.85 }
fn default_ppr_iterations() -> usize { 20 }
fn default_true() -> bool { true }
fn default_w_vector() -> f64 { 0.38 }
fn default_w_bm25() -> f64 { 0.28 }
fn default_w_graph_ppr() -> f64 { 0.14 }
fn default_w_recency() -> f64 { 0.12 }
fn default_w_q_utility() -> f64 { 0.08 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboSignalWeights {
    #[serde(default = "default_w_vector")]
    pub vector: f64,
    #[serde(default = "default_w_bm25")]
    pub bm25: f64,
    #[serde(default = "default_w_graph_ppr")]
    pub graph_ppr: f64,
    #[serde(default = "default_w_recency")]
    pub recency: f64,
    #[serde(default = "default_w_q_utility")]
    pub q_utility: f64,
}

impl Default for TurboSignalWeights {
    fn default() -> Self {
        Self { vector: 0.38, bm25: 0.28, graph_ppr: 0.14, recency: 0.12, q_utility: 0.08 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboRecallRequest {
    pub query_text: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    #[serde(default = "default_session_id")]
    pub session_id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub as_of: Option<i64>,
    #[serde(default)]
    pub include_peers: bool,
    #[serde(default = "default_fusion")]
    pub fusion: String,
    #[serde(default = "default_rrf_k")]
    pub rrf_k: usize,
    #[serde(default = "default_ppr_damping")]
    pub ppr_damping: f64,
    #[serde(default = "default_ppr_iterations")]
    pub ppr_iterations: usize,
    #[serde(default)]
    pub min_score: f64,
    #[serde(default = "default_true")]
    pub prefer_blood: bool,
    #[serde(default)]
    pub weights: TurboSignalWeights,
}

impl Default for TurboRecallRequest {
    fn default() -> Self {
        Self {
            query_text: String::new(),
            top_k: 10,
            session_id: "default-session".into(),
            tags: Vec::new(),
            as_of: None,
            include_peers: false,
            fusion: "rrf".into(),
            rrf_k: 60,
            ppr_damping: 0.85,
            ppr_iterations: 20,
            min_score: 0.0,
            prefer_blood: true,
            weights: TurboSignalWeights::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboSignalAvailability {
    pub vector: bool,
    pub bm25: bool,
    pub graph_ppr: bool,
    pub recency: bool,
    pub q_utility: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboSignalsDisclosure {
    pub availability: TurboSignalAvailability,
    pub active_weights: TurboSignalWeights,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboCandidatesEvaluated {
    pub fts5_bm25: usize,
    pub hnsw_vector: usize,
    pub ppr_expanded: usize,
    pub union_total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboHitRanks {
    pub vector: Option<usize>,
    pub bm25: Option<usize>,
    pub graph_ppr: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboHitBreakdown {
    pub vector: f64,
    pub bm25: f64,
    pub graph_ppr: f64,
    pub recency: f64,
    pub q_utility: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboRecallHit {
    pub engram_id: String,
    pub kind: String,
    pub tier: String,
    pub privacy_tier: String,
    pub content: String,
    pub score: f64,
    pub age_damp: Option<f64>,
    pub ranks: TurboHitRanks,
    pub breakdown: TurboHitBreakdown,
    pub contributions: TurboHitBreakdown,
    pub provenance: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboRecallResponse {
    pub query_id: String,
    pub tenant_id: String,
    pub engine: String,
    pub fusion: String,
    pub rrf_k: usize,
    pub as_of: Option<i64>,
    pub latency_ms: f64,
    pub signals: TurboSignalsDisclosure,
    pub candidates_evaluated: TurboCandidatesEvaluated,
    pub hits: Vec<TurboRecallHit>,
}
