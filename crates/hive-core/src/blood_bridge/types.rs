use serde::{Deserialize, Serialize};

pub const BLOOD_PROTOCOL: &str = "ndjson-v1";
pub const BLOOD_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const BLOOD_RPC_TIMEOUT_MS: u64 = 5_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodHammingMatch {
    pub index: u64,
    pub distance: u64,
    pub similarity: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodRerankWeights {
    pub w_vector: f64,
    pub w_bm25: f64,
    pub w_rrf: f64,
    pub w_pheromone: f64,
    pub w_tier: f64,
    pub w_recency: f64,
    pub w_graph: f64,
    pub rrf_k: f64,
    pub recency_half_life_secs: f64,
    pub binary_prefilter_k: u64,
}

impl Default for BloodRerankWeights {
    fn default() -> Self {
        Self {
            w_vector: 0.35,
            w_bm25: 0.25,
            w_rrf: 0.20,
            w_pheromone: 0.08,
            w_tier: 0.04,
            w_recency: 0.04,
            w_graph: 0.04,
            rrf_k: 60.0,
            recency_half_life_secs: 86_400.0,
            binary_prefilter_k: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodRerankCandidate {
    pub id: String,
    pub text: String,
    pub bm25_score: f64,
    pub vector_score: f64,
    pub vec_f64: Vec<f64>,
    pub vec_i8: Vec<i8>,
    pub vec_bin: Vec<u64>,
    pub pheromone: f64,
    pub tier: String,
    pub age_secs: f64,
    pub graph_hops: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodRankedHit {
    pub id: String,
    pub score: f64,
    pub vector_score: f64,
    pub bm25_score: f64,
    pub rrf_score: f64,
    pub pheromone_boost: f64,
    pub tier_boost: f64,
    pub recency_score: f64,
    pub graph_bonus: f64,
    pub rank: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodForceNode {
    pub x: f64,
    pub y: f64,
    pub vx: f64,
    pub vy: f64,
    #[serde(default)]
    pub fx: Option<f64>,
    #[serde(default)]
    pub fy: Option<f64>,
    pub radius: f64,
    pub charge: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodForceLink {
    pub source: u64,
    pub target: u64,
    pub distance: f64,
    pub strength: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodForceConfig {
    pub iterations: u64,
    pub alpha: f64,
    pub alpha_min: f64,
    pub alpha_decay: f64,
    pub alpha_target: f64,
    pub velocity_decay: f64,
    pub theta: f64,
    pub distance_min: f64,
    pub distance_max: f64,
    pub center_x: f64,
    pub center_y: f64,
    pub center_strength: f64,
    pub collide_strength: f64,
    pub collide_iterations: u64,
    pub enable_collide: bool,
    pub enable_center: bool,
}

impl Default for BloodForceConfig {
    fn default() -> Self {
        Self {
            iterations: 120,
            alpha: 1.0,
            alpha_min: 0.001,
            alpha_decay: 0.0228,
            alpha_target: 0.0,
            velocity_decay: 0.4,
            theta: 0.9,
            distance_min: 1.0,
            distance_max: 1_000_000.0,
            center_x: 0.0,
            center_y: 0.0,
            center_strength: 0.05,
            collide_strength: 0.7,
            collide_iterations: 1,
            enable_collide: true,
            enable_center: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodLayoutResult {
    pub alpha: f64,
    pub iterations_run: u64,
    pub converged: bool,
    pub kinetic_energy: f64,
    pub nodes: Vec<BloodForceNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BloodStats {
    pub requests: u64,
    pub reranks: u64,
    pub batch_cosine_i8: u64,
    pub batch_hamming: u64,
    pub layouts: u64,
    pub fallback_calls: u64,
    pub errors: u64,
    pub avg_latency_ms: f64,
    pub uptime_ms: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BloodStatusReport {
    pub enabled: bool,
    pub active_backend: String,
    #[serde(default)]
    pub ffi_version: Option<u32>,
    #[serde(default)]
    pub ffi_calls: u64,
    pub engine: String,
    pub engine_version: String,
    pub protocol: String,
    pub blood_compiler_version: String,
    pub accelerator_binary: Option<String>,
    pub accelerator_sha256: Option<String>,
    pub self_test_passed: bool,
    pub fallback_reason: Option<String>,
    pub capabilities: Vec<String>,
    pub stats: BloodStats,
}
