use std::collections::HashMap;

use serde::{Deserialize, Serialize};

pub const SELF_IMPROVE_MODE: &str = "psi_first_rsi_l1_l2";
pub const RSI_MAX_AUTONOMOUS_LEVEL: u8 = 2;
pub const GO_REQUIRED_GATES: &[&str] = &[
    "weight_rewrite",
    "aide_squared",
    "live_production",
    "wallet",
    "credentials",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PsiPhaseReport {
    pub phase: String,
    pub status: String,
    pub candidates_found: usize,
    pub quality_score: f64,
    pub archived_count: usize,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReuseCandidate {
    pub key: String,
    pub count: u64,
    pub stage: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiReviewReport {
    pub level: u8,
    pub status: String,
    pub findings: Vec<String>,
    pub reuse_escalations: Vec<ReuseCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfImproveCycleRecord {
    pub id: String,
    pub tenant_id: String,
    pub timestamp: i64,
    pub mode: String,
    pub sandbox: bool,
    pub run_psi: bool,
    pub run_rsi: bool,
    pub rsi_level: u8,
    pub action_kind: Option<String>,
    pub blocked_reason: Option<String>,
    pub quality_score: f64,
    pub proposals_queued: usize,
    pub undo_archived: usize,
    pub note: Option<String>,
}

fn default_target_kind() -> String {
    "inbox_item".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoArchiveEntry {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub cycle_id: String,
    #[serde(default = "default_target_kind")]
    pub target_kind: String,
    pub created_at: i64,
    pub target_key: String,
    pub prior_snapshot: String,
    #[serde(default)]
    pub content_sha256: String,
    pub reason: String,
    #[serde(default)]
    pub restored_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoArchiveItem {
    pub id: String,
    pub cycle_id: String,
    pub target_kind: String,
    pub target_key: String,
    pub content_sha256: String,
    pub reason: String,
    pub created_at: i64,
    pub restored_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfImproveArchiveResponse {
    pub tenant_id: String,
    pub count: usize,
    pub archives: Vec<UndoArchiveItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfImproveRestoreResponse {
    pub ok: bool,
    pub id: String,
    pub target_kind: String,
    pub target_key: String,
    pub restored_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfImproveStatusResponse {
    pub ok: bool,
    pub mode: String,
    pub psi_enabled: bool,
    pub rsi_max_level: u8,
    pub go_required_gates: Vec<String>,
    pub cycles_total: usize,
    pub pending_proposals: usize,
    pub reuse_candidates: Vec<ReuseCandidate>,
    pub last_cycle: Option<SelfImproveCycleRecord>,
    pub undo_archive_count: usize,
}

fn default_true() -> bool {
    true
}
fn default_rsi_level() -> u8 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfImproveCycleRequest {
    #[serde(default = "default_true")]
    pub run_psi: bool,
    #[serde(default = "default_true")]
    pub run_rsi: bool,
    #[serde(default = "default_rsi_level")]
    pub rsi_level: u8,
    #[serde(default = "default_true")]
    pub sandbox: bool,
    #[serde(default)]
    pub action_kind: Option<String>,
    #[serde(default)]
    pub explicit_go: bool,
    #[serde(default)]
    pub cost_cap_usd: Option<f64>,
    #[serde(default)]
    pub observed_tasks: Vec<String>,
    #[serde(default)]
    pub note: Option<String>,
}

impl Default for SelfImproveCycleRequest {
    fn default() -> Self {
        Self {
            run_psi: true,
            run_rsi: true,
            rsi_level: 1,
            sandbox: true,
            action_kind: None,
            explicit_go: false,
            cost_cap_usd: None,
            observed_tasks: Vec::new(),
            note: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfImproveCycleResponse {
    pub ok: bool,
    pub cycle: SelfImproveCycleRecord,
    pub psi_phases: Vec<PsiPhaseReport>,
    pub rsi_review: RsiReviewReport,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SelfImproveState {
    pub cycles: Vec<SelfImproveCycleRecord>,
    pub reuse_counts: HashMap<String, u64>,
    pub undo_archive: Vec<UndoArchiveEntry>,
}
