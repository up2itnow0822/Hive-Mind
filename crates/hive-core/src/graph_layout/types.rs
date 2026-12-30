use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphSnapshotNode {
    pub id: String,
    pub tenant_id: String,
    pub title: String,
    pub content_preview: String,
    pub kind: String,
    pub tier: String,
    pub privacy_tier: String,
    pub status: String,
    pub q_value: f64,
    pub importance: u8,
    pub access_count: u32,
    pub radius: f64,
    pub tags: Vec<String>,
    pub cluster_id: usize,
    pub pinned: bool,
    pub quarantined: bool,
    pub invalidated: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub recorded_at: i64,
    pub valid_from: Option<i64>,
    pub valid_to: Option<i64>,
    pub valid_until: Option<i64>,
    pub invalidated_at: Option<i64>,
    pub superseded_by: Option<String>,
    pub vault_path: Option<String>,
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphSnapshotEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub edge_type: String,
    pub weight: f64,
    pub confirmed: bool,
    pub invalidated: bool,
    pub pheromone: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphSnapshotCluster {
    pub cluster_id: usize,
    pub label: String,
    pub node_count: usize,
    pub centroid_x: f64,
    pub centroid_y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphSnapshotResponse {
    pub generated_at: String,
    pub tenant_id: String,
    pub as_of: Option<i64>,
    pub total_nodes: usize,
    pub total_edges: usize,
    pub truncated: bool,
    pub engine: String,
    pub nodes: Vec<GraphSnapshotNode>,
    pub edges: Vec<GraphSnapshotEdge>,
    pub clusters: Vec<GraphSnapshotCluster>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GraphSnapshotQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub tier: Option<String>,
    pub tag: Option<String>,
    pub as_of: Option<i64>,
    pub include_quarantined: Option<bool>,
    pub include_layout: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedCoord {
    pub x: f64,
    pub y: f64,
}

fn default_layout_iterations() -> u64 { 120 }
fn default_theta() -> f64 { 0.9 }
fn default_charge() -> f64 { -45.0 }
fn default_link_distance() -> f64 { 60.0 }
fn default_link_strength() -> f64 { 0.4 }
fn default_velocity_decay() -> f64 { 0.4 }
fn default_alpha_decay() -> f64 { 0.0228 }
fn default_alpha_min() -> f64 { 0.001 }
fn default_center_strength() -> f64 { 0.1 }
fn default_collide_padding() -> f64 { 4.0 }
fn default_seed() -> u64 { 1337 }
fn default_true() -> bool { true }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphLayoutRequest {
    #[serde(default)]
    pub node_ids: Vec<String>,
    #[serde(default = "default_layout_iterations")]
    pub iterations: u64,
    #[serde(default = "default_theta")]
    pub theta: f64,
    #[serde(default = "default_charge")]
    pub charge_strength: f64,
    #[serde(default = "default_link_distance")]
    pub link_distance: f64,
    #[serde(default = "default_link_strength")]
    pub link_strength: f64,
    #[serde(default = "default_velocity_decay")]
    pub velocity_decay: f64,
    #[serde(default = "default_alpha_decay")]
    pub alpha_decay: f64,
    #[serde(default = "default_alpha_min")]
    pub alpha_min: f64,
    #[serde(default = "default_center_strength")]
    pub center_strength: f64,
    #[serde(default = "default_collide_padding")]
    pub collide_radius_padding: f64,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default)]
    pub pinned: HashMap<String, PinnedCoord>,
    #[serde(default = "default_true")]
    pub prefer_blood: bool,
}

impl Default for GraphLayoutRequest {
    fn default() -> Self {
        Self {
            node_ids: Vec::new(),
            iterations: default_layout_iterations(),
            theta: default_theta(),
            charge_strength: default_charge(),
            link_distance: default_link_distance(),
            link_strength: default_link_strength(),
            velocity_decay: default_velocity_decay(),
            alpha_decay: default_alpha_decay(),
            alpha_min: default_alpha_min(),
            center_strength: default_center_strength(),
            collide_radius_padding: default_collide_padding(),
            seed: default_seed(),
            pinned: HashMap::new(),
            prefer_blood: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayoutNodePosition {
    pub x: f64,
    pub y: f64,
    pub vx: f64,
    pub vy: f64,
    pub pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayoutBounds {
    pub min_x: f64,
    pub max_x: f64,
    pub min_y: f64,
    pub max_y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphLayoutResponse {
    pub engine: String,
    pub iterations_run: u64,
    pub final_alpha: f64,
    pub elapsed_ms: f64,
    pub node_count: usize,
    pub edge_count: usize,
    pub positions: HashMap<String, LayoutNodePosition>,
    pub bounds: LayoutBounds,
}
