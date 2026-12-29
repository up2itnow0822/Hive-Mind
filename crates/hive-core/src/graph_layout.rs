use std::collections::{HashMap, HashSet};
use std::time::Instant;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::blood_bridge::{
    BloodBridge, BloodForceConfig, BloodForceLink, BloodForceNode, BloodLayoutResult,
};
use crate::credential_guard::redact_for_serving;
use crate::engram::EngramActor;
use crate::node::HiveNode;
use crate::types::MemoryTier;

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
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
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

fn default_layout_iterations() -> u64 {
    120
}
fn default_theta() -> f64 {
    0.9
}
fn default_charge() -> f64 {
    -45.0
}
fn default_link_distance() -> f64 {
    60.0
}
fn default_link_strength() -> f64 {
    0.4
}
fn default_velocity_decay() -> f64 {
    0.4
}
fn default_alpha_decay() -> f64 {
    0.0228
}
fn default_alpha_min() -> f64 {
    0.001
}
fn default_center_strength() -> f64 {
    0.1
}
fn default_collide_padding() -> f64 {
    4.0
}
fn default_seed() -> u64 {
    1337
}
fn default_true() -> bool {
    true
}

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

pub fn node_radius(access_count: u32) -> f64 {
    (6.0 + (access_count as f64).sqrt() * 2.0).clamp(6.0, 28.0)
}

pub fn node_status_str(actor: &EngramActor) -> &'static str {
    if actor.quarantined {
        "quarantined"
    } else if matches!(actor.tier, MemoryTier::Long | MemoryTier::Perm) || actor.tier_locked {
        "trusted"
    } else {
        "provisional"
    }
}

pub fn derive_title(content: &str) -> String {
    let redacted = redact_for_serving(content);
    let first_line = redacted
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or(&redacted)
        .trim()
        .trim_start_matches('#')
        .trim();
    first_line.chars().take(120).collect()
}

pub fn derive_preview(content: &str) -> String {
    let redacted = redact_for_serving(content);
    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(280).collect()
}

pub fn deterministic_initial_xy(idx: usize, total: usize, seed: u64) -> (f64, f64) {
    let angle = (idx as f64) * 2.399963229728653 + ((seed % 360) as f64).to_radians();
    let r = 18.0 * ((idx + 1) as f64).sqrt() * (1.0 + ((total as f64).ln().max(1.0) * 0.05));
    (r * angle.cos(), r * angle.sin())
}

/// Computes connected-component / dominant-tag cluster IDs deterministically.
pub fn assign_clusters<'a>(actors: &[&'a EngramActor]) -> (HashMap<String, usize>, HashMap<usize, String>) {
    let mut tag_groups: HashMap<String, Vec<String>> = HashMap::new();
    for a in actors {
        let key = a
            .tags
            .first()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| a.kind.as_str().to_string());
        tag_groups.entry(key).or_default().push(a.id.clone());
    }
    let mut keys: Vec<String> = tag_groups.keys().cloned().collect();
    keys.sort();
    let mut node_cluster = HashMap::with_capacity(actors.len());
    let mut cluster_label = HashMap::with_capacity(keys.len());
    for (cid, key) in keys.into_iter().enumerate() {
        cluster_label.insert(cid, key.clone());
        if let Some(ids) = tag_groups.get(&key) {
            for id in ids {
                node_cluster.insert(id.clone(), cid);
            }
        }
    }
    (node_cluster, cluster_label)
}

/// Builds the full tenant-scoped Cortex Graph snapshot matching `GET /v1/graph/snapshot`.
pub fn build_graph_snapshot(
    node: &HiveNode,
    bridge: &BloodBridge,
    tenant_scope: Option<&str>,
    query: &GraphSnapshotQuery,
) -> GraphSnapshotResponse {
    let limit = query.limit.unwrap_or(2000).clamp(1, 10_000);
    let offset = query.offset.unwrap_or(0);
    let include_quarantined = query.include_quarantined.unwrap_or(false);
    let include_layout = query.include_layout.unwrap_or(true);
    let tier_filter = query
        .tier
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let tag_filter = query
        .tag
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut filtered: Vec<&EngramActor> = node
        .engrams
        .values()
        .filter(|e| tenant_scope.is_none_or(|tid| e.tenant_id == tid))
        .filter(|e| e.deleted_at.is_none() && !e.provenance.revoked)
        .filter(|e| include_quarantined || !e.quarantined)
        .filter(|e| {
            if let Some(as_of) = query.as_of {
                e.created_at <= as_of
            } else {
                e.superseded_by.is_none()
            }
        })
        .filter(|e| {
            tier_filter
                .as_deref()
                .is_none_or(|tf| e.tier.as_str() == tf)
        })
        .filter(|e| {
            tag_filter.as_deref().is_none_or(|tf| {
                e.tags
                    .iter()
                    .any(|t| t.trim().to_ascii_lowercase() == tf)
            })
        })
        .collect();

    filtered.sort_by(|a, b| {
        b.last_activated_at
            .cmp(&a.last_activated_at)
            .then_with(|| a.id.cmp(&b.id))
    });

    let total_nodes = filtered.len();
    let truncated = offset.saturating_add(limit) < total_nodes;
    let page: Vec<&EngramActor> = filtered.into_iter().skip(offset).take(limit).collect();

    let (cluster_map, cluster_labels) = assign_clusters(&page);
    let page_id_to_idx: HashMap<&str, usize> = page
        .iter()
        .enumerate()
        .map(|(i, a)| (a.id.as_str(), i))
        .collect();

    let vault_paths: HashMap<String, String> = node
        .store
        .as_ref()
        .and_then(|s| s.load_cortex_vault_links(tenant_scope).ok())
        .unwrap_or_default();

    let mut force_nodes: Vec<BloodForceNode> = page
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let (x, y) = deterministic_initial_xy(i, page.len(), 1337);
            BloodForceNode {
                x,
                y,
                vx: 0.0,
                vy: 0.0,
                fx: None,
                fy: None,
                radius: node_radius(a.access_count) + 4.0,
                charge: -45.0,
            }
        })
        .collect();

    let mut edges_out: Vec<GraphSnapshotEdge> = Vec::new();
    let mut force_links: Vec<BloodForceLink> = Vec::new();
    let mut seen_edges: HashSet<(String, String, String)> = HashSet::new();

    for (src_idx, actor) in page.iter().enumerate() {
        for ed in &actor.edges {
            if let Some(&dst_idx) = page_id_to_idx.get(ed.target_id.as_str()) {
                let et_str = format!("{:?}", ed.edge_type).to_ascii_lowercase();
                let et_snake = match ed.edge_type {
                    crate::types::EdgeType::Associates => "associates",
                    crate::types::EdgeType::Causes => "causes",
                    crate::types::EdgeType::Refines => "refines",
                    crate::types::EdgeType::Contradicts => "contradicts",
                    crate::types::EdgeType::CoUseful => "co_useful",
                    crate::types::EdgeType::DerivedFrom => "derived_from",
                    crate::types::EdgeType::Shortcut => "shortcut",
                };
                let key = (actor.id.clone(), ed.target_id.clone(), et_str);
                if seen_edges.insert(key) {
                    let pher = node.stigmergy.edge_strength(&actor.id, &ed.target_id) as f64;
                    let eid = format!("edge_{:08x}", fnv1a_64(&format!("{}:{}:{}", actor.id, ed.target_id, et_snake)));
                    edges_out.push(GraphSnapshotEdge {
                        id: eid,
                        source: actor.id.clone(),
                        target: ed.target_id.clone(),
                        edge_type: et_snake.to_string(),
                        weight: (ed.weight as f64).clamp(0.0, 1.0),
                        confirmed: true,
                        invalidated: false,
                        pheromone: pher.max(0.0),
                    });
                    force_links.push(BloodForceLink {
                        source: src_idx as u64,
                        target: dst_idx as u64,
                        distance: 60.0,
                        strength: 0.4,
                    });
                }
            }
        }
    }

    let mut engine = "rust".to_string();
    if include_layout && !force_nodes.is_empty() {
        let mut cfg = BloodForceConfig::default();
        cfg.iterations = if force_nodes.len() > 1000 { 30 } else { 60 };
        let (res, eng) = bridge.layout(&force_nodes, &force_links, &cfg, true);
        engine = eng.to_string();
        if res.nodes.len() == force_nodes.len() {
            force_nodes = res.nodes;
        }
    }

    let mut cluster_acc: HashMap<usize, (f64, f64, usize)> = HashMap::new();
    let mut nodes_out = Vec::with_capacity(page.len());
    for (i, a) in page.iter().enumerate() {
        let cid = *cluster_map.get(&a.id).unwrap_or(&0);
        let x = sanitize_finite(force_nodes[i].x);
        let y = sanitize_finite(force_nodes[i].y);
        let entry = cluster_acc.entry(cid).or_insert((0.0, 0.0, 0));
        entry.0 += x;
        entry.1 += y;
        entry.2 += 1;

        nodes_out.push(GraphSnapshotNode {
            id: a.id.clone(),
            tenant_id: a.tenant_id.clone(),
            title: derive_title(&a.content),
            content_preview: derive_preview(&a.content),
            kind: a.kind.as_str().to_string(),
            tier: a.tier.as_str().to_string(),
            privacy_tier: a.privacy_tier.as_str().to_string(),
            status: node_status_str(a).to_string(),
            q_value: sanitize_finite(a.q_value as f64),
            importance: a.importance,
            access_count: a.access_count,
            radius: node_radius(a.access_count),
            tags: a.tags.clone(),
            cluster_id: cid,
            pinned: a.tier_locked,
            quarantined: a.quarantined,
            invalidated: a.superseded_by.is_some() || a.provenance.revoked,
            created_at: a.created_at,
            updated_at: a.last_activated_at,
            valid_from: Some(a.created_at),
            valid_until: a.deleted_at,
            superseded_by: a.superseded_by.clone(),
            vault_path: vault_paths.get(&a.id).cloned(),
            x,
            y,
        });
    }

    let mut clusters: Vec<GraphSnapshotCluster> = cluster_acc
        .into_iter()
        .map(|(cid, (sx, sy, cnt))| GraphSnapshotCluster {
            cluster_id: cid,
            label: cluster_labels
                .get(&cid)
                .cloned()
                .unwrap_or_else(|| format!("cluster-{cid}")),
            node_count: cnt,
            centroid_x: if cnt > 0 { sx / (cnt as f64) } else { 0.0 },
            centroid_y: if cnt > 0 { sy / (cnt as f64) } else { 0.0 },
        })
        .collect();
    clusters.sort_by_key(|c| c.cluster_id);

    GraphSnapshotResponse {
        generated_at: Utc::now().to_rfc3339(),
        tenant_id: tenant_scope.unwrap_or("default").to_string(),
        as_of: query.as_of,
        total_nodes,
        total_edges: edges_out.len(),
        truncated,
        engine,
        nodes: nodes_out,
        edges: edges_out,
        clusters,
    }
}

/// Runs Barnes-Hut layout over requested (or all tenant-scoped) engrams via Blood or Rust fallback.
pub fn compute_graph_layout(
    node: &HiveNode,
    bridge: &BloodBridge,
    tenant_scope: Option<&str>,
    req: &GraphLayoutRequest,
) -> GraphLayoutResponse {
    let start = Instant::now();
    let requested_set: Option<HashSet<&str>> = if req.node_ids.is_empty() {
        None
    } else {
        Some(req.node_ids.iter().map(|s| s.as_str()).collect())
    };

    let mut actors: Vec<&EngramActor> = node
        .engrams
        .values()
        .filter(|e| tenant_scope.is_none_or(|tid| e.tenant_id == tid))
        .filter(|e| e.deleted_at.is_none() && !e.provenance.revoked)
        .filter(|e| {
            requested_set
                .as_ref()
                .is_none_or(|set| set.contains(e.id.as_str()))
        })
        .take(10_000)
        .collect();
    actors.sort_by(|a, b| a.id.cmp(&b.id));

    let id_to_idx: HashMap<&str, usize> = actors
        .iter()
        .enumerate()
        .map(|(i, a)| (a.id.as_str(), i))
        .collect();

    let collide_pad = req.collide_radius_padding.clamp(0.0, 40.0);
    let charge = req.charge_strength.clamp(-1000.0, 0.0);
    let force_nodes: Vec<BloodForceNode> = actors
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let (ix, iy) = deterministic_initial_xy(i, actors.len(), req.seed);
            let pin = req.pinned.get(&a.id);
            BloodForceNode {
                x: pin.map(|p| sanitize_finite(p.x)).unwrap_or(ix),
                y: pin.map(|p| sanitize_finite(p.y)).unwrap_or(iy),
                vx: 0.0,
                vy: 0.0,
                fx: pin.map(|p| sanitize_finite(p.x)),
                fy: pin.map(|p| sanitize_finite(p.y)),
                radius: node_radius(a.access_count) + collide_pad,
                charge,
            }
        })
        .collect();

    let mut force_links = Vec::new();
    for (src_idx, a) in actors.iter().enumerate() {
        for ed in &a.edges {
            if let Some(&dst_idx) = id_to_idx.get(ed.target_id.as_str()) {
                if src_idx != dst_idx {
                    force_links.push(BloodForceLink {
                        source: src_idx as u64,
                        target: dst_idx as u64,
                        distance: req.link_distance.clamp(5.0, 1000.0),
                        strength: req.link_strength.clamp(0.0, 2.0),
                    });
                }
            }
        }
    }

    let cfg = BloodForceConfig {
        iterations: req.iterations.clamp(1, 500),
        alpha: 1.0,
        alpha_min: req.alpha_min.clamp(1e-5, 0.5),
        alpha_decay: req.alpha_decay.clamp(1e-4, 0.5),
        alpha_target: 0.0,
        velocity_decay: req.velocity_decay.clamp(0.05, 0.95),
        theta: req.theta.clamp(0.1, 2.0),
        distance_min: 1.0,
        distance_max: 1_000_000.0,
        center_x: 0.0,
        center_y: 0.0,
        center_strength: req.center_strength.clamp(0.0, 1.0),
        collide_strength: 0.7,
        collide_iterations: 1,
        enable_collide: true,
        enable_center: req.center_strength > 0.0,
    };

    let (res, eng) = bridge.layout(&force_nodes, &force_links, &cfg, req.prefer_blood);
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    let mut positions = HashMap::with_capacity(actors.len());
    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;

    for (i, a) in actors.iter().enumerate() {
        let n = res.nodes.get(i).unwrap_or(&force_nodes[i]);
        let x = sanitize_finite(n.x);
        let y = sanitize_finite(n.y);
        let vx = sanitize_finite(n.vx);
        let vy = sanitize_finite(n.vy);
        min_x = min_x.min(x);
        max_x = max_x.max(x);
        min_y = min_y.min(y);
        max_y = max_y.max(y);
        positions.insert(
            a.id.clone(),
            LayoutNodePosition {
                x,
                y,
                vx,
                vy,
                pinned: n.fx.is_some() || n.fy.is_some(),
            },
        );
    }

    if actors.is_empty() {
        min_x = 0.0;
        max_x = 0.0;
        min_y = 0.0;
        max_y = 0.0;
    }

    GraphLayoutResponse {
        engine: eng.to_string(),
        iterations_run: res.iterations_run,
        final_alpha: sanitize_finite(res.alpha),
        elapsed_ms,
        node_count: actors.len(),
        edge_count: force_links.len(),
        positions,
        bounds: LayoutBounds {
            min_x,
            max_x,
            min_y,
            max_y,
        },
    }
}

// ============================================================================
// Deterministic Rust Barnes-Hut O(N log N) Quadtree Force-Directed Solver
// ============================================================================

struct QuadNode {
    cx: f64,
    cy: f64,
    half: f64,
    mass: f64,
    com_x: f64,
    com_y: f64,
    body: Option<usize>,
    children: [Option<usize>; 4],
}

impl QuadNode {
    fn new(cx: f64, cy: f64, half: f64) -> Self {
        Self {
            cx,
            cy,
            half,
            mass: 0.0,
            com_x: 0.0,
            com_y: 0.0,
            body: None,
            children: [None; 4],
        }
    }

    fn is_leaf(&self) -> bool {
        self.children.iter().all(|c| c.is_none())
    }

    fn quadrant(&self, x: f64, y: f64) -> usize {
        let east = if x >= self.cx { 1 } else { 0 };
        let south = if y >= self.cy { 2 } else { 0 };
        east | south
    }

    fn child_bounds(&self, q: usize) -> (f64, f64, f64) {
        let h = self.half * 0.5;
        let cx = if q & 1 == 1 { self.cx + h } else { self.cx - h };
        let cy = if q & 2 == 2 { self.cy + h } else { self.cy - h };
        (cx, cy, h)
    }
}

struct Quadtree {
    nodes: Vec<QuadNode>,
}

impl Quadtree {
    fn build(bodies: &[BloodForceNode]) -> Self {
        let mut min_x = f64::INFINITY;
        let mut max_x = f64::NEG_INFINITY;
        let mut min_y = f64::INFINITY;
        let mut max_y = f64::NEG_INFINITY;
        for b in bodies {
            min_x = min_x.min(b.x);
            max_x = max_x.max(b.x);
            min_y = min_y.min(b.y);
            max_y = max_y.max(b.y);
        }
        let cx = (min_x + max_x) * 0.5;
        let cy = (min_y + max_y) * 0.5;
        let half = ((max_x - min_x).max(max_y - min_y) * 0.5).max(1.0) + 1.0;

        let mut tree = Self {
            nodes: Vec::with_capacity(bodies.len() * 2 + 1),
        };
        tree.nodes.push(QuadNode::new(cx, cy, half));
        for i in 0..bodies.len() {
            tree.insert(0, i, bodies, 0);
        }
        tree.accumulate(0);
        tree
    }

    fn insert(&mut self, node_idx: usize, body_idx: usize, bodies: &[BloodForceNode], depth: usize) {
        let bx = bodies[body_idx].x;
        let by = bodies[body_idx].y;
        let bcharge = bodies[body_idx].charge;

        if depth >= 32 {
            let n = &mut self.nodes[node_idx];
            let new_mass = n.mass + bcharge;
            if new_mass.abs() > 1e-12 {
                n.com_x = (n.com_x * n.mass + bx * bcharge) / new_mass;
                n.com_y = (n.com_y * n.mass + by * bcharge) / new_mass;
            }
            n.mass = new_mass;
            return;
        }

        if self.nodes[node_idx].is_leaf() && self.nodes[node_idx].body.is_none() && self.nodes[node_idx].mass == 0.0 {
            let n = &mut self.nodes[node_idx];
            n.body = Some(body_idx);
            n.mass = bcharge;
            n.com_x = bx;
            n.com_y = by;
            return;
        }

        if self.nodes[node_idx].is_leaf() {
            if let Some(existing) = self.nodes[node_idx].body.take() {
                self.nodes[node_idx].mass = 0.0;
                self.nodes[node_idx].com_x = 0.0;
                self.nodes[node_idx].com_y = 0.0;
                let eq = self.nodes[node_idx].quadrant(bodies[existing].x, bodies[existing].y);
                let ec = self.ensure_child(node_idx, eq);
                self.insert(ec, existing, bodies, depth + 1);
            }
        }

        let q = self.nodes[node_idx].quadrant(bx, by);
        let child = self.ensure_child(node_idx, q);
        self.insert(child, body_idx, bodies, depth + 1);
    }

    fn ensure_child(&mut self, parent: usize, q: usize) -> usize {
        if let Some(existing) = self.nodes[parent].children[q] {
            return existing;
        }
        let (cx, cy, h) = self.nodes[parent].child_bounds(q);
        let idx = self.nodes.len();
        self.nodes.push(QuadNode::new(cx, cy, h));
        self.nodes[parent].children[q] = Some(idx);
        idx
    }

    fn accumulate(&mut self, node_idx: usize) {
        if self.nodes[node_idx].is_leaf() {
            return;
        }
        let children = self.nodes[node_idx].children;
        let mut total_mass = 0.0;
        let mut wx = 0.0;
        let mut wy = 0.0;
        for c in children.into_iter().flatten() {
            self.accumulate(c);
            let m = self.nodes[c].mass;
            total_mass += m;
            wx += self.nodes[c].com_x * m;
            wy += self.nodes[c].com_y * m;
        }
        self.nodes[node_idx].mass = total_mass;
        if total_mass.abs() > 1e-12 {
            self.nodes[node_idx].com_x = wx / total_mass;
            self.nodes[node_idx].com_y = wy / total_mass;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn force_on(
        &self,
        node_idx: usize,
        body_idx: usize,
        x: f64,
        y: f64,
        theta2: f64,
        alpha: f64,
        dmin_sq: f64,
        dmax_sq: f64,
        fx: &mut f64,
        fy: &mut f64,
    ) {
        let n = &self.nodes[node_idx];
        if n.mass.abs() < 1e-12 {
            return;
        }
        if n.is_leaf() && n.body == Some(body_idx) {
            return;
        }
        let mut dx = n.com_x - x;
        let mut dy = n.com_y - y;
        let mut l = dx * dx + dy * dy;
        let width = n.half * 2.0;

        if n.is_leaf() || (width * width < theta2 * l) {
            if l >= dmax_sq {
                return;
            }
            if l < 1e-9 {
                dx = 1e-3;
                dy = 1e-3;
                l = dx * dx + dy * dy;
            }
            if l < dmin_sq {
                l = (dmin_sq * l).sqrt();
            }
            let w = n.mass * alpha / l;
            *fx += dx * w;
            *fy += dy * w;
            return;
        }

        for c in n.children.into_iter().flatten() {
            self.force_on(c, body_idx, x, y, theta2, alpha, dmin_sq, dmax_sq, fx, fy);
        }
    }
}

pub fn rust_barnes_hut_layout(
    nodes_in: &[BloodForceNode],
    links: &[BloodForceLink],
    config: &BloodForceConfig,
) -> BloodLayoutResult {
    let mut nodes = nodes_in.to_vec();
    let n = nodes.len();
    if n == 0 {
        return BloodLayoutResult {
            alpha: config.alpha,
            iterations_run: 0,
            converged: true,
            kinetic_energy: 0.0,
            nodes,
        };
    }

    for node in &mut nodes {
        if let Some(px) = node.fx {
            node.x = px;
            node.vx = 0.0;
        }
        if let Some(py) = node.fy {
            node.y = py;
            node.vy = 0.0;
        }
    }

    let mut degrees = vec![0usize; n];
    for link in links {
        let s = link.source as usize;
        let t = link.target as usize;
        if s < n && t < n && s != t {
            degrees[s] += 1;
            degrees[t] += 1;
        }
    }

    let mut alpha = config.alpha;
    let vel_mult = 1.0 - config.velocity_decay.clamp(0.0, 1.0);
    let dmin_sq = config.distance_min * config.distance_min;
    let dmax_sq = config.distance_max * config.distance_max;
    let theta = if config.theta > 0.0 { config.theta } else { 0.9 };
    let theta2 = theta * theta;

    let mut iters_run = 0u64;
    let mut converged = false;

    for _ in 0..config.iterations {
        if alpha < config.alpha_min && config.alpha_target <= config.alpha_min {
            converged = true;
            break;
        }
        alpha += (config.alpha_target - alpha) * config.alpha_decay;

        // 1. Barnes-Hut many-body repulsion
        let qt = Quadtree::build(&nodes);
        for i in 0..n {
            let mut fx = 0.0;
            let mut fy = 0.0;
            qt.force_on(0, i, nodes[i].x, nodes[i].y, theta2, alpha, dmin_sq, dmax_sq, &mut fx, &mut fy);
            nodes[i].vx += fx;
            nodes[i].vy += fy;
        }

        // 2. Link springs
        for link in links {
            let s = link.source as usize;
            let t = link.target as usize;
            if s >= n || t >= n || s == t {
                continue;
            }
            let mut dx = (nodes[t].x + nodes[t].vx) - (nodes[s].x + nodes[s].vx);
            let mut dy = (nodes[t].y + nodes[t].vy) - (nodes[s].y + nodes[s].vy);
            let mut d = (dx * dx + dy * dy).sqrt();
            if d < 1e-9 {
                dx = 1e-3;
                dy = 1e-3;
                d = (dx * dx + dy * dy).sqrt();
            }
            let min_deg = degrees[s].min(degrees[t]).max(1) as f64;
            let eff_strength = if link.strength >= 0.0 {
                link.strength
            } else {
                1.0 / min_deg
            };
            let bias = (degrees[s] as f64) / ((degrees[s] + degrees[t]).max(1) as f64);
            let l = (d - link.distance) / d * alpha * eff_strength;
            let fx = dx * l;
            let fy = dy * l;
            nodes[t].vx -= fx * bias;
            nodes[t].vy -= fy * bias;
            nodes[s].vx += fx * (1.0 - bias);
            nodes[s].vy += fy * (1.0 - bias);
        }

        // 3. Center gravity
        if config.enable_center && config.center_strength > 0.0 {
            let pull = config.center_strength * alpha;
            for node in &mut nodes {
                node.vx += (config.center_x - node.x) * pull;
                node.vy += (config.center_y - node.y) * pull;
            }
        }

        // 4. Spatial grid circle collision avoidance
        if config.enable_collide && config.collide_strength > 0.0 && n > 1 {
            let max_r = nodes.iter().map(|nd| nd.radius).fold(1.0_f64, f64::max);
            let cell = max_r * 2.0 + 1.0;
            let inv = 1.0 / cell;
            for _ in 0..config.collide_iterations.max(1) {
                let mut grid: HashMap<(i64, i64), Vec<usize>> = HashMap::with_capacity(n);
                for (i, nd) in nodes.iter().enumerate() {
                    let gx = ((nd.x + nd.vx) * inv).floor() as i64;
                    let gy = ((nd.y + nd.vy) * inv).floor() as i64;
                    grid.entry((gx, gy)).or_default().push(i);
                }
                for i in 0..n {
                    let xi = nodes[i].x + nodes[i].vx;
                    let yi = nodes[i].y + nodes[i].vy;
                    let ri = nodes[i].radius;
                    let gx = (xi * inv).floor() as i64;
                    let gy = (yi * inv).floor() as i64;
                    for ox in -1..=1 {
                        for oy in -1..=1 {
                            if let Some(bucket) = grid.get(&(gx + ox, gy + oy)) {
                                for &j in bucket {
                                    if j <= i {
                                        continue;
                                    }
                                    let xj = nodes[j].x + nodes[j].vx;
                                    let yj = nodes[j].y + nodes[j].vy;
                                    let mut dx = xi - xj;
                                    let mut dy = yi - yj;
                                    let r_sum = ri + nodes[j].radius;
                                    let d2 = dx * dx + dy * dy;
                                    if d2 < r_sum * r_sum {
                                        if d2 < 1e-12 {
                                            dx = 1e-3;
                                            dy = 1e-3;
                                        }
                                        let d = (dx * dx + dy * dy).sqrt();
                                        let overlap = (r_sum - d) / d * config.collide_strength;
                                        let rj = nodes[j].radius;
                                        let r2_sum = ri * ri + rj * rj;
                                        let wi = if r2_sum > 1e-12 { (rj * rj) / r2_sum } else { 0.5 };
                                        let wj = 1.0 - wi;
                                        nodes[i].vx += dx * overlap * wi;
                                        nodes[i].vy += dy * overlap * wi;
                                        nodes[j].vx -= dx * overlap * wj;
                                        nodes[j].vy -= dy * overlap * wj;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 5. Integration
        for node in &mut nodes {
            if let Some(px) = node.fx {
                node.x = px;
                node.vx = 0.0;
            } else {
                node.vx *= vel_mult;
                node.x += node.vx;
            }
            if let Some(py) = node.fy {
                node.y = py;
                node.vy = 0.0;
            } else {
                node.vy *= vel_mult;
                node.y += node.vy;
            }
        }

        iters_run += 1;
        if alpha < config.alpha_min {
            converged = true;
            break;
        }
    }

    let ke: f64 = nodes.iter().map(|nd| nd.vx * nd.vx + nd.vy * nd.vy).sum();
    BloodLayoutResult {
        alpha,
        iterations_run: iters_run,
        converged,
        kinetic_energy: ke,
        nodes,
    }
}

fn sanitize_finite(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_barnes_hut_respects_pinned_nodes_and_repulsion() {
        let nodes = vec![
            BloodForceNode {
                x: 0.0,
                y: 0.0,
                vx: 0.0,
                vy: 0.0,
                fx: Some(0.0),
                fy: Some(0.0),
                radius: 8.0,
                charge: -40.0,
            },
            BloodForceNode {
                x: 5.0,
                y: 0.0,
                vx: 0.0,
                vy: 0.0,
                fx: None,
                fy: None,
                radius: 8.0,
                charge: -40.0,
            },
        ];
        let mut cfg = BloodForceConfig::default();
        cfg.iterations = 30;
        let res = rust_barnes_hut_layout(&nodes, &[], &cfg);
        assert_eq!(res.nodes[0].x, 0.0);
        assert_eq!(res.nodes[0].y, 0.0);
        assert!(res.nodes[1].x > 5.0);
    }
}
