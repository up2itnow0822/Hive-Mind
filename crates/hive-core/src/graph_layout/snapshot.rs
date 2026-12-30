use std::collections::{HashMap, HashSet};
use std::time::Instant;

use chrono::Utc;

use crate::blood_bridge::{BloodBridge, BloodForceConfig, BloodForceLink, BloodForceNode};
use crate::credential_guard::redact_for_serving;
use crate::engram::EngramActor;
use crate::node::HiveNode;
use crate::types::{now_unix_secs, EdgeType, MemoryTier};

use super::types::*;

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
    redacted
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(280)
        .collect()
}

pub fn deterministic_initial_xy(idx: usize, total: usize, seed: u64) -> (f64, f64) {
    let angle = (idx as f64) * 2.399963229728653 + ((seed % 360) as f64).to_radians();
    let r = 18.0 * ((idx + 1) as f64).sqrt() * (1.0 + ((total as f64).ln().max(1.0) * 0.05));
    (r * angle.cos(), r * angle.sin())
}

pub fn assign_clusters<'a>(
    actors: &[&'a EngramActor],
) -> (HashMap<String, usize>, HashMap<usize, String>) {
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

fn edge_type_snake(et: EdgeType) -> &'static str {
    match et {
        EdgeType::Associates => "associates",
        EdgeType::Causes => "causes",
        EdgeType::Refines => "refines",
        EdgeType::Contradicts => "contradicts",
        EdgeType::CoUseful => "co_useful",
        EdgeType::DerivedFrom => "derived_from",
        EdgeType::Shortcut => "shortcut",
    }
}

fn sanitize_finite(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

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
    let tier_filter = query.tier.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let tag_filter = query.tag.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());

    let now = now_unix_secs();
    let mut filtered: Vec<&EngramActor> = node
        .engrams
        .values()
        .filter(|e| tenant_scope.is_none_or(|tid| e.tenant_id == tid))
        .filter(|e| {
            if include_quarantined && e.quarantined {
                e.deleted_at.is_none() && !e.provenance.revoked
            } else {
                e.is_valid_at(query.as_of, now)
            }
        })
        .filter(|e| tier_filter.as_deref().is_none_or(|tf| e.tier.as_str() == tf))
        .filter(|e| tag_filter.as_deref().is_none_or(|tf| e.tags.iter().any(|t| t.trim().eq_ignore_ascii_case(tf))))
        .collect();

    filtered.sort_by(|a, b| b.last_activated_at.cmp(&a.last_activated_at).then_with(|| a.id.cmp(&b.id)));
    let total_nodes = filtered.len();
    let truncated = offset.saturating_add(limit) < total_nodes;
    let page: Vec<&EngramActor> = filtered.into_iter().skip(offset).take(limit).collect();

    let (cluster_map, cluster_labels) = assign_clusters(&page);
    let id_to_idx: HashMap<&str, usize> = page.iter().enumerate().map(|(i, a)| (a.id.as_str(), i)).collect();
    let vault_paths = node.store.as_ref().and_then(|s| s.load_cortex_vault_links(tenant_scope).ok()).unwrap_or_default();

    let mut force_nodes: Vec<BloodForceNode> = page
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let (x, y) = deterministic_initial_xy(i, page.len(), 1337);
            BloodForceNode { x, y, vx: 0.0, vy: 0.0, fx: None, fy: None, radius: node_radius(a.access_count) + 4.0, charge: -45.0 }
        })
        .collect();

    let mut edges_out = Vec::new();
    let mut force_links = Vec::new();
    let mut seen_edges = HashSet::new();
    for (src_idx, actor) in page.iter().enumerate() {
        for ed in &actor.edges {
            if !ed.is_valid_at(query.as_of, now) {
                continue;
            }
            let Some(&dst_idx) = id_to_idx.get(ed.target_id.as_str()) else { continue };
            let et_snake = edge_type_snake(ed.edge_type);
            if !seen_edges.insert((actor.id.clone(), ed.target_id.clone(), et_snake)) {
                continue;
            }
            let pher = node.stigmergy.edge_strength(&actor.id, &ed.target_id) as f64;
            edges_out.push(GraphSnapshotEdge {
                id: format!("edge_{:08x}", fnv1a_64(&format!("{}:{}:{}", actor.id, ed.target_id, et_snake))),
                source: actor.id.clone(),
                target: ed.target_id.clone(),
                edge_type: et_snake.to_string(),
                weight: (ed.weight as f64).clamp(0.0, 1.0),
                confirmed: true,
                invalidated: ed.invalidated_at.is_some(),
                pheromone: pher.max(0.0),
            });
            force_links.push(BloodForceLink { source: src_idx as u64, target: dst_idx as u64, distance: 60.0, strength: 0.4 });
        }
    }

    let mut engine = "rust".to_string();
    if include_layout && !force_nodes.is_empty() {
        let cfg = BloodForceConfig { iterations: if force_nodes.len() > 1000 { 30 } else { 60 }, ..Default::default() };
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
        let (x, y) = (sanitize_finite(force_nodes[i].x), sanitize_finite(force_nodes[i].y));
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
            invalidated: a.superseded_by.is_some() || a.invalidated_at.is_some() || a.provenance.revoked,
            created_at: a.created_at,
            updated_at: a.last_activated_at,
            recorded_at: a.effective_recorded_at(),
            valid_from: a.valid_from.or(Some(a.created_at)),
            valid_to: a.valid_to.or(a.deleted_at),
            valid_until: a.valid_to.or(a.deleted_at),
            invalidated_at: a.invalidated_at,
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
            label: cluster_labels.get(&cid).cloned().unwrap_or_else(|| format!("cluster-{cid}")),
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

pub fn compute_graph_layout(
    node: &HiveNode,
    bridge: &BloodBridge,
    tenant_scope: Option<&str>,
    req: &GraphLayoutRequest,
) -> GraphLayoutResponse {
    let start = Instant::now();
    let wanted: Option<HashSet<&str>> = if req.node_ids.is_empty() {
        None
    } else {
        Some(req.node_ids.iter().map(|s| s.as_str()).collect())
    };
    let mut actors: Vec<&EngramActor> = node
        .engrams
        .values()
        .filter(|e| tenant_scope.is_none_or(|tid| e.tenant_id == tid))
        .filter(|e| e.deleted_at.is_none() && !e.provenance.revoked)
        .filter(|e| wanted.as_ref().is_none_or(|set| set.contains(e.id.as_str())))
        .take(10_000)
        .collect();
    actors.sort_by(|a, b| a.id.cmp(&b.id));

    let id_to_idx: HashMap<&str, usize> = actors.iter().enumerate().map(|(i, a)| (a.id.as_str(), i)).collect();
    let pad = req.collide_radius_padding.clamp(0.0, 40.0);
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
                vx: 0.0, vy: 0.0,
                fx: pin.map(|p| sanitize_finite(p.x)),
                fy: pin.map(|p| sanitize_finite(p.y)),
                radius: node_radius(a.access_count) + pad,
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
    let (mut min_x, mut max_x, mut min_y, mut max_y) = (f64::INFINITY, f64::NEG_INFINITY, f64::INFINITY, f64::NEG_INFINITY);

    for (i, a) in actors.iter().enumerate() {
        let n = res.nodes.get(i).unwrap_or(&force_nodes[i]);
        let (x, y) = (sanitize_finite(n.x), sanitize_finite(n.y));
        min_x = min_x.min(x);
        max_x = max_x.max(x);
        min_y = min_y.min(y);
        max_y = max_y.max(y);
        positions.insert(a.id.clone(), LayoutNodePosition {
            x, y, vx: sanitize_finite(n.vx), vy: sanitize_finite(n.vy),
            pinned: n.fx.is_some() || n.fy.is_some(),
        });
    }
    if actors.is_empty() {
        (min_x, max_x, min_y, max_y) = (0.0, 0.0, 0.0, 0.0);
    }

    GraphLayoutResponse {
        engine: eng.to_string(),
        iterations_run: res.iterations_run,
        final_alpha: sanitize_finite(res.alpha),
        elapsed_ms,
        node_count: actors.len(),
        edge_count: force_links.len(),
        positions,
        bounds: LayoutBounds { min_x, max_x, min_y, max_y },
    }
}
