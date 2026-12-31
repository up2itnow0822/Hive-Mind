pub mod types;

use std::collections::{HashMap, HashSet, VecDeque};

use chrono::Utc;
use sha2::{Digest, Sha256};

use crate::blood_bridge::BloodBridge;
use crate::credential_guard::{contains_secret, redact_for_serving};
use crate::embeddings::{cosine_f32, light_stem, tokenize};
use crate::engram::{sha256_hex_str, EngramActor};
use crate::graph_layout::assign_clusters;
use crate::inbox::enqueue_inbox_item;
use crate::node::HiveNode;
use crate::types::{now_unix_secs, HiveEvent, MemoryTier};

pub use types::*;

fn is_blocker_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "blocked", "blocker", "bottleneck", "gap", "missing", "stalled", "failing", "limitation",
        "cannot", "slow", "issue",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_capability_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "built", "enable", "enabled", "implement", "implemented", "support", "solved",
        "accelerated", "ready", "shipped", "optimized", "solver",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn eligible_for_serendipity(actor: &EngramActor, tenant_scope: Option<&str>) -> bool {
    if tenant_scope.is_some_and(|tid| actor.tenant_id != tid) {
        return false;
    }
    if !actor.is_active
        || actor.quarantined
        || actor.deleted_at.is_some()
        || actor.provenance.revoked
        || actor.superseded_by.is_some()
        || actor.tier == MemoryTier::Archived
    {
        return false;
    }
    !contains_secret(&actor.content)
}

fn build_undirected_adj(
    actors: &[&EngramActor],
    cluster_map: &HashMap<String, usize>,
) -> HashMap<String, Vec<String>> {
    let id_set: HashSet<&str> = actors.iter().map(|a| a.id.as_str()).collect();
    let mut adj: HashMap<String, Vec<String>> = HashMap::with_capacity(actors.len());
    for a in actors {
        let ca = cluster_map.get(&a.id).copied();
        for ed in &a.edges {
            if !id_set.contains(ed.target_id.as_str()) {
                continue;
            }
            if ca != cluster_map.get(&ed.target_id).copied() && ed.weight < 0.55 {
                continue;
            }
            adj.entry(a.id.clone()).or_default().push(ed.target_id.clone());
            adj.entry(ed.target_id.clone()).or_default().push(a.id.clone());
        }
    }
    adj
}

fn bfs_distance(
    adj: &HashMap<String, Vec<String>>,
    start: &str,
    max_depth: usize,
) -> HashMap<String, usize> {
    let mut dist = HashMap::new();
    let mut q = VecDeque::new();
    dist.insert(start.to_string(), 0);
    q.push_back(start.to_string());
    while let Some(u) = q.pop_front() {
        let d = dist[&u];
        if d >= max_depth {
            continue;
        }
        if let Some(nbs) = adj.get(&u) {
            for v in nbs {
                if !dist.contains_key(v) {
                    dist.insert(v.clone(), d + 1);
                    q.push_back(v.clone());
                }
            }
        }
    }
    dist
}

fn shared_stemmed_terms(a: &EngramActor, b: &EngramActor) -> Vec<String> {
    let mut set_a: HashSet<String> = tokenize(&a.content).into_iter().map(|t| light_stem(&t)).collect();
    set_a.extend(a.tags.iter().map(|t| light_stem(&t.to_ascii_lowercase())));
    let mut set_b: HashSet<String> = tokenize(&b.content).into_iter().map(|t| light_stem(&t)).collect();
    set_b.extend(b.tags.iter().map(|t| light_stem(&t.to_ascii_lowercase())));
    let mut shared: Vec<String> = set_a.intersection(&set_b).filter(|t| t.len() >= 3).cloned().collect();
    shared.sort();
    shared.truncate(8);
    shared
}

fn deterministic_bridge_id(tenant_id: &str, a_id: &str, b_id: &str) -> String {
    let (lo, hi) = if a_id <= b_id { (a_id, b_id) } else { (b_id, a_id) };
    let mut h = Sha256::new();
    h.update(tenant_id.as_bytes());
    h.update(b":");
    h.update(lo.as_bytes());
    h.update(b":");
    h.update(hi.as_bytes());
    format!("brg_{}", &hex::encode(h.finalize())[..16])
}

fn select_anchors<'a>(
    actors: &[&'a EngramActor],
    anchor_ids: &[String],
    cluster_map: &HashMap<String, usize>,
) -> Vec<&'a EngramActor> {
    if !anchor_ids.is_empty() {
        let wanted: HashSet<&str> = anchor_ids.iter().map(|s| s.as_str()).collect();
        return actors
            .iter()
            .copied()
            .filter(|a| wanted.contains(a.id.as_str()))
            .take(MAX_ANCHORS)
            .collect();
    }
    let mut chosen = Vec::new();
    let mut seen_clusters = HashSet::new();
    for &a in actors {
        let cid = *cluster_map.get(&a.id).unwrap_or(&0);
        if seen_clusters.insert(cid) {
            chosen.push(a);
            if chosen.len() >= MAX_ANCHORS {
                return chosen;
            }
        }
    }
    for &a in actors {
        if !chosen.iter().any(|c| c.id == a.id) {
            chosen.push(a);
            if chosen.len() >= MAX_ANCHORS {
                break;
            }
        }
    }
    chosen
}

fn score_candidates_against_anchor(
    anchor: &EngramActor,
    candidates: &[&EngramActor],
    bridge: &BloodBridge,
) -> (Vec<f64>, &'static str) {
    if bridge.is_blood_available() && !candidates.is_empty() {
        let docs_i8: Vec<Vec<i8>> = candidates.iter().map(|c| c.quantized.values.clone()).collect();
        let (scores, eng) = bridge.batch_cosine_i8(&anchor.quantized.values, &docs_i8, true);
        if eng == "blood" && scores.len() == candidates.len() {
            return (scores, "blood");
        }
    }
    let fallback = candidates
        .iter()
        .map(|c| cosine_f32(&anchor.embedding, &c.embedding) as f64)
        .collect();
    (fallback, "rust")
}

#[allow(clippy::too_many_arguments)]
fn build_bridge_candidate(
    node: &HiveNode,
    tenant_label: &str,
    anchor: &EngramActor,
    other: &EngramActor,
    raw_cos: f64,
    graph_distance: usize,
    src_cluster: usize,
    dst_cluster: usize,
    cluster_labels: &HashMap<usize, String>,
    mode_filter: Option<&str>,
    min_score: f64,
) -> Option<SerendipityBridge> {
    let shared = shared_stemmed_terms(anchor, other);
    let cos_norm = ((raw_cos + 1.0) * 0.5).clamp(0.0, 1.0);
    let lex_bonus = (shared.len() as f64 / 8.0).clamp(0.0, 1.0);
    let dist_bonus = ((graph_distance.min(6) as f64) / 6.0).clamp(0.0, 1.0);
    let pher_a = anchor
        .edges
        .iter()
        .map(|e| node.stigmergy.edge_strength(&anchor.id, &e.target_id) as f64)
        .fold(0.0_f64, f64::max);
    let pher_b = other
        .edges
        .iter()
        .map(|e| node.stigmergy.edge_strength(&other.id, &e.target_id) as f64)
        .fold(0.0_f64, f64::max);
    let pher_bonus = (1.0 - (-(pher_a + pher_b) * 0.5).exp()).clamp(0.0, 1.0);

    let is_unblock = (is_blocker_text(&anchor.content)
        && is_capability_text(&other.content)
        && other.created_at >= anchor.created_at)
        || (is_blocker_text(&other.content)
            && is_capability_text(&anchor.content)
            && anchor.created_at >= other.created_at);

    let mode = if is_unblock {
        "unblock"
    } else if src_cluster != dst_cluster || graph_distance >= 3 {
        "bridge"
    } else {
        "resurface"
    };
    if mode_filter.is_some_and(|mf| mf != "all" && mf != mode) {
        return None;
    }

    let mut score = 0.45 * cos_norm + 0.25 * lex_bonus + 0.20 * dist_bonus + 0.10 * pher_bonus;
    if is_unblock {
        score += 0.20;
    }
    if src_cluster != dst_cluster {
        score += 0.05;
    }
    score = score.clamp(0.0, 1.0);
    if score < min_score || (shared.is_empty() && raw_cos < 0.25) {
        return None;
    }

    let src_label = cluster_labels.get(&src_cluster).cloned().unwrap_or_else(|| format!("Cluster {src_cluster}"));
    let dst_label = cluster_labels.get(&dst_cluster).cloned().unwrap_or_else(|| format!("Cluster {dst_cluster}"));
    let title = match mode {
        "unblock" => format!("Potential unblock between {src_label} and {dst_label}"),
        _ if src_cluster != dst_cluster => format!("Potential bridge between {src_label} and {dst_label}"),
        _ => format!("Resurfaced connection in {src_label}"),
    };

    Some(SerendipityBridge {
        id: deterministic_bridge_id(tenant_label, &anchor.id, &other.id),
        mode: mode.to_string(),
        score,
        graph_distance,
        source_cluster: src_cluster,
        target_cluster: dst_cluster,
        shared_terms: shared.clone(),
        title,
        summary: format!(
            "Grounded similarity across clusters {src_label} and {dst_label} (graph distance {graph_distance}); compatibility remains unverified."
        ),
        why_now: format!(
            "Engrams {} and {} share {} domain terms with {:.2} cosine similarity across graph distance {graph_distance}.",
            anchor.id, other.id, shared.len(), raw_cos.max(0.0)
        ),
        limitations: vec![
            "Deterministic static bridge discovery: no LLM verified semantic compatibility.".into(),
            "Source quotes establish provenance only, not truth or safety.".into(),
        ],
        evidence: vec![
            SerendipityEvidence {
                engram_id: anchor.id.clone(),
                quote: redact_for_serving(&anchor.content).chars().take(400).collect(),
                content_sha256: sha256_hex_str(&anchor.content),
                tier: anchor.tier.as_str().to_string(),
            },
            SerendipityEvidence {
                engram_id: other.id.clone(),
                quote: redact_for_serving(&other.content).chars().take(400).collect(),
                content_sha256: sha256_hex_str(&other.content),
                tier: other.tier.as_str().to_string(),
            },
        ],
    })
}

pub fn discover_serendipity_bridges(
    node: &mut HiveNode,
    bridge: &BloodBridge,
    tenant_scope: Option<&str>,
    req: &SerendipityDiscoverRequest,
    mode_filter: Option<&str>,
    min_score: f64,
) -> SerendipityResponse {
    let tenant_label = tenant_scope.unwrap_or("default").to_string();
    let max_bridges = req.limit.clamp(1, MAX_BRIDGES);
    let min_dist = req.min_bridge_distance.max(1);

    let mut actors: Vec<&EngramActor> = node
        .engrams
        .values()
        .filter(|a| eligible_for_serendipity(a, tenant_scope))
        .collect();
    actors.sort_by(|a, b| {
        b.q_value
            .total_cmp(&a.q_value)
            .then_with(|| b.last_activated_at.cmp(&a.last_activated_at))
            .then_with(|| a.id.cmp(&b.id))
    });

    if actors.len() < 2 {
        return SerendipityResponse {
            generated_at: Utc::now().to_rfc3339(),
            tenant_id: tenant_label,
            engine: "rust".into(),
            enqueued_inbox_ids: Vec::new(),
            bridges: Vec::new(),
        };
    }

    let (cluster_map, cluster_labels) = assign_clusters(&actors);
    let adj = build_undirected_adj(&actors, &cluster_map);
    let anchors = select_anchors(&actors, &req.anchor_ids, &cluster_map);

    let mut engine = "rust".to_string();
    let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
    let mut bridges: Vec<SerendipityBridge> = Vec::new();

    for anchor in &anchors {
        let dists = bfs_distance(&adj, &anchor.id, 6);
        let src_cluster = *cluster_map.get(&anchor.id).unwrap_or(&0);
        let candidates: Vec<&EngramActor> = actors
            .iter()
            .copied()
            .filter(|other| other.id != anchor.id)
            .take(MAX_NEIGHBORS_PER_ANCHOR * 3)
            .collect();
        let (cos_scores, eng) = score_candidates_against_anchor(anchor, &candidates, bridge);
        if eng == "blood" {
            engine = "blood".to_string();
        }
        let mut ranked: Vec<(usize, f64)> = cos_scores.into_iter().enumerate().collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        for (cidx, raw_cos) in ranked.into_iter().take(MAX_NEIGHBORS_PER_ANCHOR) {
            let other = candidates[cidx];
            let pair = if anchor.id <= other.id {
                (anchor.id.clone(), other.id.clone())
            } else {
                (other.id.clone(), anchor.id.clone())
            };
            if !seen_pairs.insert(pair) {
                continue;
            }
            let dist = dists.get(&other.id).copied().unwrap_or(6);
            if dist < min_dist {
                continue;
            }
            let dst_cluster = *cluster_map.get(&other.id).unwrap_or(&0);
            if let Some(brg) = build_bridge_candidate(
                node, &tenant_label, anchor, other, raw_cos, dist, src_cluster, dst_cluster,
                &cluster_labels, mode_filter, min_score,
            ) {
                bridges.push(brg);
            }
        }
    }

    bridges.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    bridges.truncate(max_bridges);

    let now = now_unix_secs();
    let mut enqueued_inbox_ids = Vec::new();
    for brg in &bridges {
        if let Some(store) = &node.store {
            let _ = store.upsert_cortex_serendipity_bridge(&tenant_label, brg, now);
        }
        if req.enqueue_to_inbox {
            let eids: Vec<String> = brg.evidence.iter().map(|e| e.engram_id.clone()).collect();
            let payload = serde_json::to_value(brg).unwrap_or(serde_json::json!({}));
            if let Ok(item) = enqueue_inbox_item(
                node, &tenant_label, "discovery", &brg.id, &brg.title, &brg.why_now,
                brg.score, eids, payload,
            ) {
                enqueued_inbox_ids.push(item.id);
            }
        }
    }
    if !bridges.is_empty() {
        node.events.push(HiveEvent::SerendipityDiscovered { bridge_count: bridges.len() });
    }

    SerendipityResponse {
        generated_at: Utc::now().to_rfc3339(),
        tenant_id: tenant_label,
        engine,
        enqueued_inbox_ids,
        bridges,
    }
}

#[cfg(test)]
mod tests;
