use std::collections::{HashMap, HashSet, VecDeque};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::blood_bridge::BloodBridge;
use crate::credential_guard::{contains_secret, redact_for_serving};
use crate::embeddings::{cosine_f32, light_stem, tokenize};
use crate::engram::{sha256_hex_str, EngramActor};
use crate::graph_layout::assign_clusters;
use crate::inbox::enqueue_inbox_item;
use crate::node::HiveNode;
use crate::types::{now_unix_secs, HiveEvent, MemoryTier};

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

fn is_blocker_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "blocked",
        "blocker",
        "bottleneck",
        "gap",
        "missing",
        "stalled",
        "failing",
        "limitation",
        "cannot",
        "slow",
        "issue",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_capability_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "built",
        "enable",
        "enabled",
        "implement",
        "implemented",
        "support",
        "solved",
        "accelerated",
        "ready",
        "shipped",
        "optimized",
        "solver",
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
    // Fail-closed credential gate: never surface secret-bearing engrams in serendipity bridges.
    if contains_secret(&actor.content) {
        return false;
    }
    true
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
            let cb = cluster_map.get(&ed.target_id).copied();
            // Weak cross-cluster auto-associate edges (< 0.55) do not collapse bridge distance,
            // allowing serendipity to surface both disconnected AND weakly linked cluster bridges.
            if ca != cb && ed.weight < 0.55 {
                continue;
            }
            adj.entry(a.id.clone()).or_default().push(ed.target_id.clone());
            adj.entry(ed.target_id.clone()).or_default().push(a.id.clone());
        }
    }
    adj
}

fn bfs_distance(adj: &HashMap<String, Vec<String>>, start: &str, max_depth: usize) -> HashMap<String, usize> {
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
    for t in &a.tags {
        set_a.insert(light_stem(&t.to_ascii_lowercase()));
    }
    let mut set_b: HashSet<String> = tokenize(&b.content).into_iter().map(|t| light_stem(&t)).collect();
    for t in &b.tags {
        set_b.insert(light_stem(&t.to_ascii_lowercase()));
    }
    let mut shared: Vec<String> = set_a
        .intersection(&set_b)
        .filter(|t| t.len() >= 3)
        .cloned()
        .collect();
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
    let hex_d = hex::encode(h.finalize());
    format!("brg_{}", &hex_d[..16])
}

/// Discovers cross-cluster bridges locally without any outbound network or LLM call.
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

    // Select bounded anchors (up to MAX_ANCHORS = 4).
    let anchors: Vec<&EngramActor> = if !req.anchor_ids.is_empty() {
        let wanted: HashSet<&str> = req.anchor_ids.iter().map(|s| s.as_str()).collect();
        actors
            .iter()
            .copied()
            .filter(|a| wanted.contains(a.id.as_str()))
            .take(MAX_ANCHORS)
            .collect()
    } else {
        // Pick up to MAX_ANCHORS representatives across distinct clusters first.
        let mut chosen = Vec::new();
        let mut seen_clusters = HashSet::new();
        for a in &actors {
            let cid = *cluster_map.get(&a.id).unwrap_or(&0);
            if seen_clusters.insert(cid) {
                chosen.push(*a);
                if chosen.len() >= MAX_ANCHORS {
                    break;
                }
            }
        }
        if chosen.len() < MAX_ANCHORS {
            for a in &actors {
                if !chosen.iter().any(|c| c.id == a.id) {
                    chosen.push(*a);
                    if chosen.len() >= MAX_ANCHORS {
                        break;
                    }
                }
            }
        }
        chosen
    };

    let mut engine = "rust".to_string();
    let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
    let mut bridges: Vec<SerendipityBridge> = Vec::new();

    for anchor in &anchors {
        let dists = bfs_distance(&adj, &anchor.id, 6);
        let src_cluster = *cluster_map.get(&anchor.id).unwrap_or(&0);

        // Score bounded neighbor candidates (prefer Blood batch_cosine_i8 when available).
        let candidates: Vec<&EngramActor> = actors
            .iter()
            .copied()
            .filter(|other| other.id != anchor.id)
            .take(MAX_NEIGHBORS_PER_ANCHOR * 3)
            .collect();

        let cos_scores: Vec<f64> = if bridge.is_blood_available() && !candidates.is_empty() {
            let q_i8 = &anchor.quantized.values;
            let docs_i8: Vec<Vec<i8>> = candidates.iter().map(|c| c.quantized.values.clone()).collect();
            let (scores, eng) = bridge.batch_cosine_i8(q_i8, &docs_i8, true);
            if eng == "blood" && scores.len() == candidates.len() {
                engine = "blood".to_string();
                scores
            } else {
                candidates
                    .iter()
                    .map(|c| cosine_f32(&anchor.embedding, &c.embedding) as f64)
                    .collect()
            }
        } else {
            candidates
                .iter()
                .map(|c| cosine_f32(&anchor.embedding, &c.embedding) as f64)
                .collect()
        };

        let mut ranked_cands: Vec<(usize, f64)> = cos_scores.into_iter().enumerate().collect();
        ranked_cands.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        for (cidx, raw_cos) in ranked_cands.into_iter().take(MAX_NEIGHBORS_PER_ANCHOR) {
            let other = candidates[cidx];
            let pair_key = if anchor.id <= other.id {
                (anchor.id.clone(), other.id.clone())
            } else {
                (other.id.clone(), anchor.id.clone())
            };
            if !seen_pairs.insert(pair_key) {
                continue;
            }

            let dst_cluster = *cluster_map.get(&other.id).unwrap_or(&0);
            // Disconnected pairs receive graph_distance = 6 (strong cross-cluster bridge).
            let graph_distance = dists.get(&other.id).copied().unwrap_or(6);
            if graph_distance < min_dist {
                continue;
            }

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

            if let Some(mf) = mode_filter {
                if mf != "all" && mf != mode {
                    continue;
                }
            }

            let mut score = 0.45 * cos_norm
                + 0.25 * lex_bonus
                + 0.20 * dist_bonus
                + 0.10 * pher_bonus;
            if is_unblock {
                score += 0.20;
            }
            if src_cluster != dst_cluster {
                score += 0.05;
            }
            score = score.clamp(0.0, 1.0);

            if score < min_score || (shared.is_empty() && raw_cos < 0.25) {
                continue;
            }

            let src_label = cluster_labels
                .get(&src_cluster)
                .cloned()
                .unwrap_or_else(|| format!("Cluster {src_cluster}"));
            let dst_label = cluster_labels
                .get(&dst_cluster)
                .cloned()
                .unwrap_or_else(|| format!("Cluster {dst_cluster}"));

            let brg_id = deterministic_bridge_id(&tenant_label, &anchor.id, &other.id);
            let title = if mode == "unblock" {
                format!("Potential unblock between {src_label} and {dst_label}")
            } else if src_cluster != dst_cluster {
                format!("Potential bridge between {src_label} and {dst_label}")
            } else {
                format!("Resurfaced connection in {src_label}")
            };

            let summary = format!(
                "Grounded similarity across clusters {} and {} (graph distance {}); compatibility remains unverified.",
                src_label, dst_label, graph_distance
            );
            let why_now = format!(
                "Engrams {} and {} share {} domain terms with {:.2} cosine similarity across graph distance {}.",
                anchor.id,
                other.id,
                shared.len(),
                raw_cos.max(0.0),
                graph_distance
            );

            let evidence = vec![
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
            ];

            bridges.push(SerendipityBridge {
                id: brg_id,
                mode: mode.to_string(),
                score,
                graph_distance,
                source_cluster: src_cluster,
                target_cluster: dst_cluster,
                shared_terms: shared,
                title,
                summary,
                why_now,
                limitations: vec![
                    "Deterministic static bridge discovery: no LLM verified semantic compatibility."
                        .into(),
                    "Source quotes establish provenance only, not truth or safety.".into(),
                ],
                evidence,
            });
        }
    }

    bridges.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    bridges.truncate(max_bridges);

    // Persist discovered bridges & optionally enqueue into Review Inbox.
    let now = now_unix_secs();
    let mut enqueued_inbox_ids = Vec::new();
    for brg in &bridges {
        if let Some(store) = &node.store {
            let _ = store.upsert_cortex_serendipity_bridge(&tenant_label, brg, now);
        }
        if req.enqueue_to_inbox {
            let eids: Vec<String> = brg.evidence.iter().map(|e| e.engram_id.clone()).collect();
            if let Ok(item) = enqueue_inbox_item(
                node,
                &tenant_label,
                "discovery",
                &brg.id,
                &brg.title,
                &brg.why_now,
                brg.score,
                eids,
                serde_json::to_value(brg).unwrap_or(serde_json::json!({})),
            ) {
                enqueued_inbox_ids.push(item.id);
            }
        }
    }

    if !bridges.is_empty() {
        node.events.push(HiveEvent::SerendipityDiscovered {
            bridge_count: bridges.len(),
        });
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
mod tests {
    use super::*;
    use crate::node::IngestRequest;
    use crate::types::MemoryKind;

    #[test]
    fn discovers_cross_cluster_bridge_and_skips_credentials() {
        let mut node = HiveNode::new_in_memory("test-serendipity");
        let a = node
            .ingest(IngestRequest {
                content: "Graph renderer is blocked by slow quadtree collision checks under high latency".into(),
                kind: MemoryKind::Task,
                tier: MemoryTier::Long,
                tags: vec!["ui-graph".into()],
                ..Default::default()
            })
            .unwrap()
            .id;
        let _b = node
            .ingest(IngestRequest {
                content: "Implemented native Blood quadtree Barnes-Hut solver reducing collision latency 10x".into(),
                kind: MemoryKind::Insight,
                tier: MemoryTier::Long,
                tags: vec!["blood-engine".into()],
                ..Default::default()
            })
            .unwrap()
            .id;
        let secret_id = node
            .ingest(IngestRequest {
                content: "Blocked quadtree secret token ghp_1234567890abcdefghij123456".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                tags: vec!["secrets".into()],
                ..Default::default()
            })
            .unwrap()
            .id;

        let bridge = BloodBridge::rust_only("unit-test");
        let resp = discover_serendipity_bridges(
            &mut node,
            &bridge,
            Some("default"),
            &SerendipityDiscoverRequest {
                anchor_ids: vec![a],
                limit: 10,
                min_bridge_distance: 2,
                enqueue_to_inbox: true,
                tenant_id: None,
            },
            None,
            0.35,
        );
        assert!(!resp.bridges.is_empty());
        assert_eq!(resp.bridges[0].mode, "unblock");
        assert!(!resp.enqueued_inbox_ids.is_empty());
        // Secret-bearing engram must never appear in evidence.
        for b in &resp.bridges {
            for ev in &b.evidence {
                assert_ne!(ev.engram_id, secret_id);
            }
        }
    }
}
