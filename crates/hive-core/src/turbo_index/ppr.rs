use std::collections::{HashMap, HashSet};

use crate::engram::EngramActor;
use crate::node::HiveNode;
use crate::types::{EdgeType, MemoryTier};

pub(crate) fn is_engram_eligible(
    actor: &EngramActor,
    tenant_scope: Option<&str>,
    as_of: Option<i64>,
) -> bool {
    if tenant_scope.is_some_and(|tid| actor.tenant_id != tid) || actor.provenance.revoked {
        return false;
    }
    if let Some(t) = as_of {
        actor.created_at <= t
            && !actor.deleted_at.is_some_and(|d| d <= t)
            && !actor.quarantined
    } else {
        actor.is_active
            && actor.deleted_at.is_none()
            && !actor.quarantined
            && actor.superseded_by.is_none()
            && actor.tier != MemoryTier::Archived
    }
}

fn edge_transition_weight(node: &HiveNode, u: &str, target: &str, et: EdgeType, weight: f32) -> f64 {
    let pher = node.stigmergy.edge_strength(u, target) as f64;
    let type_boost = match et {
        EdgeType::Causes | EdgeType::Refines | EdgeType::DerivedFrom => 1.45,
        EdgeType::CoUseful | EdgeType::Shortcut => 1.25,
        _ => 1.0,
    };
    (weight as f64).max(0.1) * type_boost * (1.0 + pher.min(3.0) * 1.2)
}

/// Runs sparse O(local) 2-hop Personalized PageRank over bidirectional pheromone-weighted edges.
/// Returns `(ppr_scores_normalized, min_hops_from_seeds)`.
pub fn run_personalized_pagerank(
    node: &HiveNode,
    seeds: &[(String, f64)],
    tenant_scope: Option<&str>,
    as_of: Option<i64>,
    damping: f64,
    iterations: usize,
) -> (HashMap<String, f64>, HashMap<String, i64>) {
    if seeds.is_empty() {
        return (HashMap::new(), HashMap::new());
    }
    let d = damping.clamp(0.1, 0.99);
    let iters = iterations.clamp(1, 50);

    let mut adj: HashMap<String, Vec<(String, f64)>> = HashMap::new();
    let mut min_hops: HashMap<String, i64> = HashMap::new();
    let mut frontier: Vec<String> = Vec::new();
    for (sid, _) in seeds {
        if node.engrams.get(sid).is_some_and(|a| is_engram_eligible(a, tenant_scope, as_of)) {
            min_hops.insert(sid.clone(), 0);
            frontier.push(sid.clone());
        }
    }
    if frontier.is_empty() {
        return (HashMap::new(), HashMap::new());
    }

    let mut visited: HashSet<String> = frontier.iter().cloned().collect();
    for hop in 1..=2 {
        let mut next_frontier = Vec::new();
        for u in &frontier {
            let Some(actor) = node.engrams.get(u) else { continue };
            let mut neighbors = Vec::new();
            for ed in &actor.edges {
                if ed.edge_type == EdgeType::Contradicts {
                    continue;
                }
                if node.engrams.get(&ed.target_id).is_some_and(|dst| is_engram_eligible(dst, tenant_scope, as_of)) {
                    let w = edge_transition_weight(node, u, &ed.target_id, ed.edge_type, ed.weight);
                    neighbors.push((ed.target_id.clone(), w));
                }
            }
            for (v, _) in &neighbors {
                if visited.insert(v.clone()) {
                    min_hops.insert(v.clone(), hop);
                    next_frontier.push(v.clone());
                }
            }
            if !neighbors.is_empty() {
                adj.insert(u.clone(), neighbors);
            }
        }
        frontier = next_frontier;
        if frontier.is_empty() {
            break;
        }
    }

    for u in &visited {
        if adj.contains_key(u) {
            continue;
        }
        let Some(actor) = node.engrams.get(u) else { continue };
        let neighbors: Vec<(String, f64)> = actor
            .edges
            .iter()
            .filter(|ed| visited.contains(&ed.target_id) && ed.edge_type != EdgeType::Contradicts)
            .map(|ed| (ed.target_id.clone(), edge_transition_weight(node, u, &ed.target_id, ed.edge_type, ed.weight)))
            .collect();
        if !neighbors.is_empty() {
            adj.insert(u.clone(), neighbors);
        }
    }

    if adj.is_empty() {
        return (HashMap::new(), min_hops);
    }

    let seed_sum: f64 = seeds
        .iter()
        .filter(|(id, _)| visited.contains(id))
        .map(|(_, w)| w.max(1e-6))
        .sum::<f64>()
        .max(1e-9);
    let mut seed_vec: HashMap<String, f64> = HashMap::new();
    for (id, w) in seeds {
        if visited.contains(id) {
            *seed_vec.entry(id.clone()).or_insert(0.0) += w.max(1e-6) / seed_sum;
        }
    }

    let mut r = seed_vec.clone();
    for _ in 0..iters {
        let mut next_r: HashMap<String, f64> = HashMap::with_capacity(visited.len());
        let mut dangling = 0.0;
        for (u, &mass) in &r {
            if let Some(nbs) = adj.get(u) {
                let w_sum: f64 = nbs.iter().map(|(_, w)| *w).sum();
                if w_sum > 1e-12 {
                    for (v, w) in nbs {
                        *next_r.entry(v.clone()).or_insert(0.0) += d * mass * (*w / w_sum);
                    }
                } else {
                    dangling += mass;
                }
            } else {
                dangling += mass;
            }
        }
        let tele = (1.0 - d) + d * dangling;
        for (sid, &sw) in &seed_vec {
            *next_r.entry(sid.clone()).or_insert(0.0) += tele * sw;
        }
        r = next_r;
    }

    for (id, val) in r.iter_mut() {
        if min_hops.get(id).copied() == Some(0) {
            *val *= 0.35;
        }
    }
    let max_val = r.values().copied().fold(0.0_f64, f64::max);
    if max_val > 1e-12 {
        for v in r.values_mut() {
            *v = (*v / max_val).clamp(0.0, 1.0);
        }
    }
    (r, min_hops)
}
