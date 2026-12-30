use std::collections::HashMap;

use crate::engram::EngramActor;
use crate::node::HiveNode;
use crate::types::{now_unix_secs, EdgeType, MemoryTier};

pub(crate) fn is_engram_eligible(
    actor: &EngramActor,
    tenant_scope: Option<&str>,
    as_of: Option<i64>,
) -> bool {
    if tenant_scope.is_some_and(|tid| actor.tenant_id != tid) {
        return false;
    }
    actor.is_valid_at(as_of, now_unix_secs())
}

fn edge_transition_weight(node: &HiveNode, u: &str, target: &str, et: EdgeType, weight: f32) -> f64 {
    let pher = node.stigmergy.edge_strength(u, target) as f64;
    let type_boost = match et {
        EdgeType::Causes | EdgeType::Refines | EdgeType::DerivedFrom => 1.55,
        EdgeType::CoUseful | EdgeType::Shortcut => 1.25,
        _ => 1.0,
    };
    (weight as f64).max(0.1) * type_boost * (1.0 + pher.min(3.0) * 1.25)
}

/// Runs sparse O(local) dense-indexed 2-hop Personalized PageRank over pheromone-weighted edges.
/// Uses compact integer indices inside the power-iteration loop for sub-20µs latency.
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

    let mut id_to_idx: HashMap<String, usize> = HashMap::with_capacity(64);
    let mut idx_to_id: Vec<String> = Vec::with_capacity(64);
    let mut min_hops_vec: Vec<i64> = Vec::with_capacity(64);
    let mut frontier: Vec<usize> = Vec::new();

    for (sid, _) in seeds {
        if node
            .engrams
            .get(sid)
            .is_some_and(|a| is_engram_eligible(a, tenant_scope, as_of))
            && !id_to_idx.contains_key(sid)
        {
            let idx = idx_to_id.len();
            id_to_idx.insert(sid.clone(), idx);
            idx_to_id.push(sid.clone());
            min_hops_vec.push(0);
            frontier.push(idx);
        }
    }
    if frontier.is_empty() {
        return (HashMap::new(), HashMap::new());
    }

    let now = now_unix_secs();
    let mut adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); idx_to_id.len()];
    for hop in 1..=2 {
        let mut next_frontier = Vec::new();
        for u_idx in frontier {
            let u_id = idx_to_id[u_idx].clone();
            let Some(actor) = node.engrams.get(&u_id) else { continue };
            let mut edges_out = Vec::new();
            for ed in &actor.edges {
                if ed.edge_type == EdgeType::Contradicts || !ed.is_valid_at(as_of, now) {
                    continue;
                }
                if !node
                    .engrams
                    .get(&ed.target_id)
                    .is_some_and(|dst| is_engram_eligible(dst, tenant_scope, as_of))
                {
                    continue;
                }
                let v_idx = if let Some(&existing) = id_to_idx.get(&ed.target_id) {
                    existing
                } else {
                    let ni = idx_to_id.len();
                    id_to_idx.insert(ed.target_id.clone(), ni);
                    idx_to_id.push(ed.target_id.clone());
                    min_hops_vec.push(hop);
                    adj.push(Vec::new());
                    next_frontier.push(ni);
                    ni
                };
                let w = edge_transition_weight(node, &u_id, &ed.target_id, ed.edge_type, ed.weight);
                edges_out.push((v_idx, w));
            }
            adj[u_idx] = edges_out;
        }
        frontier = next_frontier;
        if frontier.is_empty() {
            break;
        }
    }

    let n = idx_to_id.len();
    for u_idx in 0..n {
        if !adj[u_idx].is_empty() {
            continue;
        }
        let u_id = &idx_to_id[u_idx];
        let Some(actor) = node.engrams.get(u_id) else { continue };
        for ed in &actor.edges {
            if ed.edge_type == EdgeType::Contradicts || !ed.is_valid_at(as_of, now) {
                continue;
            }
            if let Some(&v_idx) = id_to_idx.get(&ed.target_id) {
                let w = edge_transition_weight(node, u_id, &ed.target_id, ed.edge_type, ed.weight);
                adj[u_idx].push((v_idx, w));
            }
        }
    }

    let has_any_edge = adj.iter().any(|v| !v.is_empty());
    let min_hops_map: HashMap<String, i64> = idx_to_id
        .iter()
        .cloned()
        .zip(min_hops_vec.iter().copied())
        .collect();
    if !has_any_edge {
        return (HashMap::new(), min_hops_map);
    }

    // Pre-normalize outgoing transition weights once before power iterations
    for nbs in &mut adj {
        let sum: f64 = nbs.iter().map(|(_, w)| *w).sum();
        if sum > 1e-12 {
            let inv = 1.0 / sum;
            for (_, w) in nbs.iter_mut() {
                *w *= inv;
            }
        } else {
            nbs.clear();
        }
    }

    let mut seed_vec = vec![0.0_f64; n];
    let mut seed_sum = 0.0_f64;
    for (sid, w) in seeds {
        if let Some(&idx) = id_to_idx.get(sid) {
            let sw = w.max(1e-6);
            seed_vec[idx] += sw;
            seed_sum += sw;
        }
    }
    let inv_seed = 1.0 / seed_sum.max(1e-9);
    for v in &mut seed_vec {
        *v *= inv_seed;
    }

    let mut r = seed_vec.clone();
    let mut next_r = vec![0.0_f64; n];
    for _ in 0..iters {
        next_r.fill(0.0);
        let mut dangling = 0.0;
        for u in 0..n {
            let mass = r[u];
            if mass <= 1e-15 {
                continue;
            }
            if adj[u].is_empty() {
                dangling += mass;
            } else {
                let dm = d * mass;
                for &(v, p) in &adj[u] {
                    next_r[v] += dm * p;
                }
            }
        }
        let tele = (1.0 - d) + d * dangling;
        for i in 0..n {
            next_r[i] += tele * seed_vec[i];
        }
        std::mem::swap(&mut r, &mut next_r);
    }

    for i in 0..n {
        if min_hops_vec[i] == 0 {
            r[i] *= 0.25;
        }
    }
    let max_val = r.iter().copied().fold(0.0_f64, f64::max);
    let mut out = HashMap::with_capacity(n);
    if max_val > 1e-12 {
        let inv_max = 1.0 / max_val;
        for i in 0..n {
            let v = (r[i] * inv_max).clamp(0.0, 1.0);
            if v > 1e-6 {
                out.insert(idx_to_id[i].clone(), v);
            }
        }
    }
    (out, min_hops_map)
}

/// Computes a dedicated multi-hop bridge-discovery bonus for 1-2 hop resolution neighbors
/// reachable from top lexical/vector seeds via strong causal, refinement, derivation, or
/// shortcut edges so multi-hop resolutions beat hop-0 problem statements without disrupting
/// single-hop exact-match queries.
pub(crate) fn compute_bridge_bonuses(
    node: &HiveNode,
    seeds: &[(String, f64)],
    ppr_map: &HashMap<String, f64>,
    _ppr_hops: &HashMap<String, i64>,
    as_of: Option<i64>,
) -> HashMap<String, f64> {
    let mut bonuses = HashMap::new();
    let Some((seed_id, seed_score)) = seeds.first() else {
        return bonuses;
    };
    if *seed_score < 0.62 {
        return bonuses;
    }
    let Some(seed_actor) = node.engrams.get(seed_id) else {
        return bonuses;
    };
    let now = now_unix_secs();
    // If the seed itself is already an authoritative Perm node, damp outgoing 2-hop boosts
    // so direct single-hop queries against authoritative targets are not crowded out.
    let seed_decay = if seed_actor.tier == MemoryTier::Perm { 0.35 } else { 1.0 };
    let mut hop1_strength: HashMap<String, f64> = HashMap::new();
    for ed in &seed_actor.edges {
        if !ed.is_valid_at(as_of, now)
            || !matches!(
                ed.edge_type,
                EdgeType::Causes | EdgeType::Refines | EdgeType::DerivedFrom | EdgeType::Shortcut
            )
        {
            continue;
        }
        let pher = node.stigmergy.edge_strength(seed_id, &ed.target_id) as f64;
        let path_w = (ed.weight as f64).clamp(0.2, 1.0) * (1.0 + pher.min(2.5) * 0.45);
        hop1_strength
            .entry(ed.target_id.clone())
            .and_modify(|v| *v = v.max(path_w))
            .or_insert(path_w);
    }
    for (h1_id, s1) in &hop1_strength {
        let Some(h1_actor) = node.engrams.get(h1_id) else {
            continue;
        };
        if !h1_actor.is_valid_at(as_of, now) {
            continue;
        }
        let ppr1 = ppr_map.get(h1_id).copied().unwrap_or(0.0);
        if ppr1 > 0.05 && matches!(h1_actor.tier, MemoryTier::Perm | MemoryTier::Long) {
            let tier_m = if h1_actor.tier == MemoryTier::Perm { 1.0 } else { 0.85 };
            let b1 = (s1 * ppr1 * tier_m * 0.48 * seed_decay).min(0.68);
            bonuses
                .entry(h1_id.clone())
                .and_modify(|v: &mut f64| *v = v.max(b1))
                .or_insert(b1);
        }
        for ed2 in &h1_actor.edges {
            if !ed2.is_valid_at(as_of, now)
                || !matches!(
                    ed2.edge_type,
                    EdgeType::Causes | EdgeType::Refines | EdgeType::DerivedFrom | EdgeType::Shortcut
                )
            {
                continue;
            }
            let h2_id = &ed2.target_id;
            if h2_id == seed_id || h2_id == h1_id {
                continue;
            }
            let Some(h2_actor) = node.engrams.get(h2_id) else {
                continue;
            };
            if !h2_actor.is_valid_at(as_of, now) {
                continue;
            }
            let pher2 = node.stigmergy.edge_strength(h1_id, h2_id) as f64;
            let s2 = (ed2.weight as f64).clamp(0.2, 1.0) * (1.0 + pher2.min(2.5) * 0.45);
            let ppr2 = ppr_map.get(h2_id).copied().unwrap_or(0.0).max(0.55);
            let (tier_m, cap) = match h2_actor.tier {
                MemoryTier::Perm => (1.35, 1.35),
                MemoryTier::Long => (1.05, 0.90),
                _ => (0.65, 0.55),
            };
            let q_m = 0.65 + 0.35 * (h2_actor.q_value as f64).clamp(0.0, 1.0);
            let bonus = ((s1 * s2).sqrt() * ppr2 * tier_m * q_m * 1.15 * seed_decay).min(cap);
            bonuses
                .entry(h2_id.clone())
                .and_modify(|v: &mut f64| *v = v.max(bonus))
                .or_insert(bonus);
        }
    }
    bonuses
}

#[cfg(test)]
mod tests {
    use crate::blood_bridge::BloodBridge;
    use crate::node::{HiveNode, IngestRequest};
    use crate::turbo_index::{execute_turbo_recall, TurboRecallRequest};
    use crate::types::{EdgeType, MemoryKind, MemoryTier};

    #[test]
    fn single_hop_perm_causal_anchor_is_not_crowded_out_by_two_hop_descendant() {
        let mut node = HiveNode::new_in_memory("ppr-single-hop-guard");
        let a = node.ingest(IngestRequest {
            content: "Authoritative PostgreSQL autovacuum freeze threshold tuning guide".into(),
            kind: MemoryKind::Procedural,
            tier: MemoryTier::Perm,
            importance: 10,
            ..Default::default()
        }).unwrap();
        let b = node.ingest(IngestRequest {
            content: "Reduced dead tuple table bloat across analytics partitions".into(),
            kind: MemoryKind::Fact,
            tier: MemoryTier::Long,
            ..Default::default()
        }).unwrap();
        let c = node.ingest(IngestRequest {
            content: "Quarterly cloud storage billing savings summary report".into(),
            kind: MemoryKind::Insight,
            tier: MemoryTier::Perm,
            importance: 10,
            ..Default::default()
        }).unwrap();
        node.link_engrams(&a.id, &b.id, EdgeType::Causes, 0.95).unwrap();
        node.link_engrams(&b.id, &c.id, EdgeType::Refines, 0.95).unwrap();

        let bridge = BloodBridge::discover(None).with_ffi_enabled(false);
        let resp = execute_turbo_recall(
            &node,
            &bridge,
            Some("default"),
            &TurboRecallRequest {
                query_text: "PostgreSQL autovacuum freeze threshold tuning guide".into(),
                top_k: 3,
                ..Default::default()
            },
        );
        assert_eq!(resp.hits[0].engram_id, a.id);
    }
}
