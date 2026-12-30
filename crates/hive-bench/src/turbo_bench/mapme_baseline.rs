use std::collections::{HashMap, HashSet};

use hive_core::{cosine_f32, EdgeType, Embedder, HiveNode, LocalHashEmbedder, MemoryTier};

fn is_valid_engram(node: &HiveNode, id: &str) -> bool {
    node.engrams.get(id).is_some_and(|a| {
        a.is_active
            && a.deleted_at.is_none()
            && !a.quarantined
            && !a.provenance.revoked
            && a.superseded_by.is_none()
            && a.tier != MemoryTier::Archived
    })
}

fn build_unweighted_adj(
    node: &HiveNode,
    seeds: &[(String, f64)],
) -> (HashMap<String, Vec<String>>, usize) {
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    let mut visited: HashSet<String> = seeds.iter().map(|(id, _)| id.clone()).collect();
    let mut frontier: Vec<String> = seeds.iter().map(|(id, _)| id.clone()).collect();

    for _ in 0..2 {
        let mut next_f = Vec::new();
        for u in &frontier {
            let Some(a) = node.engrams.get(u) else { continue };
            let nbs: Vec<String> = a
                .edges
                .iter()
                .filter(|ed| ed.edge_type != EdgeType::Contradicts && is_valid_engram(node, &ed.target_id))
                .map(|ed| ed.target_id.clone())
                .collect();
            for v in &nbs {
                if visited.insert(v.clone()) {
                    next_f.push(v.clone());
                }
            }
            if !nbs.is_empty() {
                adj.insert(u.clone(), nbs);
            }
        }
        frontier = next_f;
    }
    (adj, visited.len())
}

fn step_unweighted_ppr(
    r: &HashMap<String, f64>,
    adj: &HashMap<String, Vec<String>>,
    s_vec: &HashMap<String, f64>,
    cap: usize,
) -> HashMap<String, f64> {
    let d = 0.85_f64;
    let mut next_r: HashMap<String, f64> = HashMap::with_capacity(cap);
    let mut dangling = 0.0;
    for (u, &mass) in r {
        if let Some(nbs) = adj.get(u) {
            let share = d * mass / (nbs.len() as f64);
            for v in nbs {
                *next_r.entry(v.clone()).or_insert(0.0) += share;
            }
        } else {
            dangling += mass;
        }
    }
    let tele = (1.0 - d) + d * dangling;
    for (sid, &sw) in s_vec {
        *next_r.entry(sid.clone()).or_insert(0.0) += tele * sw;
    }
    next_r
}

fn run_unweighted_ppr(node: &HiveNode, seeds: &[(String, f64)]) -> HashMap<String, f64> {
    let (adj, cap) = build_unweighted_adj(node, seeds);
    if adj.is_empty() || seeds.is_empty() {
        return HashMap::new();
    }
    let seed_sum: f64 = seeds.iter().map(|(_, w)| w.max(1e-6)).sum::<f64>().max(1e-9);
    let s_vec: HashMap<String, f64> = seeds
        .iter()
        .map(|(id, w)| (id.clone(), w.max(1e-6) / seed_sum))
        .collect();
    let mut r = s_vec.clone();
    for _ in 0..20 {
        r = step_unweighted_ppr(&r, &adj, &s_vec, cap);
    }
    let max_r = r.values().copied().fold(0.0_f64, f64::max);
    if max_r <= 1e-12 {
        return HashMap::new();
    }
    r.into_iter()
        .filter_map(|(k, v)| {
            let norm = (v / max_r).clamp(0.0, 1.0);
            (norm > 1e-6).then_some((k, norm))
        })
        .collect()
}

/// Faithful clean-room implementation of the 5-signal availability-renormalized
/// linear blend documented in `docs/reverse-engineering/mapme-dossier.md` §§2.1–2.5.
pub fn run_mapme_5signal_baseline(
    node: &HiveNode,
    embedder: &LocalHashEmbedder,
    query: &str,
    now_ref: i64,
) -> Vec<String> {
    let qv = embedder.embed(query);
    let vec_hits: Vec<(String, f64)> = node
        .turbo_index
        .search_vector(&qv, Some("default"), 100)
        .into_iter()
        .filter(|(id, _)| is_valid_engram(node, id))
        .take(50)
        .collect();
    let bm25_hits: Vec<(String, f64)> = node
        .turbo_index
        .search_bm25_plus(query, Some("default"), 100)
        .into_iter()
        .filter(|(id, _)| is_valid_engram(node, id))
        .take(50)
        .collect();

    let vec_map: HashMap<String, f64> = vec_hits
        .iter()
        .map(|(id, cos)| (id.clone(), ((cos + 1.0) * 0.5).clamp(0.0, 1.0)))
        .collect();
    let max_bm = bm25_hits.iter().map(|(_, s)| *s).fold(0.0_f64, f64::max).max(1e-9);
    let bm_map: HashMap<String, f64> = bm25_hits
        .iter()
        .map(|(id, s)| (id.clone(), (s / max_bm).clamp(0.0, 1.0)))
        .collect();

    let mut seed_scores: HashMap<String, f64> = HashMap::new();
    for (id, &s) in &bm_map { *seed_scores.entry(id.clone()).or_insert(0.0) += s * 0.5; }
    for (id, &s) in &vec_map { *seed_scores.entry(id.clone()).or_insert(0.0) += s * 0.5; }
    let mut seeds: Vec<(String, f64)> = seed_scores.into_iter().collect();
    seeds.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    seeds.truncate(5);

    let ppr_map = run_unweighted_ppr(node, &seeds);

    let mut union_ids: HashSet<String> = HashSet::new();
    union_ids.extend(vec_hits.iter().map(|(id, _)| id.clone()));
    union_ids.extend(bm25_hits.iter().map(|(id, _)| id.clone()));
    union_ids.extend(ppr_map.keys().cloned());

    let w_v: f64 = if !vec_hits.is_empty() { 0.45 } else { 0.0 };
    let w_b: f64 = if !bm25_hits.is_empty() { 0.30 } else { 0.0 };
    let w_g: f64 = if !ppr_map.is_empty() { 0.15 } else { 0.0 };
    let w_sum: f64 = (w_v + w_b + w_g + 0.10).max(1e-9);
    let (wv, wb, wg, wr, wp) = (w_v / w_sum, w_b / w_sum, w_g / w_sum, 0.05 / w_sum, 0.05 / w_sum);

    let mut scored: Vec<(String, f64)> = union_ids
        .into_iter()
        .filter_map(|id| {
            let a = node.engrams.get(&id)?;
            if !is_valid_engram(node, &id) {
                return None;
            }
            let vs = vec_map.get(&id).copied().unwrap_or_else(|| {
                ((cosine_f32(&qv, &a.embedding) as f64 + 1.0) * 0.5).clamp(0.0, 1.0)
            });
            let bs = bm_map.get(&id).copied().unwrap_or(0.0);
            let gs = ppr_map.get(&id).copied().unwrap_or(0.0);
            let rs = 0.5_f64.powf(((now_ref - a.last_activated_at).max(0) as f64) / (90.0 * 86_400.0)).clamp(0.0, 1.0);
            let is_prov = !matches!(a.tier, MemoryTier::Long | MemoryTier::Perm) && !a.tier_locked;
            let damp = if is_prov && (now_ref - a.created_at) > 30 * 86_400 { 0.7 } else { 1.0 };
            Some((id, (wv * vs + wb * bs + wg * gs + wr * rs + wp * 0.5) * damp))
        })
        .collect();

    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    scored.into_iter().take(10).map(|(id, _)| id).collect()
}
