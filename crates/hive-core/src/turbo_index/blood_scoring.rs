use std::collections::HashMap;

use crate::blood_bridge::{BloodBridge, BloodRerankCandidate, BloodRerankWeights};
use crate::engram::EngramActor;
use crate::node::HiveNode;
use crate::types::MemoryTier;

use super::recall::{
    explicit_tag_match_bonus, tier_trust_weight, ScoredCandidate, PROVISIONAL_AGE_DAMP,
    PROVISIONAL_AGE_THRESHOLD_SECS, RECENCY_HALF_LIFE_SECS,
};
use super::types::TurboSignalWeights;

#[allow(clippy::too_many_arguments)]
pub(super) fn run_blood_ndjson_rerank(
    node: &HiveNode,
    bridge: &BloodBridge,
    candidates: &[&str],
    query_vec: &[f32],
    vec_score_map: &HashMap<&str, f64>,
    bm25_raw_map: &HashMap<&str, f64>,
    ppr_hops: &HashMap<String, i64>,
    now_ref: i64,
    rrf_k: usize,
) -> (HashMap<String, f64>, &'static str) {
    if !bridge.is_blood_available() || candidates.is_empty() {
        return (HashMap::new(), "rust");
    }
    let blood_cands: Vec<BloodRerankCandidate> = candidates
        .iter()
        .filter_map(|&id| {
            let a = node.engrams.get(id)?;
            let v_cos = vec_score_map.get(id).map(|&n| n * 2.0 - 1.0).unwrap_or_else(|| {
                node.turbo_index
                    .id_to_slot
                    .get(id)
                    .map(|&slot| node.turbo_index.exact_cosine_slot(query_vec, slot))
                    .unwrap_or(0.0)
            });
            let pher = a
                .edges
                .iter()
                .map(|e| node.stigmergy.edge_strength(&a.id, &e.target_id) as f64)
                .fold(0.0_f64, f64::max);
            let hops = match ppr_hops.get(id).copied() {
                Some(1) => 0,
                Some(2) => 1,
                Some(0) => 2,
                _ => -1,
            };
            let tier_str = match a.tier {
                MemoryTier::Perm => "core",
                MemoryTier::Long => "procedural",
                MemoryTier::Medium => "semantic",
                MemoryTier::Short => "working",
                MemoryTier::Temp => "episodic",
                MemoryTier::Archived => "archival",
            };
            Some(BloodRerankCandidate {
                id: id.to_string(),
                text: String::new(),
                bm25_score: bm25_raw_map.get(id).copied().unwrap_or(0.0),
                vector_score: v_cos,
                vec_f64: Vec::new(),
                vec_i8: Vec::new(),
                vec_bin: Vec::new(),
                pheromone: pher,
                tier: tier_str.to_string(),
                age_secs: (now_ref - a.last_activated_at).max(0) as f64,
                graph_hops: hops,
            })
        })
        .collect();

    let bw = BloodRerankWeights {
        w_vector: 0.25,
        w_bm25: 0.30,
        w_rrf: 0.10,
        w_pheromone: 0.12,
        w_tier: 0.10,
        w_recency: 0.05,
        w_graph: 0.08,
        rrf_k: rrf_k as f64,
        recency_half_life_secs: RECENCY_HALF_LIFE_SECS,
        binary_prefilter_k: 0,
    };
    let (bhits, eng) = bridge.rerank("", &[], &[], &[], 0, blood_cands.len(), &bw, &blood_cands, true);
    if eng == "blood" && !bhits.is_empty() {
        let map = bhits.into_iter().map(|h| (h.id, h.score.clamp(0.0, 1.0))).collect();
        (map, "blood_ndjson")
    } else {
        (HashMap::new(), "rust")
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn score_candidates_blood_ffi<'a>(
    node: &'a HiveNode,
    bridge: &BloodBridge,
    candidates: &[&'a str],
    vec_score_map: &HashMap<&'a str, f64>,
    vec_rank_map: &HashMap<&'a str, usize>,
    bm25_norm_map: &HashMap<&'a str, f64>,
    bm25_rank_map: &HashMap<&'a str, usize>,
    ppr_map: &HashMap<String, f64>,
    ppr_rank_map: &HashMap<&'a str, usize>,
    bridge_bonuses: &HashMap<String, f64>,
    active_weights: &TurboSignalWeights,
    fusion_mode: &str,
    rrf_k: usize,
    now_ref: i64,
    as_of: Option<i64>,
    min_score: f64,
    top_k: usize,
    use_contrast_norm: bool,
    query_lower: &str,
) -> Option<Vec<ScoredCandidate<'a>>> {
    let n = candidates.len();
    if n == 0 || !bridge.is_ffi_available() {
        return None;
    }
    let rank_scale = ((rrf_k as f64) * 0.10).max(4.0);
    let mut actors: Vec<&'a EngramActor> = Vec::with_capacity(n);
    let (mut v_arr, mut b_arr, mut g_arr) = (Vec::with_capacity(n), Vec::with_capacity(n), Vec::with_capacity(n));
    let (mut p_arr, mut t_arr, mut r_arr, mut q_arr) = (Vec::with_capacity(n), Vec::with_capacity(n), Vec::with_capacity(n), Vec::with_capacity(n));
    let mut meta: Vec<(Option<f64>, Option<usize>, Option<usize>, Option<usize>, f64, f64, f64, f64, f64)> = Vec::with_capacity(n);

    for &id in candidates {
        let Some(actor) = node.engrams.get(id) else { continue };
        let v_sig = vec_score_map.get(id).copied().unwrap_or(0.0);
        let b_sig = bm25_norm_map.get(id).copied().unwrap_or(0.0);
        let g_raw = ppr_map.get(id).copied().unwrap_or(0.0);
        let bridge_b = bridge_bonuses.get(id).copied().unwrap_or(0.0);
        let rec_sig = 0.5_f64.powf(((now_ref - actor.last_activated_at).max(0) as f64) / RECENCY_HALF_LIFE_SECS).clamp(0.0, 1.0);
        let q_sig = (actor.q_value as f64).clamp(0.0, 1.0);
        let (v_rank, b_rank, g_rank) = (vec_rank_map.get(id).copied(), bm25_rank_map.get(id).copied(), ppr_rank_map.get(id).copied());

        let is_prov = !matches!(actor.tier, MemoryTier::Long | MemoryTier::Perm) && !actor.tier_locked;
        let age_damp = if as_of.is_none() && is_prov && (now_ref - actor.created_at) > PROVISIONAL_AGE_THRESHOLD_SECS {
            Some(PROVISIONAL_AGE_DAMP)
        } else {
            None
        };
        let damp = age_damp.unwrap_or(1.0);

        let (sv, sb, sg, sp, sr, sq, st) = if fusion_mode == "rrf" {
            let v_rb = v_rank.map(|r| rank_scale / (rank_scale + (r - 1) as f64)).unwrap_or(0.0);
            let b_rb = b_rank.map(|r| rank_scale / (rank_scale + (r - 1) as f64)).unwrap_or(0.0);
            let g_rb = g_rank.map(|r| rank_scale / (rank_scale + (r - 1) as f64)).unwrap_or(0.0);
            let rel_gate = if use_contrast_norm {
                (0.60 * v_sig + 0.40 * b_sig).max(g_raw).clamp(0.0, 1.0)
            } else {
                b_sig.max(g_raw).max(v_sig).clamp(0.0, 1.0)
            };
            let synergy = if v_sig > 0.10 && b_sig > 0.10 { 0.12 * (v_sig * b_sig).sqrt() } else { 0.0 };
            let rrf_lift = 0.08 * v_rb + 0.06 * b_rb;
            let tag_b = explicit_tag_match_bonus(query_lower, &actor.tags);
            let q_gate = 0.25 + 0.75 * rel_gate;
            (
                v_sig * (0.85 + 0.15 * v_rb) * damp,
                b_sig * (0.80 + 0.20 * b_rb) * damp,
                g_raw * (0.80 + 0.20 * g_rb) * damp,
                (bridge_b + synergy + tag_b + rrf_lift) * damp,
                rec_sig * rel_gate * damp,
                q_sig * q_gate * damp,
                tier_trust_weight(actor.tier) * q_gate * damp,
            )
        } else {
            (v_sig * damp, b_sig * damp, g_raw * damp, 0.0, rec_sig * damp, q_sig * damp, 0.0)
        };
        actors.push(actor);
        v_arr.push(sv as f32);
        b_arr.push(sb as f32);
        g_arr.push(sg as f32);
        p_arr.push(sp as f32);
        t_arr.push(st as f32);
        r_arr.push(sr as f32);
        q_arr.push(sq as f32);
        meta.push((age_damp, v_rank, b_rank, g_rank, v_sig, b_sig, g_raw, rec_sig, q_sig));
    }

    if actors.is_empty() {
        return Some(Vec::new());
    }
    let w_tier = if fusion_mode == "rrf" { active_weights.q_utility * 0.35 } else { 0.0 };
    let w_q = if fusion_mode == "rrf" { active_weights.q_utility * 0.65 } else { active_weights.q_utility };
    let weights: [f32; 8] = [
        active_weights.vector as f32,
        active_weights.bm25 as f32,
        active_weights.graph_ppr as f32,
        1.0,
        w_tier as f32,
        active_weights.recency as f32,
        w_q as f32,
        0.0,
    ];
    let want = top_k.max(20).min(actors.len());
    let hits = bridge.ffi_hybrid_rerank_flat(&v_arr, &b_arr, &g_arr, &p_arr, &t_arr, &r_arr, &q_arr, &weights, want)?;
    let mut scored = Vec::with_capacity(hits.len());
    for (idx_u32, fscore) in hits {
        let idx = idx_u32 as usize;
        let Some(&actor) = actors.get(idx) else { continue };
        let final_score = fscore as f64;
        if final_score < min_score {
            continue;
        }
        let (age_damp, v_rank, b_rank, g_rank, v_sig, b_sig, g_sig, rec_sig, q_sig) = meta[idx];
        scored.push(ScoredCandidate {
            actor,
            score: final_score,
            age_damp,
            v_rank,
            b_rank,
            g_rank,
            v_sig,
            b_sig,
            g_sig,
            rec_sig,
            q_sig,
            c_vec: (v_arr[idx] as f64) * active_weights.vector,
            c_bm25: (b_arr[idx] as f64) * active_weights.bm25,
            c_ppr: (g_arr[idx] as f64) * active_weights.graph_ppr,
            c_rec: (r_arr[idx] as f64) * active_weights.recency,
            c_q: (q_arr[idx] as f64) * w_q + (t_arr[idx] as f64) * w_tier,
        });
    }
    Some(scored)
}
