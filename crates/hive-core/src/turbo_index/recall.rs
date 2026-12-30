use std::collections::{HashMap, HashSet};
use std::time::Instant;

use uuid::Uuid;

use crate::blood_bridge::BloodBridge;
use crate::credential_guard::redact_for_serving;
use crate::engram::EngramActor;
use crate::node::HiveNode;
use crate::types::{now_unix_secs, MemoryTier};

use super::blood_scoring::{run_blood_ndjson_rerank, score_candidates_blood_ffi};
use super::ppr::{compute_bridge_bonuses, is_engram_eligible, run_personalized_pagerank};
use super::types::*;

pub(super) const RECENCY_HALF_LIFE_SECS: f64 = 90.0 * 86_400.0;
pub(super) const PROVISIONAL_AGE_THRESHOLD_SECS: i64 = 30 * 86_400;
pub(super) const PROVISIONAL_AGE_DAMP: f64 = 0.7;

pub(super) struct ScoredCandidate<'a> {
    pub actor: &'a EngramActor,
    pub score: f64,
    pub age_damp: Option<f64>,
    pub v_rank: Option<usize>,
    pub b_rank: Option<usize>,
    pub g_rank: Option<usize>,
    pub v_sig: f64,
    pub b_sig: f64,
    pub g_sig: f64,
    pub rec_sig: f64,
    pub q_sig: f64,
    pub c_vec: f64,
    pub c_bm25: f64,
    pub c_ppr: f64,
    pub c_rec: f64,
    pub c_q: f64,
}

fn renormalize_weights(w: &TurboSignalWeights, avail: &TurboSignalAvailability) -> TurboSignalWeights {
    let v = if avail.vector { w.vector.max(0.0) } else { 0.0 };
    let b = if avail.bm25 { w.bm25.max(0.0) } else { 0.0 };
    let g = if avail.graph_ppr { w.graph_ppr.max(0.0) } else { 0.0 };
    let r = if avail.recency { w.recency.max(0.0) } else { 0.0 };
    let q = if avail.q_utility { w.q_utility.max(0.0) } else { 0.0 };
    let sum = v + b + g + r + q;
    if sum <= 1e-12 {
        return TurboSignalWeights { vector: 0.0, bm25: 0.0, graph_ppr: 0.0, recency: 0.0, q_utility: 0.0 };
    }
    TurboSignalWeights { vector: v / sum, bm25: b / sum, graph_ppr: g / sum, recency: r / sum, q_utility: q / sum }
}

pub(super) fn tier_trust_weight(tier: MemoryTier) -> f64 {
    match tier {
        MemoryTier::Perm => 1.0,
        MemoryTier::Long => 0.88,
        MemoryTier::Medium => 0.62,
        MemoryTier::Short => 0.35,
        MemoryTier::Temp => 0.20,
        MemoryTier::Archived => 0.05,
    }
}

pub(super) fn explicit_tag_match_bonus(query_lower: &str, tags: &[String]) -> f64 {
    if tags.is_empty() || query_lower.is_empty() {
        return 0.0;
    }
    let mut matched = 0usize;
    for tag in tags {
        let t = tag.trim().to_ascii_lowercase();
        if t.len() >= 3 && query_lower.contains(&t) {
            matched += 1;
        }
    }
    match matched {
        0 => 0.0,
        1 => 0.12,
        _ => 0.34,
    }
}

fn apply_cross_encoder<'a>(
    node: &HiveNode,
    query_text: &str,
    rrf_k: usize,
    scored: &mut [ScoredCandidate<'a>],
) {
    let Some(reranker) = &node.reranker else { return };
    let ce_n = scored.len().min(20);
    if ce_n <= 1 {
        return;
    }
    let docs: Vec<&str> = scored[..ce_n].iter().map(|s| s.actor.content.as_str()).collect();
    let ce_ranks = reranker.rerank(query_text, &docs);
    if ce_ranks.is_empty() {
        return;
    }
    let k_rrf = rrf_k as f64;
    for (ce_pos, (orig_idx, ce_prob)) in ce_ranks.into_iter().enumerate() {
        if orig_idx < ce_n {
            scored[orig_idx].score += 0.22 * (ce_prob as f64) * (k_rrf / (k_rrf + ce_pos as f64));
        }
    }
    scored[..ce_n].sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.actor.id.cmp(&b.actor.id)));
}

#[allow(clippy::too_many_arguments)]
fn score_candidates_rust<'a>(
    node: &'a HiveNode,
    candidates: &[&'a str],
    vec_score_map: &HashMap<&'a str, f64>,
    vec_rank_map: &HashMap<&'a str, usize>,
    bm25_norm_map: &HashMap<&'a str, f64>,
    bm25_rank_map: &HashMap<&'a str, usize>,
    ppr_map: &HashMap<String, f64>,
    ppr_rank_map: &HashMap<&'a str, usize>,
    bridge_bonuses: &HashMap<String, f64>,
    blood_score_map: &HashMap<String, f64>,
    active_weights: &TurboSignalWeights,
    fusion_mode: &str,
    rrf_k: usize,
    now_ref: i64,
    as_of: Option<i64>,
    min_score: f64,
    use_contrast_norm: bool,
    query_lower: &str,
) -> Vec<ScoredCandidate<'a>> {
    let rank_scale = ((rrf_k as f64) * 0.10).max(4.0);
    let mut scored = Vec::with_capacity(candidates.len());
    for &id in candidates {
        let Some(actor) = node.engrams.get(id) else { continue };
        let v_sig = vec_score_map.get(id).copied().unwrap_or(0.0);
        let b_sig = bm25_norm_map.get(id).copied().unwrap_or(0.0);
        let g_sig = ppr_map.get(id).copied().unwrap_or(0.0);
        let rec_sig = 0.5_f64.powf(((now_ref - actor.last_activated_at).max(0) as f64) / RECENCY_HALF_LIFE_SECS).clamp(0.0, 1.0);
        let q_sig = (actor.q_value as f64).clamp(0.0, 1.0);
        let (v_rank, b_rank, g_rank) = (vec_rank_map.get(id).copied(), bm25_rank_map.get(id).copied(), ppr_rank_map.get(id).copied());

        let (c_vec, c_bm25, c_ppr, c_rec, c_q) = if fusion_mode == "rrf" {
            let v_rb = v_rank.map(|r| rank_scale / (rank_scale + (r - 1) as f64)).unwrap_or(0.0);
            let b_rb = b_rank.map(|r| rank_scale / (rank_scale + (r - 1) as f64)).unwrap_or(0.0);
            let g_rb = g_rank.map(|r| rank_scale / (rank_scale + (r - 1) as f64)).unwrap_or(0.0);
            let rel_gate = if use_contrast_norm {
                (0.60 * v_sig + 0.40 * b_sig).max(g_sig).clamp(0.0, 1.0)
            } else {
                b_sig.max(g_sig).max(v_sig).clamp(0.0, 1.0)
            };
            let synergy = if v_sig > 0.10 && b_sig > 0.10 { 0.12 * (v_sig * b_sig).sqrt() } else { 0.0 };
            let rrf_lift = 0.08 * v_rb + 0.06 * b_rb;
            let tag_b = explicit_tag_match_bonus(query_lower, &actor.tags);
            let mut cv = active_weights.vector * v_sig * (0.85 + 0.15 * v_rb);
            let cb = active_weights.bm25 * b_sig * (0.80 + 0.20 * b_rb);
            let bridge_b = bridge_bonuses.get(id).copied().unwrap_or(0.0);
            let cg = active_weights.graph_ppr * g_sig * (0.80 + 0.20 * g_rb) + bridge_b + synergy + tag_b + rrf_lift;
            let cr = active_weights.recency * rec_sig * rel_gate;
            let q_gate = 0.25 + 0.75 * rel_gate;
            let cq = active_weights.q_utility * (0.65 * q_sig + 0.35 * tier_trust_weight(actor.tier)) * q_gate;
            if let Some(&bs) = blood_score_map.get(id) {
                cv = (cv + bs * 0.14 * (0.15 + 0.85 * rel_gate)).max(0.0);
            }
            (cv, cb, cg, cr, cq)
        } else {
            (active_weights.vector * v_sig, active_weights.bm25 * b_sig, active_weights.graph_ppr * g_sig, active_weights.recency * rec_sig, active_weights.q_utility * q_sig)
        };
        let is_prov = !matches!(actor.tier, MemoryTier::Long | MemoryTier::Perm) && !actor.tier_locked;
        let age_damp = if as_of.is_none() && is_prov && (now_ref - actor.created_at) > PROVISIONAL_AGE_THRESHOLD_SECS {
            Some(PROVISIONAL_AGE_DAMP)
        } else {
            None
        };
        let final_score = (c_vec + c_bm25 + c_ppr + c_rec + c_q) * age_damp.unwrap_or(1.0);
        if final_score >= min_score {
            scored.push(ScoredCandidate {
                actor, score: final_score, age_damp, v_rank, b_rank, g_rank,
                v_sig, b_sig, g_sig, rec_sig, q_sig, c_vec, c_bm25, c_ppr, c_rec, c_q,
            });
        }
    }
    scored.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.actor.id.cmp(&b.actor.id)));
    scored
}

pub fn execute_turbo_recall(
    node: &HiveNode,
    bridge: &BloodBridge,
    tenant_scope: Option<&str>,
    req: &TurboRecallRequest,
) -> TurboRecallResponse {
    let start = Instant::now();
    let top_k = req.top_k.clamp(1, 200);
    let cand_width = (top_k * 8).max(80);
    let bm25_width = (top_k * 5).max(50);
    let fusion_mode = if req.fusion.trim().eq_ignore_ascii_case("linear") { "linear" } else { "rrf" };
    let rrf_k = req.rrf_k.clamp(1, 1000);
    let now_ref = req.as_of.unwrap_or_else(now_unix_secs);

    let query_vec = node.embedder.embed_query(&req.query_text);
    let use_ffi = req.prefer_blood && bridge.is_ffi_available();
    let raw_vec_hits = if use_ffi {
        node.turbo_index
            .search_vector_blood_ffi(&query_vec, tenant_scope, cand_width + 12, bridge)
            .unwrap_or_else(|| node.turbo_index.search_vector(&query_vec, tenant_scope, cand_width + 12))
    } else {
        node.turbo_index.search_vector(&query_vec, tenant_scope, cand_width + 12)
    };
    let vec_hits: Vec<(String, f64)> = raw_vec_hits
        .into_iter()
        .filter(|(id, _)| node.engrams.get(id).is_some_and(|a| is_engram_eligible(a, tenant_scope, req.as_of)))
        .take(cand_width)
        .collect();
    let bm25_hits: Vec<(String, f64)> = node
        .turbo_index
        .search_bm25_plus(&req.query_text, tenant_scope, bm25_width + 12)
        .into_iter()
        .filter(|(id, _)| node.engrams.get(id).is_some_and(|a| is_engram_eligible(a, tenant_scope, req.as_of)))
        .take(bm25_width)
        .collect();

    let mut vec_score_map: HashMap<&str, f64> = HashMap::with_capacity(vec_hits.len());
    let mut vec_rank_map: HashMap<&str, usize> = HashMap::with_capacity(vec_hits.len());
    let vec_max_cos = vec_hits.iter().map(|(_, c)| *c).fold(f64::NEG_INFINITY, f64::max).clamp(0.0, 1.0);
    let vec_min_cos = vec_hits.iter().map(|(_, c)| *c).fold(f64::INFINITY, f64::min).clamp(0.0, vec_max_cos);
    let vec_span = (vec_max_cos - vec_min_cos).max(0.08);
    let use_contrast_norm = vec_hits.len() >= 4 && vec_min_cos > 0.20;
    let vec_ceil = (0.25 + 0.75 * vec_max_cos).clamp(0.0, 1.0);
    for (idx, (id, cos)) in vec_hits.iter().enumerate() {
        let norm_v = if use_contrast_norm {
            (((*cos - vec_min_cos) / vec_span).clamp(0.0, 1.0) * vec_ceil).clamp(0.0, 1.0)
        } else {
            ((cos + 1.0) * 0.5).clamp(0.0, 1.0)
        };
        vec_score_map.insert(id.as_str(), norm_v);
        vec_rank_map.insert(id.as_str(), idx + 1);
    }

    let max_bm25 = bm25_hits.iter().map(|(_, s)| *s).fold(0.0_f64, f64::max).max(6.0);
    let query_lower = req.query_text.to_ascii_lowercase();
    let mut bm25_raw_map: HashMap<&str, f64> = HashMap::with_capacity(bm25_hits.len());
    let mut bm25_norm_map: HashMap<&str, f64> = HashMap::with_capacity(bm25_hits.len());
    let mut bm25_rank_map: HashMap<&str, usize> = HashMap::with_capacity(bm25_hits.len());
    for (idx, (id, s)) in bm25_hits.iter().enumerate() {
        bm25_raw_map.insert(id.as_str(), *s);
        bm25_norm_map.insert(id.as_str(), (s / max_bm25).clamp(0.0, 1.0));
        bm25_rank_map.insert(id.as_str(), idx + 1);
    }

    let mut seed_scores: HashMap<&str, f64> = HashMap::with_capacity(bm25_hits.len() + vec_hits.len());
    for (&id, &s) in &bm25_norm_map { *seed_scores.entry(id).or_insert(0.0) += s * 0.6; }
    for (&id, &s) in &vec_score_map { *seed_scores.entry(id).or_insert(0.0) += s * 0.4; }
    let mut seeds_ref: Vec<(&str, f64)> = seed_scores.into_iter().filter(|(_, s)| *s >= 0.45).collect();
    seeds_ref.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    seeds_ref.truncate(2);
    let seeds: Vec<(String, f64)> = seeds_ref.into_iter().map(|(id, s)| (id.to_string(), s)).collect();

    let (ppr_map, ppr_hops) = run_personalized_pagerank(
        node, &seeds, tenant_scope, req.as_of, req.ppr_damping, req.ppr_iterations,
    );
    let bridge_bonuses = compute_bridge_bonuses(node, &seeds, &ppr_map, &ppr_hops, req.as_of);
    let mut ppr_ranked: Vec<(&str, f64)> = ppr_map.iter().filter(|(_, &v)| v > 1e-6).map(|(k, &v)| (k.as_str(), v)).collect();
    ppr_ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let ppr_rank_map: HashMap<&str, usize> = ppr_ranked.iter().enumerate().map(|(i, (id, _))| (*id, i + 1)).collect();

    let tag_filter: HashSet<String> = req.tags.iter().map(|t| t.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
    let mut seen: HashSet<&str> = HashSet::with_capacity(vec_hits.len() + bm25_hits.len() + ppr_ranked.len());
    let mut candidates: Vec<&str> = Vec::with_capacity(vec_hits.len() + bm25_hits.len() + ppr_ranked.len());
    for id in vec_hits.iter().map(|(s, _)| s.as_str())
        .chain(bm25_hits.iter().map(|(s, _)| s.as_str()))
        .chain(ppr_ranked.iter().map(|(s, _)| *s))
    {
        if seen.insert(id)
            && node.engrams.get(id).is_some_and(|a| {
                is_engram_eligible(a, tenant_scope, req.as_of)
                    && (tag_filter.is_empty() || a.tags.iter().any(|t| tag_filter.contains(&t.trim().to_ascii_lowercase())))
            })
        {
            candidates.push(id);
        }
    }

    let avail = TurboSignalAvailability {
        vector: !vec_hits.is_empty(),
        bm25: !bm25_hits.is_empty(),
        graph_ppr: !ppr_ranked.is_empty(),
        recency: !candidates.is_empty(),
        q_utility: !candidates.is_empty(),
    };
    let active_weights = renormalize_weights(&req.weights, &avail);

    let (mut scored, final_engine) = if use_ffi {
        if let Some(ffi_scored) = score_candidates_blood_ffi(
            node, bridge, &candidates, &vec_score_map, &vec_rank_map, &bm25_norm_map,
            &bm25_rank_map, &ppr_map, &ppr_rank_map, &bridge_bonuses, &active_weights,
            fusion_mode, rrf_k, now_ref, req.as_of, req.min_score, top_k, use_contrast_norm,
            &query_lower,
        ) {
            (ffi_scored, "blood_ffi")
        } else {
            (score_candidates_rust(
                node, &candidates, &vec_score_map, &vec_rank_map, &bm25_norm_map, &bm25_rank_map,
                &ppr_map, &ppr_rank_map, &bridge_bonuses, &HashMap::new(), &active_weights,
                fusion_mode, rrf_k, now_ref, req.as_of, req.min_score, use_contrast_norm, &query_lower,
            ), "rust")
        }
    } else {
        let (blood_score_map, nd_eng) = if req.prefer_blood {
            run_blood_ndjson_rerank(
                node, bridge, &candidates, &query_vec, &vec_score_map, &bm25_raw_map, &ppr_hops, now_ref, rrf_k,
            )
        } else {
            (HashMap::new(), "rust")
        };
        (score_candidates_rust(
            node, &candidates, &vec_score_map, &vec_rank_map, &bm25_norm_map, &bm25_rank_map,
            &ppr_map, &ppr_rank_map, &bridge_bonuses, &blood_score_map, &active_weights,
            fusion_mode, rrf_k, now_ref, req.as_of, req.min_score, use_contrast_norm, &query_lower,
        ), nd_eng)
    };

    apply_cross_encoder(node, &req.query_text, rrf_k, &mut scored);
    scored.truncate(top_k);

    let hits = scored
        .into_iter()
        .map(|sc| TurboRecallHit {
            engram_id: sc.actor.id.clone(),
            kind: sc.actor.kind.as_str().to_string(),
            tier: sc.actor.tier.as_str().to_string(),
            privacy_tier: sc.actor.privacy_tier.as_str().to_string(),
            content: redact_for_serving(&sc.actor.content),
            score: sc.score,
            age_damp: sc.age_damp,
            ranks: TurboHitRanks { vector: sc.v_rank, bm25: sc.b_rank, graph_ppr: sc.g_rank },
            breakdown: TurboHitBreakdown { vector: sc.v_sig, bm25: sc.b_sig, graph_ppr: sc.g_sig, recency: sc.rec_sig, q_utility: sc.q_sig },
            contributions: TurboHitBreakdown { vector: sc.c_vec, bm25: sc.c_bm25, graph_ppr: sc.c_ppr, recency: sc.c_rec, q_utility: sc.c_q },
            provenance: serde_json::to_value(&sc.actor.provenance).unwrap_or(serde_json::json!({})),
        })
        .collect();

    TurboRecallResponse {
        query_id: format!("tq_{}", Uuid::new_v4().simple()),
        tenant_id: tenant_scope.unwrap_or("default").to_string(),
        engine: final_engine.to_string(),
        fusion: fusion_mode.to_string(),
        rrf_k,
        as_of: req.as_of,
        latency_ms: start.elapsed().as_secs_f64() * 1000.0,
        signals: TurboSignalsDisclosure { availability: avail, active_weights },
        candidates_evaluated: TurboCandidatesEvaluated {
            fts5_bm25: bm25_hits.len(),
            hnsw_vector: vec_hits.len(),
            ppr_expanded: ppr_ranked.len(),
            union_total: candidates.len(),
        },
        hits,
    }
}
