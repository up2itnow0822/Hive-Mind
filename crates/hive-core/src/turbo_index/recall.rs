use std::collections::{HashMap, HashSet};
use std::time::Instant;

use uuid::Uuid;

use crate::blood_bridge::{BloodBridge, BloodRerankCandidate, BloodRerankWeights};
use crate::credential_guard::redact_for_serving;
use crate::engram::EngramActor;
use crate::node::HiveNode;
use crate::types::{now_unix_secs, MemoryTier};

use super::ppr::{is_engram_eligible, run_personalized_pagerank};
use super::types::*;

const RECENCY_HALF_LIFE_SECS: f64 = 90.0 * 86_400.0;
const PROVISIONAL_AGE_THRESHOLD_SECS: i64 = 30 * 86_400;
const PROVISIONAL_AGE_DAMP: f64 = 0.7;

struct ScoredCandidate<'a> {
    actor: &'a EngramActor,
    score: f64,
    age_damp: Option<f64>,
    v_rank: Option<usize>,
    b_rank: Option<usize>,
    g_rank: Option<usize>,
    v_sig: f64,
    b_sig: f64,
    g_sig: f64,
    rec_sig: f64,
    q_sig: f64,
    c_vec: f64,
    c_bm25: f64,
    c_ppr: f64,
    c_rec: f64,
    c_q: f64,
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

#[allow(clippy::too_many_arguments)]
fn run_blood_rerank_stage(
    node: &HiveNode,
    bridge: &BloodBridge,
    candidates: &[String],
    query_vec: &[f32],
    vec_score_map: &HashMap<String, f64>,
    bm25_raw_map: &HashMap<String, f64>,
    ppr_hops: &HashMap<String, i64>,
    now_ref: i64,
    rrf_k: usize,
) -> (HashMap<String, f64>, &'static str) {
    if !bridge.is_blood_available() || candidates.is_empty() {
        return (HashMap::new(), "rust");
    }
    let blood_cands: Vec<BloodRerankCandidate> = candidates
        .iter()
        .filter_map(|id| {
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
                id: id.clone(),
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
        (map, "blood")
    } else {
        (HashMap::new(), "rust")
    }
}

fn tier_trust_weight(tier: MemoryTier) -> f64 {
    match tier {
        MemoryTier::Perm => 1.0,
        MemoryTier::Long => 0.88,
        MemoryTier::Medium => 0.62,
        MemoryTier::Short => 0.35,
        MemoryTier::Temp => 0.20,
        MemoryTier::Archived => 0.05,
    }
}

pub fn execute_turbo_recall(
    node: &HiveNode,
    bridge: &BloodBridge,
    tenant_scope: Option<&str>,
    req: &TurboRecallRequest,
) -> TurboRecallResponse {
    let start = Instant::now();
    let top_k = req.top_k.clamp(1, 200);
    let cand_width = (top_k * 5).max(40);
    let fusion_mode = if req.fusion.trim().eq_ignore_ascii_case("linear") { "linear" } else { "rrf" };
    let rrf_k = req.rrf_k.clamp(1, 1000);
    let now_ref = req.as_of.unwrap_or_else(now_unix_secs);

    let query_vec = node.embedder.embed(&req.query_text);
    let vec_hits: Vec<(String, f64)> = node
        .turbo_index
        .search_vector(&query_vec, tenant_scope, cand_width + 16)
        .into_iter()
        .filter(|(id, _)| node.engrams.get(id).is_some_and(|a| is_engram_eligible(a, tenant_scope, req.as_of)))
        .take(cand_width)
        .collect();
    let bm25_hits: Vec<(String, f64)> = node
        .turbo_index
        .search_bm25_plus(&req.query_text, tenant_scope, cand_width + 16)
        .into_iter()
        .filter(|(id, _)| node.engrams.get(id).is_some_and(|a| is_engram_eligible(a, tenant_scope, req.as_of)))
        .take(cand_width)
        .collect();

    let mut vec_score_map = HashMap::with_capacity(vec_hits.len());
    let mut vec_rank_map = HashMap::with_capacity(vec_hits.len());
    for (idx, (id, cos)) in vec_hits.iter().enumerate() {
        vec_score_map.insert(id.clone(), ((cos + 1.0) * 0.5).clamp(0.0, 1.0));
        vec_rank_map.insert(id.clone(), idx + 1);
    }

    let max_bm25 = bm25_hits.iter().map(|(_, s)| *s).fold(0.0_f64, f64::max).max(1e-9);
    let mut bm25_raw_map = HashMap::with_capacity(bm25_hits.len());
    let mut bm25_norm_map = HashMap::with_capacity(bm25_hits.len());
    let mut bm25_rank_map = HashMap::with_capacity(bm25_hits.len());
    for (idx, (id, s)) in bm25_hits.iter().enumerate() {
        bm25_raw_map.insert(id.clone(), *s);
        bm25_norm_map.insert(id.clone(), (s / max_bm25).clamp(0.0, 1.0));
        bm25_rank_map.insert(id.clone(), idx + 1);
    }

    let mut seed_scores: HashMap<String, f64> = HashMap::new();
    for (id, &s) in &bm25_norm_map { *seed_scores.entry(id.clone()).or_insert(0.0) += s * 0.6; }
    for (id, &s) in &vec_score_map { *seed_scores.entry(id.clone()).or_insert(0.0) += s * 0.4; }
    let mut seeds: Vec<(String, f64)> = seed_scores.into_iter().collect();
    seeds.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    seeds.truncate(5);

    let (ppr_map, ppr_hops) = run_personalized_pagerank(
        node, &seeds, tenant_scope, req.as_of, req.ppr_damping, req.ppr_iterations,
    );
    let mut ppr_ranked: Vec<(String, f64)> = ppr_map.iter().filter(|(_, &v)| v > 1e-6).map(|(k, &v)| (k.clone(), v)).collect();
    ppr_ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let ppr_rank_map: HashMap<String, usize> = ppr_ranked.iter().enumerate().map(|(i, (id, _))| (id.clone(), i + 1)).collect();

    let mut union_ids: HashSet<String> = HashSet::new();
    union_ids.extend(vec_hits.iter().map(|(id, _)| id.clone()));
    union_ids.extend(bm25_hits.iter().map(|(id, _)| id.clone()));
    union_ids.extend(ppr_ranked.iter().map(|(id, _)| id.clone()));

    let tag_filter: HashSet<String> = req.tags.iter().map(|t| t.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
    let candidates: Vec<String> = union_ids
        .into_iter()
        .filter(|id| {
            node.engrams.get(id).is_some_and(|a| {
                is_engram_eligible(a, tenant_scope, req.as_of)
                    && (tag_filter.is_empty() || a.tags.iter().any(|t| tag_filter.contains(&t.trim().to_ascii_lowercase())))
            })
        })
        .collect();

    let avail = TurboSignalAvailability {
        vector: !vec_hits.is_empty(),
        bm25: !bm25_hits.is_empty(),
        graph_ppr: !ppr_ranked.is_empty(),
        recency: !candidates.is_empty(),
        q_utility: !candidates.is_empty(),
    };
    let active_weights = renormalize_weights(&req.weights, &avail);

    let (blood_score_map, engine) = if req.prefer_blood {
        run_blood_rerank_stage(
            node, bridge, &candidates, &query_vec, &vec_score_map, &bm25_raw_map, &ppr_hops, now_ref, rrf_k,
        )
    } else {
        (HashMap::new(), "rust")
    };

    let rank_scale = ((rrf_k as f64) * 0.10).max(4.0);
    let mut scored: Vec<ScoredCandidate<'_>> = Vec::with_capacity(candidates.len());
    for id in &candidates {
        let Some(actor) = node.engrams.get(id) else { continue };
        let v_sig = vec_score_map.get(id).copied().unwrap_or_else(|| {
            node.turbo_index
                .id_to_slot
                .get(id)
                .map(|&slot| ((node.turbo_index.exact_cosine_slot(&query_vec, slot) + 1.0) * 0.5).clamp(0.0, 1.0))
                .unwrap_or(0.0)
        });
        let b_sig = bm25_norm_map.get(id).copied().unwrap_or(0.0);
        let g_sig = ppr_map.get(id).copied().unwrap_or(0.0);
        let rec_sig = 0.5_f64.powf(((now_ref - actor.last_activated_at).max(0) as f64) / RECENCY_HALF_LIFE_SECS).clamp(0.0, 1.0);
        let q_sig = (actor.q_value as f64).clamp(0.0, 1.0);
        let (v_rank, b_rank, g_rank) = (vec_rank_map.get(id).copied(), bm25_rank_map.get(id).copied(), ppr_rank_map.get(id).copied());

        let (c_vec, c_bm25, c_ppr, c_rec, c_q) = if fusion_mode == "rrf" {
            let v_rb = v_rank.map(|r| rank_scale / (rank_scale + (r - 1) as f64)).unwrap_or(0.0);
            let b_rb = b_rank.map(|r| rank_scale / (rank_scale + (r - 1) as f64)).unwrap_or(0.0);
            let g_rb = g_rank.map(|r| rank_scale / (rank_scale + (r - 1) as f64)).unwrap_or(0.0);
            let rel_gate = b_sig.max(g_sig).max(((v_sig - 0.45).max(0.0)) * 2.0).clamp(0.0, 1.0);
            let mut cv = active_weights.vector * v_sig * (0.85 + 0.15 * v_rb);
            let cb = active_weights.bm25 * b_sig * (0.80 + 0.20 * b_rb);
            let cg = active_weights.graph_ppr * g_sig * (0.80 + 0.20 * g_rb);
            let cr = active_weights.recency * rec_sig * rel_gate;
            let cq = active_weights.q_utility * (0.65 * q_sig + 0.35 * tier_trust_weight(actor.tier)) * rel_gate;
            if let Some(&bs) = blood_score_map.get(id) {
                cv = (cv + bs * 0.14 * (0.15 + 0.85 * rel_gate)).max(0.0);
            }
            (cv, cb, cg, cr, cq)
        } else {
            (
                active_weights.vector * v_sig,
                active_weights.bm25 * b_sig,
                active_weights.graph_ppr * g_sig,
                active_weights.recency * rec_sig,
                active_weights.q_utility * q_sig,
            )
        };

        let is_prov = !matches!(actor.tier, MemoryTier::Long | MemoryTier::Perm) && !actor.tier_locked;
        let age_damp = if req.as_of.is_none() && is_prov && (now_ref - actor.created_at) > PROVISIONAL_AGE_THRESHOLD_SECS {
            Some(PROVISIONAL_AGE_DAMP)
        } else {
            None
        };
        let final_score = (c_vec + c_bm25 + c_ppr + c_rec + c_q) * age_damp.unwrap_or(1.0);
        if final_score >= req.min_score {
            scored.push(ScoredCandidate {
                actor, score: final_score, age_damp, v_rank, b_rank, g_rank,
                v_sig, b_sig, g_sig, rec_sig, q_sig, c_vec, c_bm25, c_ppr, c_rec, c_q,
            });
        }
    }

    scored.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.actor.id.cmp(&b.actor.id)));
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
        engine: engine.to_string(),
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
