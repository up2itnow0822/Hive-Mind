use std::collections::{HashMap, HashSet};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::blood_bridge::{
    quantize_binary_words, BloodBridge, BloodRerankCandidate, BloodRerankWeights,
};
use crate::credential_guard::redact_for_serving;
use crate::embeddings::{light_stem, tokenize, QuantizedVec};
use crate::engram::EngramActor;
use crate::hnsw::HnswIndex;
use crate::node::HiveNode;
use crate::types::{now_unix_secs, MemoryTier};

const BM25_K1: f64 = 1.5;
const BM25_B: f64 = 0.75;
const BM25_DELTA: f64 = 0.5;
const RECENCY_HALF_LIFE_SECS: f64 = 90.0 * 86_400.0;
const PROVISIONAL_AGE_THRESHOLD_SECS: i64 = 30 * 86_400;
const PROVISIONAL_AGE_DAMP: f64 = 0.7;

/// Contiguous SIMD-friendly multi-precision vector slab storing `f32`, symmetric `int8`,
/// and 1-bit sign-quantized packed `u64` embeddings in flat memory with O(1) incremental
/// upsert/delete and free-list slot reuse.
pub struct TurboIndex {
    dim: usize,
    bin_words: usize,
    /// Flat contiguous `f32` vector slab: `slot * dim .. (slot + 1) * dim`.
    f32_slab: Vec<f32>,
    /// Flat contiguous symmetric `int8` slab: `slot * dim .. (slot + 1) * dim`.
    i8_slab: Vec<i8>,
    /// Per-slot `int8` scale factors.
    i8_scales: Vec<f32>,
    /// Flat contiguous 1-bit packed `u64` slab: `slot * bin_words .. (slot + 1) * bin_words`.
    bin_slab: Vec<u64>,
    /// Slot -> engram ID (`None` if tombstoned).
    slot_ids: Vec<Option<String>>,
    /// Slot -> tenant ID.
    slot_tenants: Vec<String>,
    /// Engram ID -> slot index.
    id_to_slot: HashMap<String, usize>,
    /// Reusable tombstoned slot indices.
    free_slots: Vec<usize>,
    /// Incremental HNSW index over quantized vectors.
    hnsw: HnswIndex,

    // BM25+ & phrase bigram inverted index
    /// term -> { slot -> term_frequency }
    postings: HashMap<String, HashMap<usize, u32>>,
    /// slot -> total token count
    doc_lens: Vec<u32>,
    /// slot -> terms stored (for O(|doc|) incremental removal/update)
    doc_terms: Vec<Vec<String>>,
    /// Total active document count
    active_docs: usize,
    /// Sum of token lengths across active documents
    total_doc_len: u64,
}

impl Default for TurboIndex {
    fn default() -> Self {
        Self::new(crate::types::DEFAULT_EMBED_DIM)
    }
}

impl TurboIndex {
    pub fn new(dim: usize) -> Self {
        let d = dim.max(16);
        let bin_words = d.div_ceil(64);
        Self {
            dim: d,
            bin_words,
            f32_slab: Vec::new(),
            i8_slab: Vec::new(),
            i8_scales: Vec::new(),
            bin_slab: Vec::new(),
            slot_ids: Vec::new(),
            slot_tenants: Vec::new(),
            id_to_slot: HashMap::new(),
            free_slots: Vec::new(),
            hnsw: HnswIndex::new(16, 64, 128),
            postings: HashMap::new(),
            doc_lens: Vec::new(),
            doc_terms: Vec::new(),
            active_docs: 0,
            total_doc_len: 0,
        }
    }

    pub fn dim(&self) -> usize {
        self.dim
    }

    pub fn active_count(&self) -> usize {
        self.active_docs
    }

    /// Re-initializes the slab dimension if the first inserted vector has a different dimension.
    fn ensure_dim(&mut self, vec_len: usize) {
        if self.active_docs == 0 && self.slot_ids.is_empty() && vec_len >= 16 && vec_len != self.dim
        {
            self.dim = vec_len;
            self.bin_words = vec_len.div_ceil(64);
        }
    }

    /// Zero-panic incremental upsert of an engram's vector + lexical text + tags.
    pub fn upsert(
        &mut self,
        id: &str,
        tenant_id: &str,
        content: &str,
        tags: &[String],
        embedding: &[f32],
    ) {
        if id.is_empty() {
            return;
        }
        self.ensure_dim(embedding.len());

        // Prepare normalized-length f32, int8, and binary vectors.
        let mut f32_vec = vec![0.0_f32; self.dim];
        let copy_len = embedding.len().min(self.dim);
        for i in 0..copy_len {
            let v = embedding[i];
            f32_vec[i] = if v.is_finite() { v } else { 0.0 };
        }
        let qv = QuantizedVec::from_f32(&f32_vec);
        let bin = quantize_binary_words(&f32_vec);

        let slot = if let Some(&existing) = self.id_to_slot.get(id) {
            self.remove_lexical_slot(existing);
            existing
        } else if let Some(reused) = self.free_slots.pop() {
            self.slot_ids[reused] = Some(id.to_string());
            self.slot_tenants[reused] = tenant_id.to_string();
            self.id_to_slot.insert(id.to_string(), reused);
            self.active_docs += 1;
            reused
        } else {
            let idx = self.slot_ids.len();
            self.slot_ids.push(Some(id.to_string()));
            self.slot_tenants.push(tenant_id.to_string());
            self.f32_slab.resize((idx + 1) * self.dim, 0.0);
            self.i8_slab.resize((idx + 1) * self.dim, 0);
            self.i8_scales.push(1.0);
            self.bin_slab.resize((idx + 1) * self.bin_words, 0);
            self.doc_lens.push(0);
            self.doc_terms.push(Vec::new());
            self.id_to_slot.insert(id.to_string(), idx);
            self.active_docs += 1;
            idx
        };

        self.slot_tenants[slot] = tenant_id.to_string();
        let f_off = slot * self.dim;
        self.f32_slab[f_off..f_off + self.dim].copy_from_slice(&f32_vec);
        self.i8_slab[f_off..f_off + self.dim].copy_from_slice(&qv.values[..self.dim]);
        self.i8_scales[slot] = qv.scale;

        let b_off = slot * self.bin_words;
        let b_copy = bin.len().min(self.bin_words);
        for k in 0..self.bin_words {
            self.bin_slab[b_off + k] = if k < b_copy { bin[k] } else { 0 };
        }

        self.hnsw.insert(id.to_string(), qv);
        self.index_lexical_slot(slot, content, tags);
    }

    /// Zero-panic incremental removal with slot tombstone and free-list recycling.
    pub fn remove(&mut self, id: &str) -> bool {
        let Some(slot) = self.id_to_slot.remove(id) else {
            return false;
        };
        self.remove_lexical_slot(slot);
        self.slot_ids[slot] = None;
        self.slot_tenants[slot].clear();
        let f_off = slot * self.dim;
        for x in &mut self.f32_slab[f_off..f_off + self.dim] {
            *x = 0.0;
        }
        for x in &mut self.i8_slab[f_off..f_off + self.dim] {
            *x = 0;
        }
        let b_off = slot * self.bin_words;
        for x in &mut self.bin_slab[b_off..b_off + self.bin_words] {
            *x = 0;
        }
        self.i8_scales[slot] = 0.0;
        self.active_docs = self.active_docs.saturating_sub(1);
        self.free_slots.push(slot);
        self.hnsw.remove(id);
        true
    }

    fn index_lexical_slot(&mut self, slot: usize, content: &str, tags: &[String]) {
        let terms = extract_bm25_terms(content, tags);
        let len = terms.len() as u32;
        self.doc_lens[slot] = len;
        self.total_doc_len = self.total_doc_len.saturating_add(len as u64);

        let mut tf_map: HashMap<String, u32> = HashMap::new();
        for t in terms {
            *tf_map.entry(t).or_insert(0) += 1;
        }
        let mut unique_terms = Vec::with_capacity(tf_map.len());
        for (term, tf) in tf_map {
            unique_terms.push(term.clone());
            self.postings.entry(term).or_default().insert(slot, tf);
        }
        self.doc_terms[slot] = unique_terms;
    }

    fn remove_lexical_slot(&mut self, slot: usize) {
        let old_len = self.doc_lens[slot];
        self.total_doc_len = self.total_doc_len.saturating_sub(old_len as u64);
        self.doc_lens[slot] = 0;
        let old_terms = std::mem::take(&mut self.doc_terms[slot]);
        for term in old_terms {
            if let Some(map) = self.postings.get_mut(&term) {
                map.remove(&slot);
                if map.is_empty() {
                    self.postings.remove(&term);
                }
            }
        }
    }

    pub fn get_i8_slice(&self, id: &str) -> Option<&[i8]> {
        let &slot = self.id_to_slot.get(id)?;
        let off = slot * self.dim;
        Some(&self.i8_slab[off..off + self.dim])
    }

    pub fn get_f32_slice(&self, id: &str) -> Option<&[f32]> {
        let &slot = self.id_to_slot.get(id)?;
        let off = slot * self.dim;
        Some(&self.f32_slab[off..off + self.dim])
    }

    pub fn get_bin_slice(&self, id: &str) -> Option<&[u64]> {
        let &slot = self.id_to_slot.get(id)?;
        let off = slot * self.bin_words;
        Some(&self.bin_slab[off..off + self.bin_words])
    }

    /// Computes exact f32 cosine similarity from the contiguous slab.
    pub fn exact_cosine_slot(&self, query: &[f32], slot: usize) -> f64 {
        let off = slot * self.dim;
        let slice = &self.f32_slab[off..off + self.dim];
        let len = query.len().min(self.dim);
        let mut dot = 0.0_f64;
        let mut qn = 0.0_f64;
        let mut dn = 0.0_f64;
        for i in 0..len {
            let q = query[i] as f64;
            let d = slice[i] as f64;
            dot += q * d;
            qn += q * q;
            dn += d * d;
        }
        let denom = (qn * dn).sqrt();
        if denom <= 1e-12 {
            0.0
        } else {
            (dot / denom).clamp(-1.0, 1.0)
        }
    }

    /// Fast BM25+ lexical scoring returning `(engram_id, raw_bm25_score)` sorted descending.
    pub fn search_bm25_plus(
        &self,
        query_text: &str,
        tenant_scope: Option<&str>,
        limit: usize,
    ) -> Vec<(String, f64)> {
        if self.active_docs == 0 {
            return Vec::new();
        }
        let q_terms = extract_bm25_terms(query_text, &[]);
        if q_terms.is_empty() {
            return Vec::new();
        }
        let mut q_tf: HashMap<String, f64> = HashMap::new();
        for t in q_terms {
            *q_tf.entry(t).or_insert(0.0) += 1.0;
        }

        let n_docs = self.active_docs as f64;
        let avgdl = (self.total_doc_len as f64 / n_docs).max(1.0);
        let mut scores: HashMap<usize, f64> = HashMap::new();

        for (term, q_weight) in q_tf {
            let Some(post) = self.postings.get(&term) else {
                continue;
            };
            let df = post.len() as f64;
            let idf = (1.0 + (n_docs - df + 0.5) / (df + 0.5)).ln().max(0.0);
            let phrase_boost = if term.contains(' ') { 1.35 } else { 1.0 };
            for (&slot, &tf_u32) in post {
                if self.slot_ids[slot].is_none() {
                    continue;
                }
                if let Some(tid) = tenant_scope {
                    if self.slot_tenants[slot] != tid {
                        continue;
                    }
                }
                let tf = tf_u32 as f64;
                let dl = self.doc_lens[slot] as f64;
                let norm = 1.0 - BM25_B + BM25_B * (dl / avgdl);
                let bm25_plus = idf * ((tf * (BM25_K1 + 1.0)) / (tf + BM25_K1 * norm) + BM25_DELTA);
                *scores.entry(slot).or_insert(0.0) += bm25_plus * q_weight.sqrt() * phrase_boost;
            }
        }

        let mut ranked: Vec<(String, f64)> = scores
            .into_iter()
            .filter_map(|(slot, s)| self.slot_ids[slot].clone().map(|id| (id, s)))
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        if limit > 0 && ranked.len() > limit {
            ranked.truncate(limit);
        }
        ranked
    }

    /// Hybrid vector search: exact scan below 256 docs, or HNSW + 1-bit binary slab prefilter
    /// refined by exact f32 slab cosine above 256 docs.
    pub fn search_vector(
        &self,
        query_vec: &[f32],
        tenant_scope: Option<&str>,
        limit: usize,
    ) -> Vec<(String, f64)> {
        if self.active_docs == 0 || query_vec.is_empty() {
            return Vec::new();
        }
        let mut q_norm_vec = vec![0.0_f32; self.dim];
        let copy_len = query_vec.len().min(self.dim);
        for i in 0..copy_len {
            let v = query_vec[i];
            q_norm_vec[i] = if v.is_finite() { v } else { 0.0 };
        }
        let q_mag: f32 = q_norm_vec.iter().map(|x| x * x).sum::<f32>().sqrt();
        if q_mag <= 1e-9 {
            return Vec::new();
        }

        let mut candidate_slots: Vec<usize> = Vec::new();
        // Contiguous f32 slab (4096 * 64 * 4B = 1 MiB) stays L2-cache resident and gives
        // 100% exact vector recall in ~0.10 ms; above 4096 docs switch to O(log N) HNSW + binary slab.
        if self.active_docs <= 4096 {
            for (slot, opt_id) in self.slot_ids.iter().enumerate() {
                if opt_id.is_some()
                    && tenant_scope.is_none_or(|tid| self.slot_tenants[slot] == tid)
                {
                    candidate_slots.push(slot);
                }
            }
        } else {
            let qv = QuantizedVec::from_f32(&q_norm_vec);
            let ef = (limit * 3).max(64);
            let hnsw_hits = self.hnsw.search(&qv, ef, |_| true);
            let mut seen = HashSet::with_capacity(ef * 2);
            for (_, id) in hnsw_hits {
                if let Some(&slot) = self.id_to_slot.get(&id) {
                    if tenant_scope.is_none_or(|tid| self.slot_tenants[slot] == tid)
                        && seen.insert(slot)
                    {
                        candidate_slots.push(slot);
                    }
                }
            }
            // Only supplement with 1-bit binary Hamming sweep if HNSW returned fewer than `limit` candidates.
            if candidate_slots.len() < limit {
                let q_bin = quantize_binary_words(&q_norm_vec);
                let mut hamming_top: Vec<(u32, usize)> = Vec::with_capacity(self.active_docs);
                for (slot, opt_id) in self.slot_ids.iter().enumerate() {
                    if opt_id.is_none()
                        || tenant_scope.is_some_and(|tid| self.slot_tenants[slot] != tid)
                    {
                        continue;
                    }
                    let off = slot * self.bin_words;
                    let mut dist = 0u32;
                    for w in 0..self.bin_words {
                        dist += (q_bin[w] ^ self.bin_slab[off + w]).count_ones();
                    }
                    hamming_top.push((dist, slot));
                }
                hamming_top.sort_unstable_by_key(|&(d, s)| (d, s));
                for (_, slot) in hamming_top.into_iter().take(limit.max(32)) {
                    if seen.insert(slot) {
                        candidate_slots.push(slot);
                    }
                }
            }
        }

        let mut scored: Vec<(String, f64)> = candidate_slots
            .into_iter()
            .filter_map(|slot| {
                let id = self.slot_ids[slot].as_ref()?;
                let cos = self.exact_cosine_slot(&q_norm_vec, slot);
                Some((id.clone(), cos))
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        if limit > 0 && scored.len() > limit {
            scored.truncate(limit);
        }
        scored
    }
}

/// Extracts stemmed unigrams + non-numeric phrase bigrams for BM25+.
pub fn extract_bm25_terms(content: &str, tags: &[String]) -> Vec<String> {
    let mut base = tokenize(content);
    for t in tags {
        base.extend(tokenize(t));
    }
    let mut out = Vec::with_capacity(base.len() * 2);
    let mut alpha_prev: Option<String> = None;

    for tok in base {
        let stem = light_stem(&tok);
        out.push(tok.clone());
        if stem != tok && stem.len() >= 3 {
            out.push(stem.clone());
        }
        let is_letter_only = tok.chars().all(|c| c.is_alphabetic());
        if is_letter_only {
            if let Some(prev) = &alpha_prev {
                out.push(format!("{prev} {stem}"));
            }
            alpha_prev = Some(stem);
        } else {
            alpha_prev = None;
        }
    }
    out
}

// ============================================================================
// Frozen `POST /v1/recall/turbo` Request & Response Contracts
// ============================================================================

fn default_top_k() -> usize {
    10
}
fn default_session_id() -> String {
    "default-session".to_string()
}
fn default_fusion() -> String {
    "rrf".to_string()
}
fn default_rrf_k() -> usize {
    60
}
fn default_ppr_damping() -> f64 {
    0.85
}
fn default_ppr_iterations() -> usize {
    20
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboSignalWeights {
    #[serde(default = "default_w_vector")]
    pub vector: f64,
    #[serde(default = "default_w_bm25")]
    pub bm25: f64,
    #[serde(default = "default_w_graph_ppr")]
    pub graph_ppr: f64,
    #[serde(default = "default_w_recency")]
    pub recency: f64,
    #[serde(default = "default_w_q_utility")]
    pub q_utility: f64,
}

fn default_w_vector() -> f64 {
    0.40
}
fn default_w_bm25() -> f64 {
    0.25
}
fn default_w_graph_ppr() -> f64 {
    0.20
}
fn default_w_recency() -> f64 {
    0.05
}
fn default_w_q_utility() -> f64 {
    0.10
}

impl Default for TurboSignalWeights {
    fn default() -> Self {
        Self {
            vector: 0.40,
            bm25: 0.25,
            graph_ppr: 0.20,
            recency: 0.05,
            q_utility: 0.10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboRecallRequest {
    pub query_text: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
    #[serde(default = "default_session_id")]
    pub session_id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub as_of: Option<i64>,
    #[serde(default)]
    pub include_peers: bool,
    #[serde(default = "default_fusion")]
    pub fusion: String,
    #[serde(default = "default_rrf_k")]
    pub rrf_k: usize,
    #[serde(default = "default_ppr_damping")]
    pub ppr_damping: f64,
    #[serde(default = "default_ppr_iterations")]
    pub ppr_iterations: usize,
    #[serde(default)]
    pub min_score: f64,
    #[serde(default = "default_true")]
    pub prefer_blood: bool,
    #[serde(default)]
    pub weights: TurboSignalWeights,
}

impl Default for TurboRecallRequest {
    fn default() -> Self {
        Self {
            query_text: String::new(),
            top_k: 10,
            session_id: "default-session".into(),
            tags: Vec::new(),
            as_of: None,
            include_peers: false,
            fusion: "rrf".into(),
            rrf_k: 60,
            ppr_damping: 0.85,
            ppr_iterations: 20,
            min_score: 0.0,
            prefer_blood: true,
            weights: TurboSignalWeights::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboSignalAvailability {
    pub vector: bool,
    pub bm25: bool,
    pub graph_ppr: bool,
    pub recency: bool,
    pub q_utility: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboSignalsDisclosure {
    pub availability: TurboSignalAvailability,
    pub active_weights: TurboSignalWeights,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboCandidatesEvaluated {
    pub fts5_bm25: usize,
    pub hnsw_vector: usize,
    pub ppr_expanded: usize,
    pub union_total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboHitRanks {
    pub vector: Option<usize>,
    pub bm25: Option<usize>,
    pub graph_ppr: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboHitBreakdown {
    pub vector: f64,
    pub bm25: f64,
    pub graph_ppr: f64,
    pub recency: f64,
    pub q_utility: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboRecallHit {
    pub engram_id: String,
    pub kind: String,
    pub tier: String,
    pub privacy_tier: String,
    pub content: String,
    pub score: f64,
    pub age_damp: Option<f64>,
    pub ranks: TurboHitRanks,
    pub breakdown: TurboHitBreakdown,
    pub contributions: TurboHitBreakdown,
    pub provenance: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurboRecallResponse {
    pub query_id: String,
    pub tenant_id: String,
    pub engine: String,
    pub fusion: String,
    pub rrf_k: usize,
    pub as_of: Option<i64>,
    pub latency_ms: f64,
    pub signals: TurboSignalsDisclosure,
    pub candidates_evaluated: TurboCandidatesEvaluated,
    pub hits: Vec<TurboRecallHit>,
}

fn is_engram_eligible(actor: &EngramActor, tenant_scope: Option<&str>, as_of: Option<i64>) -> bool {
    if tenant_scope.is_some_and(|tid| actor.tenant_id != tid) {
        return false;
    }
    if actor.provenance.revoked {
        return false;
    }
    if let Some(t) = as_of {
        if actor.created_at > t {
            return false;
        }
        if actor.deleted_at.is_some_and(|d| d <= t) {
            return false;
        }
        if actor.quarantined {
            return false;
        }
        true
    } else {
        actor.is_active
            && actor.deleted_at.is_none()
            && !actor.quarantined
            && actor.superseded_by.is_none()
            && actor.tier != MemoryTier::Archived
    }
}

/// Runs sparse multi-hop Personalized PageRank over bidirectional graph edges + pheromones.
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

    // Build strictly local O(deg^2) 2-hop weighted neighborhood from seeds (zero full-corpus scans).
    // HiveNode stores bidirectional edges on `actor.edges`, so walking `actor.edges` directly is O(local).
    let mut adj: HashMap<String, Vec<(String, f64)>> = HashMap::new();
    let mut min_hops: HashMap<String, i64> = HashMap::new();
    let mut frontier: Vec<String> = Vec::new();
    for (sid, _) in seeds {
        if node
            .engrams
            .get(sid)
            .is_some_and(|a| is_engram_eligible(a, tenant_scope, as_of))
        {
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
            let mut neighbors: Vec<(String, f64)> = Vec::new();
            if let Some(actor) = node.engrams.get(u) {
                for ed in &actor.edges {
                    if ed.edge_type == crate::types::EdgeType::Contradicts {
                        continue;
                    }
                    if node
                        .engrams
                        .get(&ed.target_id)
                        .is_some_and(|dst| is_engram_eligible(dst, tenant_scope, as_of))
                    {
                        let pher = node.stigmergy.edge_strength(u, &ed.target_id) as f64;
                        let type_boost = match ed.edge_type {
                            crate::types::EdgeType::Causes
                            | crate::types::EdgeType::Refines
                            | crate::types::EdgeType::DerivedFrom => 1.45,
                            crate::types::EdgeType::CoUseful | crate::types::EdgeType::Shortcut => {
                                1.25
                            }
                            _ => 1.0,
                        };
                        let w = (ed.weight as f64).max(0.1) * type_boost * (1.0 + pher.min(3.0) * 1.2);
                        neighbors.push((ed.target_id.clone(), w));
                    }
                }
            }
            if !neighbors.is_empty() {
                for (v, _) in &neighbors {
                    if visited.insert(v.clone()) {
                        min_hops.insert(v.clone(), hop);
                        next_frontier.push(v.clone());
                    }
                }
                adj.insert(u.clone(), neighbors);
            }
        }
        frontier = next_frontier;
        if frontier.is_empty() {
            break;
        }
    }

    // Add edges among 2-hop boundary nodes for proper PPR transition weights.
    for u in &visited {
        if adj.contains_key(u) {
            continue;
        }
        let mut neighbors = Vec::new();
        if let Some(actor) = node.engrams.get(u) {
            for ed in &actor.edges {
                if visited.contains(&ed.target_id)
                    && ed.edge_type != crate::types::EdgeType::Contradicts
                {
                    let pher = node.stigmergy.edge_strength(u, &ed.target_id) as f64;
                    let w = (ed.weight as f64).max(0.1) * (1.0 + pher.min(3.0) * 1.2);
                    neighbors.push((ed.target_id.clone(), w));
                }
            }
        }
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

    let mut r: HashMap<String, f64> = seed_vec.clone();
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

    // Discount hop-0 self-teleportation mass so 1-2 hop graph neighbors (e.g. linked
    // resolutions/postmortems) receive strong distinct graph_ppr signal rather than being
    // eclipsed by the seed node's own teleportation mass (which already scored high in BM25/vector).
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

/// Executes the full Cortex Turbo Recall pipeline (`POST /v1/recall/turbo`).
pub fn execute_turbo_recall(
    node: &HiveNode,
    bridge: &BloodBridge,
    tenant_scope: Option<&str>,
    req: &TurboRecallRequest,
) -> TurboRecallResponse {
    let start = Instant::now();
    let top_k = req.top_k.clamp(1, 200);
    let cand_width = (top_k * 5).max(40);
    let fusion_mode = if req.fusion.trim().eq_ignore_ascii_case("linear") {
        "linear"
    } else {
        "rrf"
    };
    let rrf_k = req.rrf_k.clamp(1, 1000);
    let now_ref = req.as_of.unwrap_or_else(now_unix_secs);

    let query_vec = node.embedder.embed(&req.query_text);
    let raw_vec_hits = node
        .turbo_index
        .search_vector(&query_vec, tenant_scope, cand_width + 16);
    let raw_bm25_hits =
        node.turbo_index
            .search_bm25_plus(&req.query_text, tenant_scope, cand_width + 16);

    // Filter by validity BEFORE bounding candidate window so invalidated/revoked notes never crowd out valid hits.
    let vec_hits: Vec<(String, f64)> = raw_vec_hits
        .into_iter()
        .filter(|(id, _)| {
            node.engrams
                .get(id)
                .is_some_and(|a| is_engram_eligible(a, tenant_scope, req.as_of))
        })
        .take(cand_width)
        .collect();

    let bm25_hits: Vec<(String, f64)> = raw_bm25_hits
        .into_iter()
        .filter(|(id, _)| {
            node.engrams
                .get(id)
                .is_some_and(|a| is_engram_eligible(a, tenant_scope, req.as_of))
        })
        .take(cand_width)
        .collect();

    let mut vec_score_map: HashMap<String, f64> = HashMap::with_capacity(vec_hits.len());
    let mut vec_rank_map: HashMap<String, usize> = HashMap::with_capacity(vec_hits.len());
    for (idx, (id, cos)) in vec_hits.iter().enumerate() {
        vec_score_map.insert(id.clone(), ((cos + 1.0) * 0.5).clamp(0.0, 1.0));
        vec_rank_map.insert(id.clone(), idx + 1);
    }

    let max_bm25 = bm25_hits
        .iter()
        .map(|(_, s)| *s)
        .fold(0.0_f64, f64::max)
        .max(1e-9);
    let mut bm25_raw_map: HashMap<String, f64> = HashMap::with_capacity(bm25_hits.len());
    let mut bm25_norm_map: HashMap<String, f64> = HashMap::with_capacity(bm25_hits.len());
    let mut bm25_rank_map: HashMap<String, usize> = HashMap::with_capacity(bm25_hits.len());
    for (idx, (id, s)) in bm25_hits.iter().enumerate() {
        bm25_raw_map.insert(id.clone(), *s);
        bm25_norm_map.insert(id.clone(), (s / max_bm25).clamp(0.0, 1.0));
        bm25_rank_map.insert(id.clone(), idx + 1);
    }

    // Seed multi-hop PPR with top 5 distinct strong notes from BM25 + vector hits.
    let mut seed_scores: HashMap<String, f64> = HashMap::new();
    for (id, &s) in &bm25_norm_map {
        *seed_scores.entry(id.clone()).or_insert(0.0) += s * 0.6;
    }
    for (id, &s) in &vec_score_map {
        *seed_scores.entry(id.clone()).or_insert(0.0) += s * 0.4;
    }
    let mut seeds: Vec<(String, f64)> = seed_scores.into_iter().collect();
    seeds.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    seeds.truncate(5);

    let (ppr_map, ppr_hops) = run_personalized_pagerank(
        node,
        &seeds,
        tenant_scope,
        req.as_of,
        req.ppr_damping,
        req.ppr_iterations,
    );

    let mut ppr_ranked: Vec<(String, f64)> = ppr_map
        .iter()
        .filter(|(_, &v)| v > 1e-6)
        .map(|(k, &v)| (k.clone(), v))
        .collect();
    ppr_ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut ppr_rank_map: HashMap<String, usize> = HashMap::with_capacity(ppr_ranked.len());
    for (idx, (id, _)) in ppr_ranked.iter().enumerate() {
        ppr_rank_map.insert(id.clone(), idx + 1);
    }

    // Candidate union (true graph expansion: includes PPR-discovered nodes).
    let mut union_ids: HashSet<String> = HashSet::new();
    for (id, _) in &vec_hits {
        union_ids.insert(id.clone());
    }
    for (id, _) in &bm25_hits {
        union_ids.insert(id.clone());
    }
    for (id, _) in &ppr_ranked {
        union_ids.insert(id.clone());
    }

    // Optional tag filter if caller specified tags.
    let tag_filter: HashSet<String> = req
        .tags
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let candidates: Vec<String> = union_ids
        .into_iter()
        .filter(|id| {
            node.engrams.get(id).is_some_and(|a| {
                if !is_engram_eligible(a, tenant_scope, req.as_of) {
                    return false;
                }
                if !tag_filter.is_empty() {
                    a.tags
                        .iter()
                        .any(|t| tag_filter.contains(&t.trim().to_ascii_lowercase()))
                } else {
                    true
                }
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

    // Optional Blood native rerank over ALL union candidates (compact scalar payload:
    // empty `text` and `query` so Blood skips redundant re-tokenization / mini-IDF distortion
    // and scores exact corpus BM25+, vector cosine, RRF, pheromone, tier, recency, and graph hops
    // across the full candidate union with zero truncation bias).
    let mut blood_score_map: HashMap<String, f64> = HashMap::new();
    let mut engine = "rust".to_string();
    if req.prefer_blood && bridge.is_blood_available() && !candidates.is_empty() {
        let blood_cands: Vec<BloodRerankCandidate> = candidates
            .iter()
            .filter_map(|id| {
                let a = node.engrams.get(id)?;
                let v_cos = vec_score_map
                    .get(id)
                    .map(|&n| n * 2.0 - 1.0)
                    .unwrap_or_else(|| {
                        node.turbo_index
                            .id_to_slot
                            .get(id)
                            .map(|&slot| node.turbo_index.exact_cosine_slot(&query_vec, slot))
                            .unwrap_or(0.0)
                    });
                let bm = bm25_raw_map.get(id).copied().unwrap_or(0.0);
                let pher = a
                    .edges
                    .iter()
                    .map(|e| node.stigmergy.edge_strength(&a.id, &e.target_id) as f64)
                    .fold(0.0_f64, f64::max);
                let age = (now_ref - a.last_activated_at).max(0) as f64;
                // Reward graph-expanded 1-2 hop neighbors distinctly in Blood's graph_hop_bonus.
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
                    bm25_score: bm,
                    vector_score: v_cos,
                    vec_f64: Vec::new(),
                    vec_i8: Vec::new(),
                    vec_bin: Vec::new(),
                    pheromone: pher,
                    tier: tier_str.to_string(),
                    age_secs: age,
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
        let (bhits, eng) = bridge.rerank(
            "",
            &[],
            &[],
            &[],
            0,
            blood_cands.len(),
            &bw,
            &blood_cands,
            true,
        );
        if eng == "blood" && !bhits.is_empty() {
            engine = "blood".to_string();
            for h in bhits {
                blood_score_map.insert(h.id, h.score.clamp(0.0, 1.0));
            }
        }
    }

    let rrf_k_f = rrf_k as f64;
    let rank_scale = (rrf_k_f * 0.10).max(4.0);

    // Score lightweight structs over the entire candidate union FIRST; defer regex credential
    // redaction and provenance JSON serialization until AFTER sorting and truncating to `top_k`.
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

    let mut scored: Vec<ScoredCandidate<'_>> = Vec::with_capacity(candidates.len());

    for id in &candidates {
        let Some(actor) = node.engrams.get(id) else {
            continue;
        };
        let v_sig = vec_score_map.get(id).copied().unwrap_or_else(|| {
            node.turbo_index
                .id_to_slot
                .get(id)
                .map(|&slot| {
                    ((node.turbo_index.exact_cosine_slot(&query_vec, slot) + 1.0) * 0.5)
                        .clamp(0.0, 1.0)
                })
                .unwrap_or(0.0)
        });
        let b_sig = bm25_norm_map.get(id).copied().unwrap_or(0.0);
        let g_sig = ppr_map.get(id).copied().unwrap_or(0.0);
        let age_secs = (now_ref - actor.last_activated_at).max(0) as f64;
        let rec_sig = 0.5_f64.powf(age_secs / RECENCY_HALF_LIFE_SECS).clamp(0.0, 1.0);
        let q_sig = (actor.q_value as f64).clamp(0.0, 1.0);

        let v_rank = vec_rank_map.get(id).copied();
        let b_rank = bm25_rank_map.get(id).copied();
        let g_rank = ppr_rank_map.get(id).copied();

        let (c_vec, c_bm25, c_ppr, c_rec, c_q) = if fusion_mode == "rrf" {
            // Calibrated score-preserving hybrid RRF: multiplicative top-rank consensus on
            // exact normalized signal magnitudes (zero noise inflation on low-signal ranks),
            // combined with stigmergic pheromone trails, MemRL Q-utility, and tier trust.
            let v_rb = v_rank
                .map(|r| rank_scale / (rank_scale + (r - 1) as f64))
                .unwrap_or(0.0);
            let b_rb = b_rank
                .map(|r| rank_scale / (rank_scale + (r - 1) as f64))
                .unwrap_or(0.0);
            let g_rb = g_rank
                .map(|r| rank_scale / (rank_scale + (r - 1) as f64))
                .unwrap_or(0.0);

            let tier_trust = match actor.tier {
                MemoryTier::Perm => 1.0,
                MemoryTier::Long => 0.88,
                MemoryTier::Medium => 0.62,
                MemoryTier::Short => 0.35,
                MemoryTier::Temp => 0.20,
                MemoryTier::Archived => 0.05,
            };
            let mut cv = active_weights.vector * v_sig * (0.85 + 0.15 * v_rb);
            let cb = active_weights.bm25 * b_sig * (0.80 + 0.20 * b_rb);
            let cg = active_weights.graph_ppr * g_sig * (0.80 + 0.20 * g_rb);
            // Relevance gate ensures high-Q/Perm documents only receive utility/recency lift
            // proportional to actual semantic, lexical, or graph evidence (never hijacking unrelated queries).
            let rel_gate = (b_sig.max(g_sig).max(((v_sig - 0.45).max(0.0)) * 2.0)).clamp(0.0, 1.0);
            let cr = active_weights.recency * rec_sig * rel_gate;
            let cq = active_weights.q_utility
                * (0.65 * q_sig + 0.35 * tier_trust)
                * rel_gate;
            if let Some(&bs) = blood_score_map.get(id) {
                // Uniform full-union Blood native rerank fusion gated by evidence strength.
                cv = (cv + bs * 0.14 * (0.15 + 0.85 * rel_gate)).max(0.0);
            }
            (cv, cb, cg, cr, cq)
        } else {
            // Availability-renormalized weighted linear sum.
            (
                active_weights.vector * v_sig,
                active_weights.bm25 * b_sig,
                active_weights.graph_ppr * g_sig,
                active_weights.recency * rec_sig,
                active_weights.q_utility * q_sig,
            )
        };

        let is_provisional =
            !matches!(actor.tier, MemoryTier::Long | MemoryTier::Perm) && !actor.tier_locked;
        let age_damp = if req.as_of.is_none()
            && is_provisional
            && (now_ref - actor.created_at) > PROVISIONAL_AGE_THRESHOLD_SECS
        {
            Some(PROVISIONAL_AGE_DAMP)
        } else {
            None
        };

        let raw_sum = c_vec + c_bm25 + c_ppr + c_rec + c_q;
        let final_score = raw_sum * age_damp.unwrap_or(1.0);
        if final_score < req.min_score {
            continue;
        }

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
            c_vec,
            c_bm25,
            c_ppr,
            c_rec,
            c_q,
        });
    }

    scored.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.actor.id.cmp(&b.actor.id))
    });
    scored.truncate(top_k);

    let hits: Vec<TurboRecallHit> = scored
        .into_iter()
        .map(|sc| {
            let prov_json =
                serde_json::to_value(&sc.actor.provenance).unwrap_or(serde_json::json!({}));
            TurboRecallHit {
                engram_id: sc.actor.id.clone(),
                kind: sc.actor.kind.as_str().to_string(),
                tier: sc.actor.tier.as_str().to_string(),
                privacy_tier: sc.actor.privacy_tier.as_str().to_string(),
                content: redact_for_serving(&sc.actor.content),
                score: sc.score,
                age_damp: sc.age_damp,
                ranks: TurboHitRanks {
                    vector: sc.v_rank,
                    bm25: sc.b_rank,
                    graph_ppr: sc.g_rank,
                },
                breakdown: TurboHitBreakdown {
                    vector: sc.v_sig,
                    bm25: sc.b_sig,
                    graph_ppr: sc.g_sig,
                    recency: sc.rec_sig,
                    q_utility: sc.q_sig,
                },
                contributions: TurboHitBreakdown {
                    vector: sc.c_vec,
                    bm25: sc.c_bm25,
                    graph_ppr: sc.c_ppr,
                    recency: sc.c_rec,
                    q_utility: sc.c_q,
                },
                provenance: prov_json,
            }
        })
        .collect();

    TurboRecallResponse {
        query_id: format!("tq_{}", Uuid::new_v4().simple()),
        tenant_id: tenant_scope.unwrap_or("default").to_string(),
        engine,
        fusion: fusion_mode.to_string(),
        rrf_k,
        as_of: req.as_of,
        latency_ms: start.elapsed().as_secs_f64() * 1000.0,
        signals: TurboSignalsDisclosure {
            availability: avail,
            active_weights,
        },
        candidates_evaluated: TurboCandidatesEvaluated {
            fts5_bm25: bm25_hits.len(),
            hnsw_vector: vec_hits.len(),
            ppr_expanded: ppr_ranked.len(),
            union_total: candidates.len(),
        },
        hits,
    }
}

fn renormalize_weights(w: &TurboSignalWeights, avail: &TurboSignalAvailability) -> TurboSignalWeights {
    let v = if avail.vector { w.vector.max(0.0) } else { 0.0 };
    let b = if avail.bm25 { w.bm25.max(0.0) } else { 0.0 };
    let g = if avail.graph_ppr { w.graph_ppr.max(0.0) } else { 0.0 };
    let r = if avail.recency { w.recency.max(0.0) } else { 0.0 };
    let q = if avail.q_utility { w.q_utility.max(0.0) } else { 0.0 };
    let sum = v + b + g + r + q;
    if sum <= 1e-12 {
        return TurboSignalWeights {
            vector: 0.0,
            bm25: 0.0,
            graph_ppr: 0.0,
            recency: 0.0,
            q_utility: 0.0,
        };
    }
    TurboSignalWeights {
        vector: v / sum,
        bm25: b / sum,
        graph_ppr: g / sum,
        recency: r / sum,
        q_utility: q / sum,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embeddings::{Embedder, LocalHashEmbedder};

    #[test]
    fn slab_upsert_search_and_delete_roundtrip() {
        let emb = LocalHashEmbedder::default();
        let mut idx = TurboIndex::new(emb.dim());
        let v1 = emb.embed("barnes hut quadtree spatial layout engine");
        let v2 = emb.embed("sqlite wal checkpoint durability transaction");
        idx.upsert("e1", "default", "barnes hut quadtree spatial layout engine", &["graph".into()], &v1);
        idx.upsert("e2", "default", "sqlite wal checkpoint durability transaction", &["db".into()], &v2);
        assert_eq!(idx.active_count(), 2);

        let bm = idx.search_bm25_plus("barnes hut quadtree", Some("default"), 5);
        assert_eq!(bm[0].0, "e1");

        let vh = idx.search_vector(&emb.embed("quadtree spatial layout"), Some("default"), 5);
        assert_eq!(vh[0].0, "e1");

        assert!(idx.remove("e1"));
        assert_eq!(idx.active_count(), 1);
        let bm2 = idx.search_bm25_plus("barnes hut quadtree", Some("default"), 5);
        assert!(bm2.is_empty());
    }
}
