use std::collections::{HashMap, HashSet};

use crate::blood_bridge::quantize_binary_words;
use crate::embeddings::QuantizedVec;
use crate::hnsw::HnswIndex;

use super::lexical::extract_bm25_terms;

const BM25_K1: f64 = 1.5;
const BM25_B: f64 = 0.75;
const BM25_DELTA: f64 = 0.5;

/// Contiguous SIMD-friendly multi-precision vector slab storing `f32`, symmetric `int8`,
/// and 1-bit sign-quantized packed `u64` embeddings in flat memory with O(1) incremental
/// upsert/delete and free-list slot reuse.
pub struct TurboIndex {
    dim: usize,
    bin_words: usize,
    f32_slab: Vec<f32>,
    i8_slab: Vec<i8>,
    i8_scales: Vec<f32>,
    bin_slab: Vec<u64>,
    slot_ids: Vec<Option<String>>,
    slot_tenants: Vec<String>,
    pub(crate) id_to_slot: HashMap<String, usize>,
    free_slots: Vec<usize>,
    hnsw: HnswIndex,
    postings: HashMap<String, HashMap<usize, u32>>,
    doc_lens: Vec<u32>,
    doc_terms: Vec<Vec<String>>,
    active_docs: usize,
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
        Self {
            dim: d,
            bin_words: d.div_ceil(64),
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

    pub fn dim(&self) -> usize { self.dim }
    pub fn active_count(&self) -> usize { self.active_docs }

    fn ensure_dim(&mut self, vec_len: usize) {
        if self.active_docs == 0 && self.slot_ids.is_empty() && vec_len >= 16 && vec_len != self.dim {
            self.dim = vec_len;
            self.bin_words = vec_len.div_ceil(64);
        }
    }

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

        let mut f32_vec = vec![0.0_f32; self.dim];
        for (dst, &src) in f32_vec.iter_mut().zip(embedding.iter()) {
            *dst = if src.is_finite() { src } else { 0.0 };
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
        for k in 0..self.bin_words {
            self.bin_slab[b_off + k] = bin.get(k).copied().unwrap_or(0);
        }

        self.hnsw.insert(id.to_string(), qv);
        self.index_lexical_slot(slot, content, tags);
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let Some(slot) = self.id_to_slot.remove(id) else {
            return false;
        };
        self.remove_lexical_slot(slot);
        self.slot_ids[slot] = None;
        self.slot_tenants[slot].clear();
        let f_off = slot * self.dim;
        self.f32_slab[f_off..f_off + self.dim].fill(0.0);
        self.i8_slab[f_off..f_off + self.dim].fill(0);
        let b_off = slot * self.bin_words;
        self.bin_slab[b_off..b_off + self.bin_words].fill(0);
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
        self.total_doc_len = self.total_doc_len.saturating_sub(self.doc_lens[slot] as u64);
        self.doc_lens[slot] = 0;
        for term in std::mem::take(&mut self.doc_terms[slot]) {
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
        Some(&self.i8_slab[slot * self.dim..(slot + 1) * self.dim])
    }

    pub fn get_f32_slice(&self, id: &str) -> Option<&[f32]> {
        let &slot = self.id_to_slot.get(id)?;
        Some(&self.f32_slab[slot * self.dim..(slot + 1) * self.dim])
    }

    pub fn get_bin_slice(&self, id: &str) -> Option<&[u64]> {
        let &slot = self.id_to_slot.get(id)?;
        Some(&self.bin_slab[slot * self.bin_words..(slot + 1) * self.bin_words])
    }

    pub fn exact_cosine_slot(&self, query: &[f32], slot: usize) -> f64 {
        let slice = &self.f32_slab[slot * self.dim..(slot + 1) * self.dim];
        let (mut dot, mut qn, mut dn) = (0.0_f64, 0.0_f64, 0.0_f64);
        for (&qf, &df) in query.iter().zip(slice.iter()) {
            let (q, d) = (qf as f64, df as f64);
            dot += q * d;
            qn += q * q;
            dn += d * d;
        }
        let denom = (qn * dn).sqrt();
        if denom <= 1e-12 { 0.0 } else { (dot / denom).clamp(-1.0, 1.0) }
    }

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
            let Some(post) = self.postings.get(&term) else { continue };
            let df = post.len() as f64;
            let idf = (1.0 + (n_docs - df + 0.5) / (df + 0.5)).ln().max(0.0);
            let phrase_boost = if term.contains(' ') { 1.35 } else { 1.0 };
            for (&slot, &tf_u32) in post {
                if self.slot_ids[slot].is_none()
                    || tenant_scope.is_some_and(|tid| self.slot_tenants[slot] != tid)
                {
                    continue;
                }
                let tf = tf_u32 as f64;
                let norm = 1.0 - BM25_B + BM25_B * (self.doc_lens[slot] as f64 / avgdl);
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
        for (dst, &src) in q_norm_vec.iter_mut().zip(query_vec.iter()) {
            *dst = if src.is_finite() { src } else { 0.0 };
        }
        if q_norm_vec.iter().map(|x| x * x).sum::<f32>().sqrt() <= 1e-9 {
            return Vec::new();
        }

        let candidate_slots = self.gather_vector_candidates(&q_norm_vec, tenant_scope, limit);
        let mut scored: Vec<(String, f64)> = candidate_slots
            .into_iter()
            .filter_map(|slot| {
                let id = self.slot_ids[slot].as_ref()?;
                Some((id.clone(), self.exact_cosine_slot(&q_norm_vec, slot)))
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        if limit > 0 && scored.len() > limit {
            scored.truncate(limit);
        }
        scored
    }

    /// Zero-copy Blood staticlib FFI vector search over contiguous `bin_slab` (1-bit Hamming)
    /// and `i8_slab` (ARMv8.2 NEON SDOT int8 cosine). Returns `None` if Blood FFI is unavailable.
    pub fn search_vector_blood_ffi(
        &self,
        query_vec: &[f32],
        tenant_scope: Option<&str>,
        limit: usize,
        bridge: &crate::blood_bridge::BloodBridge,
    ) -> Option<Vec<(String, f64)>> {
        let num_slots = self.slot_ids.len();
        if self.active_docs == 0 || num_slots == 0 || query_vec.is_empty() || !bridge.is_ffi_available() {
            return None;
        }
        let mut q_norm_vec = vec![0.0_f32; self.dim];
        for (dst, &src) in q_norm_vec.iter_mut().zip(query_vec.iter()) {
            *dst = if src.is_finite() { src } else { 0.0 };
        }
        if q_norm_vec.iter().map(|x| x * x).sum::<f32>().sqrt() <= 1e-9 {
            return Some(Vec::new());
        }

        let q_bin = quantize_binary_words(&q_norm_vec);
        let qv = QuantizedVec::from_f32(&q_norm_vec);
        let target_k = limit.max(1);
        let prefilter_k = if num_slots <= 16_384 {
            (target_k * 2).clamp(32, 256).min(num_slots)
        } else {
            (target_k * 6).clamp(256, 512).min(num_slots)
        };

        let hamming_hits = bridge.ffi_hamming_slab(
            &q_bin,
            &self.bin_slab,
            num_slots,
            self.bin_words,
            prefilter_k,
        )?;

        let cosine_pairs: Vec<(usize, f64)> = if num_slots <= 16_384 {
            let fetch_k = (target_k + 32).min(num_slots);
            bridge
                .ffi_cosine_i8_slab(&qv.values, &self.i8_slab, num_slots, self.dim, fetch_k)?
                .into_iter()
                .map(|(slot_u32, s)| (slot_u32 as usize, (s as f64).clamp(-1.0, 1.0)))
                .collect()
        } else {
            let cand_slots: Vec<usize> = hamming_hits
                .into_iter()
                .map(|(idx, _)| idx as usize)
                .filter(|&slot| {
                    slot < num_slots
                        && self.slot_ids[slot].is_some()
                        && tenant_scope.is_none_or(|tid| self.slot_tenants[slot] == tid)
                })
                .collect();
            if cand_slots.is_empty() {
                return Some(Vec::new());
            }
            let mut packed = Vec::with_capacity(cand_slots.len() * self.dim);
            for &slot in &cand_slots {
                packed.extend_from_slice(&self.i8_slab[slot * self.dim..(slot + 1) * self.dim]);
            }
            let fetch_k = (target_k + 16).min(cand_slots.len());
            bridge
                .ffi_cosine_i8_slab(&qv.values, &packed, cand_slots.len(), self.dim, fetch_k)?
                .into_iter()
                .filter_map(|(local_idx, s)| {
                    cand_slots
                        .get(local_idx as usize)
                        .map(|&slot| (slot, (s as f64).clamp(-1.0, 1.0)))
                })
                .collect()
        };

        let mut scored: Vec<(String, f64)> = cosine_pairs
            .into_iter()
            .filter_map(|(slot, cos)| {
                if slot >= num_slots || tenant_scope.is_some_and(|tid| self.slot_tenants[slot] != tid) {
                    return None;
                }
                let id = self.slot_ids[slot].as_ref()?;
                Some((id.clone(), cos))
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        if scored.len() > target_k {
            scored.truncate(target_k);
        }
        Some(scored)
    }

    fn gather_vector_candidates(
        &self,
        q_norm_vec: &[f32],
        tenant_scope: Option<&str>,
        limit: usize,
    ) -> Vec<usize> {
        // Contiguous f32 slab (4096 * 64 * 4B = 1 MiB) stays L2-cache resident and gives
        // 100% exact vector recall; above 4096 docs switch to O(log N) HNSW + binary slab.
        if self.active_docs <= 4096 {
            return self
                .slot_ids
                .iter()
                .enumerate()
                .filter(|(slot, opt_id)| {
                    opt_id.is_some() && tenant_scope.is_none_or(|tid| self.slot_tenants[*slot] == tid)
                })
                .map(|(slot, _)| slot)
                .collect();
        }

        let qv = QuantizedVec::from_f32(q_norm_vec);
        let ef = (limit * 3).max(64);
        let mut candidate_slots = Vec::new();
        let mut seen = HashSet::with_capacity(ef * 2);
        for (_, id) in self.hnsw.search(&qv, ef, |_| true) {
            if let Some(&slot) = self.id_to_slot.get(&id) {
                if tenant_scope.is_none_or(|tid| self.slot_tenants[slot] == tid) && seen.insert(slot) {
                    candidate_slots.push(slot);
                }
            }
        }
        if candidate_slots.len() < limit {
            let q_bin = quantize_binary_words(q_norm_vec);
            let mut hamming_top: Vec<(u32, usize)> = self
                .slot_ids
                .iter()
                .enumerate()
                .filter(|(slot, opt_id)| {
                    opt_id.is_some() && tenant_scope.is_none_or(|tid| self.slot_tenants[*slot] == tid)
                })
                .map(|(slot, _)| {
                    let off = slot * self.bin_words;
                    let dist = (0..self.bin_words)
                        .map(|w| (q_bin[w] ^ self.bin_slab[off + w]).count_ones())
                        .sum();
                    (dist, slot)
                })
                .collect();
            hamming_top.sort_unstable_by_key(|&(d, s)| (d, s));
            for (_, slot) in hamming_top.into_iter().take(limit.max(32)) {
                if seen.insert(slot) {
                    candidate_slots.push(slot);
                }
            }
        }
        candidate_slots
    }
}
