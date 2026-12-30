use std::sync::atomic::Ordering;
use std::time::Instant;

use super::ffi;
use super::types::{BloodForceConfig, BloodForceLink, BloodForceNode, BloodLayoutResult};
use super::BloodBridge;

impl BloodBridge {
    pub fn ffi_hamming_slab(
        &self,
        query_words: &[u64],
        docs_flat: &[u64],
        num_docs: usize,
        words_per_doc: usize,
        top_k: usize,
    ) -> Option<Vec<(u32, u32)>> {
        if !self.is_ffi_available() || num_docs == 0 || words_per_doc == 0 || top_k == 0 {
            return None;
        }
        let t0 = Instant::now();
        match ffi::ffi_hamming_topk(query_words, docs_flat, num_docs, words_per_doc, top_k) {
            Ok(hits) => {
                self.ffi_stats.ffi_calls.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats.requests.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats.batch_hamming.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats
                    .total_latency_ns
                    .fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                Some(hits)
            }
            Err(e) => {
                self.record_ffi_error(e);
                None
            }
        }
    }

    pub fn ffi_cosine_i8_slab(
        &self,
        query_i8: &[i8],
        docs_flat: &[i8],
        num_docs: usize,
        dim: usize,
        top_k: usize,
    ) -> Option<Vec<(u32, f32)>> {
        if !self.is_ffi_available() || num_docs == 0 || dim == 0 || top_k == 0 {
            return None;
        }
        let t0 = Instant::now();
        match ffi::ffi_cosine_i8_topk(query_i8, docs_flat, num_docs, dim, top_k) {
            Ok(hits) => {
                self.ffi_stats.ffi_calls.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats.requests.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats.batch_cosine_i8.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats
                    .total_latency_ns
                    .fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                Some(hits)
            }
            Err(e) => {
                self.record_ffi_error(e);
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ffi_hybrid_rerank_flat(
        &self,
        vec_scores: &[f32],
        bm25_scores: &[f32],
        ppr_scores: &[f32],
        pheromones: &[f32],
        tier_boosts: &[f32],
        recencies: &[f32],
        q_values: &[f32],
        weights: &[f32; 8],
        top_k: usize,
    ) -> Option<Vec<(u32, f32)>> {
        if !self.is_ffi_available() || vec_scores.is_empty() || top_k == 0 {
            return None;
        }
        let t0 = Instant::now();
        match ffi::ffi_hybrid_rerank(
            vec_scores, bm25_scores, ppr_scores, pheromones, tier_boosts, recencies, q_values,
            weights, top_k,
        ) {
            Ok(hits) => {
                self.ffi_stats.ffi_calls.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats.requests.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats.reranks.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats
                    .total_latency_ns
                    .fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                Some(hits)
            }
            Err(e) => {
                self.record_ffi_error(e);
                None
            }
        }
    }

    pub(super) fn layout_via_ffi(
        &self,
        nodes: &[BloodForceNode],
        links: &[BloodForceLink],
        config: &BloodForceConfig,
    ) -> Option<BloodLayoutResult> {
        let t0 = Instant::now();
        match ffi::run_barnes_hut_layout_ffi(nodes, links, config) {
            Ok(res) => {
                self.ffi_stats.ffi_calls.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats.requests.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats.layouts.fetch_add(1, Ordering::Relaxed);
                self.ffi_stats
                    .total_latency_ns
                    .fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
                Some(res)
            }
            Err(e) => {
                self.record_ffi_error(e);
                None
            }
        }
    }

    fn record_ffi_error(&self, e: String) {
        self.ffi_stats.errors.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.inner.lock() {
            g.last_error = Some(e);
        }
    }
}
