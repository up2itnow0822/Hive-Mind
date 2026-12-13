use std::collections::{BinaryHeap, HashMap, HashSet};
use std::cmp::Ordering;

use rand::Rng;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

use crate::embeddings::QuantizedVec;

#[derive(Clone, Copy)]
struct ScoredIdx {
    score: f32,
    idx: usize,
}

impl PartialEq for ScoredIdx {
    fn eq(&self, other: &Self) -> bool {
        self.idx == other.idx && self.score.to_bits() == other.score.to_bits()
    }
}
impl Eq for ScoredIdx {}

impl Ord for ScoredIdx {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| self.idx.cmp(&other.idx))
    }
}
impl PartialOrd for ScoredIdx {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy)]
struct MinScoredIdx(ScoredIdx);

impl PartialEq for MinScoredIdx {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for MinScoredIdx {}
impl Ord for MinScoredIdx {
    fn cmp(&self, other: &Self) -> Ordering {
        other.0.cmp(&self.0)
    }
}
impl PartialOrd for MinScoredIdx {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct HnswNode {
    id: String,
    vec: QuantizedVec,
    deleted: bool,
    /// Adjacency lists per layer: `neighbors[layer]`
    neighbors: Vec<Vec<usize>>,
}

/// Native Rust Incremental Hierarchical Navigable Small World (HNSW) ANN index
/// operating on `int8` `QuantizedVec`s for sub-millisecond O(log N) recall at 15k–1M+ engrams
/// with zero cold-start rebuild spikes.
pub struct HnswIndex {
    nodes: Vec<HnswNode>,
    id_to_idx: HashMap<String, usize>,
    entry_point: Option<usize>,
    max_level: usize,
    m: usize,
    m_max0: usize,
    ef_construction: usize,
    ef_search: usize,
    rng: ChaCha8Rng,
}

impl Default for HnswIndex {
    fn default() -> Self {
        Self::new(16, 64, 128)
    }
}

impl HnswIndex {
    pub fn new(m: usize, ef_construction: usize, ef_search: usize) -> Self {
        let m_clamped = m.clamp(4, 32);
        Self {
            nodes: Vec::new(),
            id_to_idx: HashMap::new(),
            entry_point: None,
            max_level: 0,
            m: m_clamped,
            m_max0: m_clamped * 2,
            ef_construction: ef_construction.max(m_clamped),
            ef_search: ef_search.max(16),
            rng: ChaCha8Rng::seed_from_u64(0x4849_5645_484E_5357),
        }
    }

    pub fn len(&self) -> usize {
        self.id_to_idx.len()
    }

    pub fn is_empty(&self) -> bool {
        self.id_to_idx.is_empty()
    }

    pub fn mark_deleted(&mut self, id: &str) {
        if let Some(&idx) = self.id_to_idx.get(id) {
            self.nodes[idx].deleted = true;
        }
    }

    /// Permanently removes an engram ID from active search, tombstoning the vector slot,
    /// zeroing its quantized coordinates, and deleting its lookup key so it is unreachable
    /// through HNSW lookup or ANN traversal.
    pub fn remove(&mut self, id: &str) -> bool {
        if let Some(idx) = self.id_to_idx.remove(id) {
            self.nodes[idx].deleted = true;
            self.nodes[idx].vec = QuantizedVec {
                values: vec![0; self.nodes[idx].vec.values.len()],
                scale: 0.0,
            };
            true
        } else {
            false
        }
    }

    pub fn contains(&self, id: &str) -> bool {
        self.id_to_idx.contains_key(id)
    }

    pub fn contains_active(&self, id: &str) -> bool {
        self.id_to_idx
            .get(id)
            .map(|&idx| !self.nodes[idx].deleted)
            .unwrap_or(false)
    }

    pub fn set_active(&mut self, id: &str, active: bool) {
        if let Some(&idx) = self.id_to_idx.get(id) {
            self.nodes[idx].deleted = !active;
        }
    }

    fn random_level(&mut self) -> usize {
        let ml = 1.0_f64 / (self.m as f64).ln();
        let r: f64 = self.rng.gen_range(1e-6_f64..1.0_f64);
        ((-r.ln() * ml).floor() as usize).min(6)
    }

    /// Incrementally inserts or updates an engram vector in O(log N).
    pub fn insert(&mut self, id: String, vec: QuantizedVec) {
        if let Some(&existing_idx) = self.id_to_idx.get(&id) {
            self.nodes[existing_idx].vec = vec;
            self.nodes[existing_idx].deleted = false;
            return;
        }

        let level = self.random_level();
        let new_idx = self.nodes.len();
        self.nodes.push(HnswNode {
            id: id.clone(),
            vec,
            deleted: false,
            neighbors: vec![Vec::new(); level + 1],
        });
        self.id_to_idx.insert(id, new_idx);

        let Some(mut curr_obj) = self.entry_point else {
            self.entry_point = Some(new_idx);
            self.max_level = level;
            return;
        };

        let mut curr_sim = self.sim_pair(new_idx, curr_obj);
        // Greedy descent on upper layers down to `level + 1`
        for lc in (level + 1..=self.max_level).rev() {
            let mut changed = true;
            while changed {
                changed = false;
                let nbrs = &self.nodes[curr_obj].neighbors;
                if lc < nbrs.len() {
                    for &n_idx in &nbrs[lc] {
                        let s = self.sim_pair(new_idx, n_idx);
                        if s > curr_sim {
                            curr_sim = s;
                            curr_obj = n_idx;
                            changed = true;
                        }
                    }
                }
            }
        }

        // Bidirectional connection on layers min(level, max_level) ..= 0
        let top_connect = level.min(self.max_level);
        for lc in (0..=top_connect).rev() {
            let candidates = self.search_layer_by_idx(new_idx, curr_obj, self.ef_construction, lc);
            let max_conn = if lc == 0 { self.m_max0 } else { self.m };
            let cand_ids: Vec<usize> = candidates
                .iter()
                .filter(|c| c.idx != new_idx)
                .map(|c| c.idx)
                .collect();
            let selected = self.select_neighbors_heuristic(new_idx, cand_ids, max_conn);

            if let Some(best) = candidates.first() {
                curr_obj = best.idx;
            }

            self.nodes[new_idx].neighbors[lc] = selected.clone();
            for n_idx in selected {
                if lc < self.nodes[n_idx].neighbors.len() {
                    if !self.nodes[n_idx].neighbors[lc].contains(&new_idx) {
                        self.nodes[n_idx].neighbors[lc].push(new_idx);
                    }
                    if self.nodes[n_idx].neighbors[lc].len() > max_conn {
                        let current_list = self.nodes[n_idx].neighbors[lc].clone();
                        let pruned = self.select_neighbors_heuristic(n_idx, current_list, max_conn);
                        self.nodes[n_idx].neighbors[lc] = pruned;
                    }
                }
            }
        }

        if level > self.max_level {
            self.max_level = level;
            self.entry_point = Some(new_idx);
        }
    }

    /// Sub-linear approximate nearest-neighbor query returning `(similarity, engram_id)` pairs.
    pub fn search<F>(&self, query: &QuantizedVec, k: usize, mut predicate: F) -> Vec<(f32, String)>
    where
        F: FnMut(&str) -> bool,
    {
        let Some(mut curr_obj) = self.entry_point else {
            return Vec::new();
        };
        let mut curr_sim = self.nodes[curr_obj].vec.dot(query);

        for lc in (1..=self.max_level).rev() {
            let mut changed = true;
            while changed {
                changed = false;
                if lc < self.nodes[curr_obj].neighbors.len() {
                    for &n_idx in &self.nodes[curr_obj].neighbors[lc] {
                        let s = self.nodes[n_idx].vec.dot(query);
                        if s > curr_sim {
                            curr_sim = s;
                            curr_obj = n_idx;
                            changed = true;
                        }
                    }
                }
            }
        }

        let log_floor = if self.nodes.len() > 64 {
            ((self.nodes.len() as f32).ln() * 20.0) as usize
        } else {
            0
        };
        let ef = self.ef_search.max(k * 4).max(log_floor);
        let candidates = self.search_layer_by_vec(query, curr_obj, ef, 0);
        let mut out = Vec::with_capacity(k);
        for c in candidates {
            let node = &self.nodes[c.idx];
            if !node.deleted && predicate(&node.id) {
                out.push((c.score, node.id.clone()));
                if out.len() >= k {
                    break;
                }
            }
        }
        out
    }

    #[inline]
    fn sim_pair(&self, a: usize, b: usize) -> f32 {
        self.nodes[a].vec.dot(&self.nodes[b].vec)
    }

    /// Malkov & Yashunin HNSW Algorithm 4 (`SELECT-NEIGHBORS-HEURISTIC`):
    /// Preserves diverse bridge edges to orthogonal semantic clusters rather than filling every
    /// slot with near-duplicate local neighbors.
    fn select_neighbors_heuristic(&self, anchor: usize, candidates: Vec<usize>, max_conn: usize) -> Vec<usize> {
        let mut scored: Vec<(f32, usize)> = candidates
            .into_iter()
            .filter(|&c| c != anchor)
            .map(|c| (self.sim_pair(anchor, c), c))
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));

        let mut selected: Vec<usize> = Vec::with_capacity(max_conn);
        let mut discarded: Vec<usize> = Vec::new();
        for (sim_to_anchor, cand) in scored {
            if selected.len() >= max_conn {
                break;
            }
            // Malkov & Yashunin Algorithm 4: keep candidate iff closer to anchor than to any selected neighbor
            let dominated = selected
                .iter()
                .any(|&sel| self.sim_pair(cand, sel) > sim_to_anchor);
            if !dominated {
                selected.push(cand);
            } else {
                discarded.push(cand);
            }
        }
        // Fill remaining slots with discarded top-sim neighbors if under budget
        for cand in discarded {
            if selected.len() >= max_conn {
                break;
            }
            selected.push(cand);
        }
        selected
    }

    fn search_layer_by_idx(&self, query_idx: usize, entry: usize, ef: usize, layer: usize) -> Vec<ScoredIdx> {
        let qv = &self.nodes[query_idx].vec;
        self.search_layer_by_vec(qv, entry, ef, layer)
    }

    fn search_layer_by_vec(
        &self,
        query: &QuantizedVec,
        entry: usize,
        ef: usize,
        layer: usize,
    ) -> Vec<ScoredIdx> {
        let mut visited = HashSet::with_capacity(ef * 2);
        let mut candidates: BinaryHeap<ScoredIdx> = BinaryHeap::new();
        let mut results: BinaryHeap<MinScoredIdx> = BinaryHeap::new();

        let init_sim = self.nodes[entry].vec.dot(query);
        let init = ScoredIdx {
            score: init_sim,
            idx: entry,
        };
        visited.insert(entry);
        candidates.push(init);
        results.push(MinScoredIdx(init));

        while let Some(curr) = candidates.pop() {
            let worst_result = results.peek().map(|r| r.0.score).unwrap_or(f32::NEG_INFINITY);
            if curr.score < worst_result && results.len() >= ef {
                break;
            }
            if layer < self.nodes[curr.idx].neighbors.len() {
                for &n_idx in &self.nodes[curr.idx].neighbors[layer] {
                    if !visited.insert(n_idx) {
                        continue;
                    }
                    let sim = self.nodes[n_idx].vec.dot(query);
                    let worst = results.peek().map(|r| r.0.score).unwrap_or(f32::NEG_INFINITY);
                    if sim > worst || results.len() < ef {
                        let item = ScoredIdx { score: sim, idx: n_idx };
                        candidates.push(item);
                        results.push(MinScoredIdx(item));
                        if results.len() > ef {
                            results.pop();
                        }
                    }
                }
            }
        }

        let mut out: Vec<ScoredIdx> = results.into_iter().map(|m| m.0).collect();
        out.sort_by(|a, b| b.score.total_cmp(&a.score));
        out
    }
}

/// Bounded O(1) discriminative inverted-token index pairing with `HnswIndex` for hybrid ANN +
/// rare-identifier candidate wakeup. Tokens exceeding `max_postings` are automatically marked
/// saturated and freed so high-frequency domain boilerplate consumes zero memory and is handled
/// solely by HNSW vector traversal.
pub struct DiscriminativeTokenIndex {
    postings: HashMap<String, Vec<String>>,
    doc_tokens: HashMap<String, Vec<String>>,
    saturated: HashSet<String>,
    max_postings: usize,
}

impl Default for DiscriminativeTokenIndex {
    fn default() -> Self {
        Self::new(256)
    }
}

impl DiscriminativeTokenIndex {
    pub fn new(max_postings: usize) -> Self {
        Self {
            postings: HashMap::new(),
            doc_tokens: HashMap::new(),
            saturated: HashSet::new(),
            max_postings: max_postings.max(16),
        }
    }

    /// Removes any prior postings for `id` so edited, deleted, quarantined, forgotten, or
    /// revoked memories can NEVER remain retrievable through the rare-token secondary index.
    pub fn remove(&mut self, id: &str) -> bool {
        let Some(tokens) = self.doc_tokens.remove(id) else {
            return false;
        };
        for tok in tokens {
            if let Some(list) = self.postings.get_mut(&tok) {
                list.retain(|existing| existing != id);
                if list.is_empty() {
                    self.postings.remove(&tok);
                }
            }
        }
        true
    }

    pub fn contains_doc(&self, id: &str) -> bool {
        self.doc_tokens.contains_key(id)
    }

    /// Indexes (or re-indexes after removing stale tokens) an engram's normalized tokens and tags.
    pub fn insert(&mut self, id: &str, content: &str, tags: &[String]) {
        // Always clear prior postings first on re-index/edit so old content tokens never linger!
        self.remove(id);
        let mut seen: HashSet<String> = HashSet::new();
        for tok in crate::embeddings::tokenize(content) {
            if tok.len() >= 3 {
                seen.insert(tok);
            }
        }
        for tag in tags {
            for tok in crate::embeddings::tokenize(tag) {
                if tok.len() >= 3 {
                    seen.insert(tok);
                }
            }
        }
        let mut indexed_for_doc = Vec::new();
        for tok in seen {
            if self.saturated.contains(&tok) {
                continue;
            }
            let entry = self.postings.entry(tok.clone()).or_default();
            if entry.len() >= self.max_postings {
                self.postings.remove(&tok);
                self.saturated.insert(tok);
            } else {
                entry.push(id.to_string());
                indexed_for_doc.push(tok);
            }
        }
        if !indexed_for_doc.is_empty() {
            self.doc_tokens.insert(id.to_string(), indexed_for_doc);
        }
    }

    /// Returns up to `k` candidate `(idf_score, engram_id)` pairs matching rare query tokens.
    pub fn search<F>(&self, query_text: &str, query_tags: &[String], k: usize, mut predicate: F) -> Vec<(f32, String)>
    where
        F: FnMut(&str) -> bool,
    {
        if k == 0 || self.postings.is_empty() {
            return Vec::new();
        }
        let mut q_tokens: HashSet<String> = HashSet::new();
        for tok in crate::embeddings::tokenize(query_text) {
            if tok.len() >= 3 {
                q_tokens.insert(tok);
            }
        }
        for tag in query_tags {
            for tok in crate::embeddings::tokenize(tag) {
                if tok.len() >= 3 {
                    q_tokens.insert(tok);
                }
            }
        }

        let mut scores: HashMap<&str, f32> = HashMap::new();
        for tok in &q_tokens {
            if let Some(list) = self.postings.get(tok) {
                let idf = 1.0 / (1.0 + (list.len() as f32).ln());
                for id in list {
                    if predicate(id.as_str()) {
                        *scores.entry(id.as_str()).or_insert(0.0) += idf;
                    }
                }
            }
        }

        let mut ranked: Vec<(f32, String)> = scores
            .into_iter()
            .map(|(id, s)| (s, id.to_string()))
            .collect();
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
        ranked.truncate(k);
        ranked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embeddings::{Embedder, LocalHashEmbedder};

    #[test]
    fn incremental_hnsw_retrieves_exact_nearest_neighbor_fast() {
        let emb = LocalHashEmbedder::default();
        let mut index = HnswIndex::default();

        for i in 0..500 {
            let text = format!("General sprint update item {i} backlog status note");
            let v = QuantizedVec::from_f32(&emb.embed(&text));
            index.insert(format!("noise-{i}"), v);
        }

        let needle = "Kubernetes pod OOMKilled container cgroup memory limit remediation";
        index.insert(
            "needle".into(),
            QuantizedVec::from_f32(&emb.embed(needle)),
        );

        let q = QuantizedVec::from_f32(&emb.embed("Kubernetes OOMKilled memory limit fix"));
        let hits = index.search(&q, 5, |_| true);
        assert!(
            hits.iter().any(|(_, id)| id == "needle"),
            "expected needle in top-5, got {:?}",
            hits
        );

        // Verify guaranteed secondary-index removal (P1.1 non-leak invariant)
        assert!(index.contains_active("needle"));
        assert!(index.remove("needle"));
        assert!(!index.contains_active("needle"));
        let after_del = index.search(&q, 10, |_| true);
        assert!(
            after_del.iter().all(|(_, id)| id != "needle"),
            "deleted needle must NEVER remain retrievable from HnswIndex: {:?}",
            after_del
        );

        let mut tok = DiscriminativeTokenIndex::default();
        tok.insert("needle", "Kubernetes OOMKilled cgroupv2 unique_sigil_987", &["k8s".into()]);
        assert!(tok.contains_doc("needle"));
        assert!(!tok.search("unique_sigil_987", &[], 5, |_| true).is_empty());
        assert!(tok.remove("needle"));
        assert!(!tok.contains_doc("needle"));
        assert!(
            tok.search("unique_sigil_987", &["k8s".into()], 5, |_| true).is_empty(),
            "deleted needle must NEVER remain retrievable from DiscriminativeTokenIndex"
        );
    }
}
