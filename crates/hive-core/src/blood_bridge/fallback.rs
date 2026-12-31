use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::types::{
    BloodHammingMatch, BloodRankedHit, BloodRerankCandidate, BloodRerankWeights,
};

fn is_executable_regular_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn push_ancestor_targets(base: &Path, out: &mut Vec<PathBuf>) {
    for anc in base.ancestors().take(5) {
        out.push(anc.join("blood/hive-blood-engine/target/hive-blood-engine"));
    }
}

pub fn discover_blood_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = explicit {
        candidates.push(p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("HIVE_BLOOD_BIN") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("hive-blood-engine"));
            push_ancestor_targets(dir, &mut candidates);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        push_ancestor_targets(&cwd, &mut candidates);
    }
    if let Ok(path_env) = std::env::var("PATH") {
        candidates.extend(std::env::split_paths(&path_env).map(|d| d.join("hive-blood-engine")));
    }

    candidates
        .into_iter()
        .find(|c| is_executable_regular_file(c))
        .map(|c| c.canonicalize().unwrap_or(c))
}

pub(crate) fn compute_file_sha256(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Some(hex::encode(h.finalize()))
}

pub fn rust_batch_hamming(
    dims: u64,
    query: &[u64],
    docs: &[Vec<u64>],
    top_k: usize,
) -> Vec<BloodHammingMatch> {
    let denom = dims.max(1) as f64;
    let mut out: Vec<BloodHammingMatch> = docs
        .iter()
        .enumerate()
        .map(|(idx, doc)| {
            let dist: u64 = query
                .iter()
                .zip(doc.iter())
                .map(|(a, b)| (a ^ b).count_ones() as u64)
                .sum();
            let sim = (1.0 - (dist as f64) / denom).clamp(0.0, 1.0);
            BloodHammingMatch {
                index: idx as u64,
                distance: dist,
                similarity: sim,
            }
        })
        .collect();
    out.sort_by(|a, b| a.distance.cmp(&b.distance).then_with(|| a.index.cmp(&b.index)));
    if top_k > 0 && out.len() > top_k {
        out.truncate(top_k);
    }
    out
}

pub fn rust_batch_cosine_i8(query: &[i8], docs: &[Vec<i8>]) -> Vec<f64> {
    let q_norm: f64 = query.iter().map(|&v| (v as f64).powi(2)).sum::<f64>().sqrt();
    if q_norm <= 1e-12 {
        return vec![0.0; docs.len()];
    }
    docs.iter()
        .map(|doc| {
            let mut dot = 0i64;
            let mut d_norm_sq = 0i64;
            for (&q, &d) in query.iter().zip(doc.iter()) {
                let (qi, di) = (q as i64, d as i64);
                dot += qi * di;
                d_norm_sq += di * di;
            }
            let d_norm = (d_norm_sq as f64).sqrt();
            if d_norm <= 1e-12 {
                0.0
            } else {
                ((dot as f64) / (q_norm * d_norm)).clamp(-1.0, 1.0)
            }
        })
        .collect()
}

fn ranks_desc(values: &[f64]) -> Vec<usize> {
    let n = values.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| values[b].total_cmp(&values[a]).then_with(|| a.cmp(&b)));
    let mut ranks = vec![n; n];
    for (pos, &idx) in order.iter().enumerate() {
        ranks[idx] = pos + 1;
    }
    ranks
}

pub fn rust_rerank(
    top_k: usize,
    weights: &BloodRerankWeights,
    candidates: &[BloodRerankCandidate],
) -> Vec<BloodRankedHit> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let max_bm25 = candidates
        .iter()
        .map(|c| c.bm25_score.max(0.0))
        .fold(0.0_f64, f64::max)
        .max(1e-9);
    let vec_vals: Vec<f64> = candidates.iter().map(|c| c.vector_score).collect();
    let bm_vals: Vec<f64> = candidates.iter().map(|c| c.bm25_score).collect();
    let vec_rank = ranks_desc(&vec_vals);
    let bm_rank = ranks_desc(&bm_vals);
    let rrf_k = weights.rrf_k.max(1.0);
    let max_rrf = 2.0 / (rrf_k + 1.0);

    let mut hits: Vec<BloodRankedHit> = candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let v_norm = ((c.vector_score + 1.0) * 0.5).clamp(0.0, 1.0);
            let b_norm = (c.bm25_score.max(0.0) / max_bm25).clamp(0.0, 1.0);
            let rrf_raw = 1.0 / (rrf_k + vec_rank[i] as f64) + 1.0 / (rrf_k + bm_rank[i] as f64);
            let rrf_norm = (rrf_raw / max_rrf).clamp(0.0, 1.0);
            let pher = if c.pheromone > 0.0 { 1.0 - (-c.pheromone).exp() } else { 0.0 };
            let tier_b = match c.tier.as_str() {
                "core" | "perm" => 1.0,
                "procedural" | "long" => 0.90,
                "semantic" | "medium" => 0.85,
                "working" | "short" => 0.70,
                "episodic" | "temp" => 0.55,
                "archival" | "archived" => 0.35,
                _ => 0.50,
            };
            let hl = weights.recency_half_life_secs.max(1.0);
            let rec = if c.age_secs <= 0.0 {
                1.0
            } else {
                (-std::f64::consts::LN_2 * (c.age_secs / hl)).exp()
            };
            let graph_b = if c.graph_hops < 0 { 0.0 } else { 1.0 / (1.0 + c.graph_hops as f64) };
            let score = weights.w_vector * v_norm
                + weights.w_bm25 * b_norm
                + weights.w_rrf * rrf_norm
                + weights.w_pheromone * pher
                + weights.w_tier * tier_b
                + weights.w_recency * rec
                + weights.w_graph * graph_b;
            BloodRankedHit {
                id: c.id.clone(),
                score,
                vector_score: c.vector_score,
                bm25_score: c.bm25_score,
                rrf_score: rrf_norm,
                pheromone_boost: pher,
                tier_boost: tier_b,
                recency_score: rec,
                graph_bonus: graph_b,
                rank: 0,
            }
        })
        .collect();

    hits.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    if top_k > 0 && hits.len() > top_k {
        hits.truncate(top_k);
    }
    for (idx, h) in hits.iter_mut().enumerate() {
        h.rank = (idx + 1) as u64;
    }
    hits
}

pub fn quantize_binary_words(vec: &[f32]) -> Vec<u64> {
    let n_words = vec.len().div_ceil(64);
    let mut words = vec![0u64; n_words];
    for (i, &v) in vec.iter().enumerate() {
        if v >= 0.0 {
            words[i / 64] |= 1u64 << (i % 64);
        }
    }
    words
}
