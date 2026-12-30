mod corpus;
mod embed_loader;
mod mapme_baseline;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

use hive_core::{
    cosine_f32, execute_turbo_recall, now_unix_secs, quantize_binary_words, BloodBridge,
    BloodStatusReport, Embedder, HiveNode, QuantizedVec, QueryPacket, SlaBudget, TurboRecallRequest,
};
use serde::Serialize;

use corpus::{build_corpus_and_queries, LabeledQuery};
pub use embed_loader::build_bench_neural_embedder;
use mapme_baseline::run_mapme_5signal_baseline;

#[derive(Debug, Clone, Serialize)]
pub struct CategoryAccuracy {
    pub category: String,
    pub queries: usize,
    pub recall_at_1: f64,
    pub recall_at_5: f64,
    pub recall_at_10: f64,
    pub mrr_at_10: f64,
    pub ndcg_at_10: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HeadToHeadArmReport {
    pub arm_id: String,
    pub label: String,
    pub engine: String,
    pub queries_evaluated: usize,
    pub measured_runs: usize,
    pub recall_at_1: f64,
    pub recall_at_5: f64,
    pub recall_at_10: f64,
    pub mrr_at_10: f64,
    pub ndcg_at_10: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub qps: f64,
    pub categories: Vec<CategoryAccuracy>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BloodScale100kReport {
    pub num_docs: usize,
    pub dim: usize,
    pub queries: usize,
    pub hamming_p50_ms: f64,
    pub hamming_p99_ms: f64,
    pub cosine_i8_p50_ms: f64,
    pub cosine_i8_p99_ms: f64,
    pub two_stage_p50_ms: f64,
    pub two_stage_p99_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TurboHeadToHeadReport {
    pub generated_at: String,
    pub host_os: String,
    pub host_arch: String,
    pub build_profile: String,
    pub embedder_model: String,
    pub embedder_dim: usize,
    pub cold_query_embed_ms: f64,
    pub corpus_total_docs: usize,
    pub corpus_active_docs: usize,
    pub total_queries: usize,
    pub blood_status: BloodStatusReport,
    pub blood_scale_100k: Option<BloodScale100kReport>,
    pub arms: Vec<HeadToHeadArmReport>,
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn evaluate_ranking(ranked_ids: &[String], expected: &[String]) -> (f64, f64, f64, f64, f64) {
    let exp_set: HashSet<&str> = expected.iter().map(|s| s.as_str()).collect();
    if exp_set.is_empty() {
        return (0.0, 0.0, 0.0, 0.0, 0.0);
    }
    let top10: Vec<&str> = ranked_ids.iter().take(10).map(|s| s.as_str()).collect();
    let r1 = if top10.first().is_some_and(|id| exp_set.contains(id)) { 1.0 } else { 0.0 };
    let r5 = if top10.iter().take(5).any(|id| exp_set.contains(id)) { 1.0 } else { 0.0 };
    let r10 = if top10.iter().any(|id| exp_set.contains(id)) { 1.0 } else { 0.0 };

    let (mut mrr, mut dcg) = (0.0, 0.0);
    for (i, id) in top10.iter().enumerate() {
        if exp_set.contains(id) {
            if mrr == 0.0 {
                mrr = 1.0 / ((i + 1) as f64);
            }
            dcg += 1.0 / ((i + 2) as f64).log2();
        }
    }
    let idcg: f64 = (0..exp_set.len().min(10)).map(|i| 1.0 / ((i + 2) as f64).log2()).sum();
    (r1, r5, r10, mrr, if idcg > 0.0 { dcg / idcg } else { 0.0 })
}

fn run_arm<F>(
    arm_id: &str,
    label: &str,
    engine: &str,
    queries: &[LabeledQuery],
    repeats: usize,
    mut exec_fn: F,
) -> HeadToHeadArmReport
where
    F: FnMut(&str) -> Vec<String>,
{
    for q in queries.iter().take(10) {
        let _ = exec_fn(&q.text);
    }

    let mut latencies_us = Vec::with_capacity(queries.len() * repeats);
    let mut cat_acc: HashMap<String, (usize, f64, f64, f64, f64, f64)> = HashMap::new();
    let (mut sum_r1, mut sum_r5, mut sum_r10, mut sum_mrr, mut sum_ndcg) = (0.0, 0.0, 0.0, 0.0, 0.0);

    let wall_start = Instant::now();
    for pass in 0..repeats {
        for q in queries {
            let t0 = Instant::now();
            let ranked = exec_fn(&q.text);
            latencies_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            if pass == 0 {
                let (r1, r5, r10, mrr, ndcg) = evaluate_ranking(&ranked, &q.expected_ids);
                sum_r1 += r1;
                sum_r5 += r5;
                sum_r10 += r10;
                sum_mrr += mrr;
                sum_ndcg += ndcg;
                let e = cat_acc.entry(q.category.clone()).or_insert((0, 0.0, 0.0, 0.0, 0.0, 0.0));
                e.0 += 1;
                e.1 += r1;
                e.2 += r5;
                e.3 += r10;
                e.4 += mrr;
                e.5 += ndcg;
            }
        }
    }
    let wall_secs = wall_start.elapsed().as_secs_f64().max(1e-9);
    let total_measured = latencies_us.len();
    latencies_us.sort_by(|a, b| a.total_cmp(b));

    let (p50_us, p95_us, p99_us) = (
        percentile(&latencies_us, 0.50),
        percentile(&latencies_us, 0.95),
        percentile(&latencies_us, 0.99),
    );
    let nq = queries.len().max(1) as f64;
    let mut categories: Vec<CategoryAccuracy> = cat_acc
        .into_iter()
        .map(|(category, (cnt, r1, r5, r10, mrr, ndcg))| {
            let c = cnt.max(1) as f64;
            CategoryAccuracy { category, queries: cnt, recall_at_1: r1 / c, recall_at_5: r5 / c, recall_at_10: r10 / c, mrr_at_10: mrr / c, ndcg_at_10: ndcg / c }
        })
        .collect();
    categories.sort_by(|a, b| a.category.cmp(&b.category));

    HeadToHeadArmReport {
        arm_id: arm_id.into(),
        label: label.into(),
        engine: engine.into(),
        queries_evaluated: queries.len(),
        measured_runs: total_measured,
        recall_at_1: sum_r1 / nq,
        recall_at_5: sum_r5 / nq,
        recall_at_10: sum_r10 / nq,
        mrr_at_10: sum_mrr / nq,
        ndcg_at_10: sum_ndcg / nq,
        p50_us,
        p95_us,
        p99_us,
        p50_ms: p50_us / 1000.0,
        p95_ms: p95_us / 1000.0,
        p99_ms: p99_us / 1000.0,
        qps: (total_measured as f64) / wall_secs,
        categories,
    }
}

fn save_and_print_report(
    report: &TurboHeadToHeadReport,
    blood_engine_seen: &str,
    output_path: Option<&Path>,
    quiet: bool,
) {
    if let Some(out_path) = output_path {
        if let Some(parent) = out_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(report) {
            let _ = std::fs::write(out_path, json);
        }
    }
    if quiet {
        return;
    }
    println!("{}", "=".repeat(99));
    println!(
        "  HIVE MIND CORTEX — 6-Arm Head-to-Head Retrieval Benchmark ({} docs, {} labeled queries, Blood={blood_engine_seen})",
        report.corpus_total_docs, report.total_queries
    );
    println!("{}", "=".repeat(99));
    println!(
        "{:<45} | {:>5} | {:>5} | {:>5} | {:>5} | {:>6} | {:>7} | {:>7} | {:>7}",
        "Arm", "R@1", "R@5", "R@10", "MRR10", "NDCG10", "p50 ms", "p95 ms", "QPS"
    );
    println!("{}", "-".repeat(107));
    for a in &report.arms {
        println!(
            "{:<45} | {:>5.3} | {:>5.3} | {:>5.3} | {:>5.3} | {:>6.3} | {:>7.3} | {:>7.3} | {:>7.1}",
            a.label, a.recall_at_1, a.recall_at_5, a.recall_at_10, a.mrr_at_10, a.ndcg_at_10, a.p50_ms, a.p95_ms, a.qps
        );
    }
    println!("{}", "=".repeat(99));
    if let Some(s100k) = &report.blood_scale_100k {
        println!(
            "  Blood FFI 100k x {}d: two_stage p50={:.3}ms p99={:.3}ms | hamming p50={:.3}ms | cosine_i8(100k) p50={:.3}ms",
            s100k.dim, s100k.two_stage_p50_ms, s100k.two_stage_p99_ms, s100k.hamming_p50_ms, s100k.cosine_i8_p50_ms
        );
    }
    println!(
        "  Embedder: {} ({}d, cold_query={:.2}ms) | Blood backend={} ffi_calls={} hamming={} cosine_i8={} reranks={}",
        report.embedder_model,
        report.embedder_dim,
        report.cold_query_embed_ms,
        report.blood_status.active_backend,
        report.blood_status.ffi_calls,
        report.blood_status.stats.batch_hamming,
        report.blood_status.stats.batch_cosine_i8,
        report.blood_status.stats.reranks
    );
    if let Some(p) = output_path {
        println!("  Saved JSON report -> {}", p.display());
    }
}

fn benchmark_blood_ffi_100k(bridge: &BloodBridge, dim: usize) -> Option<BloodScale100kReport> {
    if !bridge.is_ffi_available() {
        return None;
    }
    let num_docs = 100_000usize;
    let words_per_doc = dim.div_ceil(64);
    let mut bin_slab = vec![0u64; num_docs * words_per_doc];
    let mut i8_slab = vec![0i8; num_docs * dim];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for w in &mut bin_slab {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *w = state;
    }
    for (i, b) in i8_slab.iter_mut().enumerate() {
        *b = (((i.wrapping_mul(17) ^ (i >> 3)) & 0x7F) as i8).wrapping_sub(64);
    }
    let q_f32: Vec<f32> = (0..dim).map(|i| if i % 2 == 0 { 0.7 } else { -0.5 }).collect();
    let q_bin = quantize_binary_words(&q_f32);
    let q_i8 = QuantizedVec::from_f32(&q_f32).values;

    let _ = bridge.ffi_hamming_slab(&q_bin, &bin_slab, num_docs, words_per_doc, 256)?;
    let _ = bridge.ffi_cosine_i8_slab(&q_i8, &i8_slab, num_docs, dim, 20)?;

    let queries = 20usize;
    let (mut h_ms, mut c_ms, mut ts_ms) = (Vec::with_capacity(queries), Vec::with_capacity(queries), Vec::with_capacity(queries));
    let mut packed = vec![0i8; 256 * dim];
    for _ in 0..queries {
        let th = Instant::now();
        let hits = bridge.ffi_hamming_slab(&q_bin, &bin_slab, num_docs, words_per_doc, 256)?;
        let h_elapsed = th.elapsed().as_secs_f64() * 1000.0;
        h_ms.push(h_elapsed);

        let tp = Instant::now();
        for (dst_idx, &(doc_idx, _)) in hits.iter().enumerate() {
            let src_off = (doc_idx as usize) * dim;
            let dst_off = dst_idx * dim;
            packed[dst_off..dst_off + dim].copy_from_slice(&i8_slab[src_off..src_off + dim]);
        }
        let _ = bridge.ffi_cosine_i8_slab(&q_i8, &packed, hits.len(), dim, 20)?;
        ts_ms.push(h_elapsed + tp.elapsed().as_secs_f64() * 1000.0);

        let tc = Instant::now();
        let _ = bridge.ffi_cosine_i8_slab(&q_i8, &i8_slab, num_docs, dim, 20)?;
        c_ms.push(tc.elapsed().as_secs_f64() * 1000.0);
    }
    h_ms.sort_by(|a, b| a.total_cmp(b));
    c_ms.sort_by(|a, b| a.total_cmp(b));
    ts_ms.sort_by(|a, b| a.total_cmp(b));
    Some(BloodScale100kReport {
        num_docs,
        dim,
        queries,
        hamming_p50_ms: percentile(&h_ms, 0.50),
        hamming_p99_ms: percentile(&h_ms, 0.99),
        cosine_i8_p50_ms: percentile(&c_ms, 0.50),
        cosine_i8_p99_ms: percentile(&c_ms, 0.99),
        two_stage_p50_ms: percentile(&ts_ms, 0.50),
        two_stage_p99_ms: percentile(&ts_ms, 0.99),
    })
}

fn run_all_six_arms(
    node: &mut HiveNode,
    embedder: &dyn Embedder,
    bridge: &BloodBridge,
    queries: &[LabeledQuery],
) -> (Vec<HeadToHeadArmReport>, &'static str) {
    let repeats = 3usize;
    let now_ref = now_unix_secs();
    let active_vecs: Vec<(String, Vec<f32>)> = node
        .engrams
        .values()
        .filter(|a| a.is_active && a.deleted_at.is_none() && !a.quarantined && a.superseded_by.is_none())
        .map(|a| (a.id.clone(), a.embedding.clone()))
        .collect();

    let arm_bm25 = run_arm("bm25_only", "BM25+ Lexical Only", "rust", queries, repeats, |q| {
        node.turbo_index.search_bm25_plus(q, Some("default"), 10).into_iter().map(|(id, _)| id).collect()
    });
    let arm_brute = run_arm("brute_force_f32_cosine", "Brute-Force f32 Cosine", "rust", queries, repeats, |q| {
        let qv = embedder.embed_query(q);
        let mut s: Vec<(String, f32)> = active_vecs.iter().map(|(id, v)| (id.clone(), cosine_f32(&qv, v))).collect();
        s.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        s.into_iter().take(10).map(|(id, _)| id).collect()
    });
    let arm_mapme = run_arm("mapme_5signal_linear", "MapMe-Style 5-Signal Linear Blend", "rust", queries, repeats, |q| {
        run_mapme_5signal_baseline(node, embedder, q, now_ref)
    });
    let arm_v2 = run_arm("hive_mind_v2_baseline", "Hive Mind v2.0.2 Baseline Recall", "rust", queries, repeats, |q| {
        let mut pkt = QueryPacket::local(q, "bench-session");
        pkt.sla = SlaBudget::Standard;
        pkt.top_k = 10;
        pkt.tenant_id = Some("default".into());
        node.local_auction(&pkt).winners.into_iter().map(|b| b.engram_id).collect()
    });
    let arm_turbo_rust = run_arm("hive_cortex_turbo_rust", "Hive Mind Cortex Turbo (Rust)", "rust", queries, repeats, |q| {
        let req = TurboRecallRequest { query_text: q.into(), top_k: 10, fusion: "rrf".into(), prefer_blood: false, ..Default::default() };
        execute_turbo_recall(node, bridge, Some("default"), &req).hits.into_iter().map(|h| h.engram_id).collect()
    });

    let mut blood_engine_seen = "rust";
    let blood_label = if bridge.is_ffi_available() {
        "blood_ffi"
    } else if bridge.is_blood_available() {
        "blood_ndjson"
    } else {
        "rust_fallback"
    };
    let arm_turbo_blood = run_arm("hive_cortex_turbo_blood", "Hive Mind Cortex Turbo + Blood Native FFI", blood_label, queries, repeats, |q| {
        let req = TurboRecallRequest { query_text: q.into(), top_k: 10, fusion: "rrf".into(), prefer_blood: true, ..Default::default() };
        let resp = execute_turbo_recall(node, bridge, Some("default"), &req);
        if resp.engine == "blood_ffi" {
            blood_engine_seen = "blood_ffi";
        } else if resp.engine.starts_with("blood") {
            blood_engine_seen = "blood_ndjson";
        }
        resp.hits.into_iter().map(|h| h.engram_id).collect()
    });
    (vec![arm_bm25, arm_brute, arm_mapme, arm_v2, arm_turbo_rust, arm_turbo_blood], blood_engine_seen)
}

pub fn run_turbo_head_to_head(output_path: Option<&Path>, quiet: bool) -> TurboHeadToHeadReport {
    let embedder = build_bench_neural_embedder();
    let t_cold = Instant::now();
    let _ = embedder.embed_query(&format!("fresh cold latency probe {}", now_unix_secs()));
    let cold_query_embed_ms = t_cold.elapsed().as_secs_f64() * 1000.0;

    let (mut node, queries) = build_corpus_and_queries(embedder.clone());
    let bridge = BloodBridge::discover(None);
    let total_docs = node.engrams.len();
    let active_docs = node.turbo_index.active_count();
    let (arms, blood_engine_seen) = run_all_six_arms(&mut node, embedder.as_ref(), &bridge, &queries);
    let blood_scale_100k = benchmark_blood_ffi_100k(&bridge, embedder.dim());
    let blood_status = bridge.status();
    bridge.quit();

    let report = TurboHeadToHeadReport {
        generated_at: chrono::Utc::now().to_rfc3339(),
        host_os: std::env::consts::OS.into(),
        host_arch: std::env::consts::ARCH.into(),
        build_profile: if cfg!(debug_assertions) { "debug".into() } else { "release".into() },
        embedder_model: embedder.model_id().to_string(),
        embedder_dim: embedder.dim(),
        cold_query_embed_ms,
        corpus_total_docs: total_docs,
        corpus_active_docs: active_docs,
        total_queries: queries.len(),
        blood_status,
        blood_scale_100k,
        arms,
    };
    save_and_print_report(&report, blood_engine_seen, output_path, quiet);
    report
}
