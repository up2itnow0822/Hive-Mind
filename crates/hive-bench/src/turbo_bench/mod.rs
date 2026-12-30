mod corpus;
mod mapme_baseline;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

use hive_core::{
    cosine_f32, execute_turbo_recall, now_unix_secs, BloodBridge, BloodStatusReport, Embedder,
    LocalHashEmbedder, QueryPacket, SlaBudget, TurboRecallRequest,
};
use serde::Serialize;

use corpus::{build_corpus_and_queries, LabeledQuery};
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
pub struct TurboHeadToHeadReport {
    pub generated_at: String,
    pub host_os: String,
    pub host_arch: String,
    pub build_profile: String,
    pub corpus_total_docs: usize,
    pub corpus_active_docs: usize,
    pub total_queries: usize,
    pub blood_status: BloodStatusReport,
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
    if let Some(p) = output_path {
        println!("  Saved JSON report -> {}", p.display());
    }
}

pub fn run_turbo_head_to_head(output_path: Option<&Path>, quiet: bool) -> TurboHeadToHeadReport {
    let (mut node, queries) = build_corpus_and_queries();
    let bridge = BloodBridge::discover(None);
    let embedder = LocalHashEmbedder::default();
    let total_docs = node.engrams.len();
    let active_docs = node.turbo_index.active_count();
    let repeats = 3usize;
    let now_ref = now_unix_secs();

    let active_vecs: Vec<(String, Vec<f32>)> = node
        .engrams
        .values()
        .filter(|a| a.is_active && a.deleted_at.is_none() && !a.quarantined && a.superseded_by.is_none())
        .map(|a| (a.id.clone(), a.embedding.clone()))
        .collect();

    let arm_bm25 = run_arm("bm25_only", "BM25+ Lexical Only", "rust", &queries, repeats, |q| {
        node.turbo_index.search_bm25_plus(q, Some("default"), 10).into_iter().map(|(id, _)| id).collect()
    });
    let arm_brute = run_arm("brute_force_f32_cosine", "Brute-Force f32 Cosine", "rust", &queries, repeats, |q| {
        let qv = embedder.embed(q);
        let mut s: Vec<(String, f32)> = active_vecs.iter().map(|(id, v)| (id.clone(), cosine_f32(&qv, v))).collect();
        s.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        s.into_iter().take(10).map(|(id, _)| id).collect()
    });
    let arm_mapme = run_arm("mapme_5signal_linear", "MapMe-Style 5-Signal Linear Blend", "rust", &queries, repeats, |q| {
        run_mapme_5signal_baseline(&node, &embedder, q, now_ref)
    });
    let arm_v2 = run_arm("hive_mind_v2_baseline", "Hive Mind v2.0.2 Baseline Recall", "rust", &queries, repeats, |q| {
        let mut pkt = QueryPacket::local(q, "bench-session");
        pkt.sla = SlaBudget::Standard;
        pkt.top_k = 10;
        pkt.tenant_id = Some("default".into());
        node.local_auction(&pkt).winners.into_iter().map(|b| b.engram_id).collect()
    });
    let arm_turbo_rust = run_arm("hive_cortex_turbo_rust", "Hive Mind Cortex Turbo (Rust)", "rust", &queries, repeats, |q| {
        let req = TurboRecallRequest { query_text: q.into(), top_k: 10, fusion: "rrf".into(), prefer_blood: false, ..Default::default() };
        execute_turbo_recall(&node, &bridge, Some("default"), &req).hits.into_iter().map(|h| h.engram_id).collect()
    });

    let mut blood_engine_seen = "rust";
    let blood_label = if bridge.is_blood_available() { "blood" } else { "rust_fallback" };
    let arm_turbo_blood = run_arm("hive_cortex_turbo_blood", "Hive Mind Cortex Turbo + Blood Native Rerank", blood_label, &queries, repeats, |q| {
        let req = TurboRecallRequest { query_text: q.into(), top_k: 10, fusion: "rrf".into(), prefer_blood: true, ..Default::default() };
        let resp = execute_turbo_recall(&node, &bridge, Some("default"), &req);
        if resp.engine == "blood" { blood_engine_seen = "blood"; }
        resp.hits.into_iter().map(|h| h.engram_id).collect()
    });

    let blood_status = bridge.status();
    bridge.quit();

    let report = TurboHeadToHeadReport {
        generated_at: chrono::Utc::now().to_rfc3339(),
        host_os: std::env::consts::OS.into(),
        host_arch: std::env::consts::ARCH.into(),
        build_profile: if cfg!(debug_assertions) { "debug".into() } else { "release".into() },
        corpus_total_docs: total_docs,
        corpus_active_docs: active_docs,
        total_queries: queries.len(),
        blood_status,
        arms: vec![arm_bm25, arm_brute, arm_mapme, arm_v2, arm_turbo_rust, arm_turbo_blood],
    };
    save_and_print_report(&report, blood_engine_seen, output_path, quiet);
    report
}
