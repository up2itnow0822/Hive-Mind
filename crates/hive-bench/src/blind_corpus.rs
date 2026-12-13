use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use hive_core::{
    cosine_f32, EdgeType, Embedder, FeedbackEvent, HiveNode, IngestRequest, LocalHashEmbedder,
    MemoryKind, MemoryTier, PrivacyTier, QueryPacket, SlaBudget,
};
use rand::Rng;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Deserialize)]
pub struct CorpusDistractor {
    #[allow(dead_code)]
    pub id: String,
    pub content: String,
    pub kind: MemoryKind,
    pub tier: MemoryTier,
    pub tags: Vec<String>,
    pub importance: u8,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CorpusDoc {
    pub role: String,
    pub content: String,
    pub kind: MemoryKind,
    pub tier: MemoryTier,
    pub tags: Vec<String>,
    pub importance: u8,
    #[serde(default)]
    pub feedback_rewards: Vec<f32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CorpusEdge {
    pub from_idx: usize,
    pub to_idx: usize,
    pub edge_type: EdgeType,
    pub weight: f32,
    #[serde(default)]
    pub pheromone: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CorpusScenario {
    #[allow(dead_code)]
    pub id: String,
    pub category: String,
    pub docs: Vec<CorpusDoc>,
    #[serde(default)]
    pub edges: Vec<CorpusEdge>,
    pub query: String,
    #[serde(default)]
    pub query_tags: Vec<String>,
    #[serde(default)]
    pub desired_kind: Option<MemoryKind>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FrozenCorpus {
    pub schema_version: String,
    pub suite_name: String,
    #[allow(dead_code)]
    pub description: String,
    pub distractors: Vec<CorpusDistractor>,
    pub scenarios: Vec<CorpusScenario>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapInterval {
    pub mean: f64,
    pub ci95_low: f64,
    pub ci95_high: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArmMetrics {
    pub recall_at_1: f64,
    pub recall_at_5: f64,
    pub mrr_at_5: f64,
    pub ndcg_at_5: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CategoryEqualInfoMetrics {
    pub category: String,
    pub scenarios: usize,
    pub flat_text_only: ArmMetrics,
    pub hive_text_only: ArmMetrics,
    pub flat_structured: ArmMetrics,
    pub flat_equal_doc_signals: ArmMetrics,
    pub hive_structured: ArmMetrics,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlindSuiteReport {
    pub suite_name: String,
    pub schema_version: String,
    pub corpus_path: String,
    pub corpus_sha256: String,
    pub corpus_manifest_verified: bool,
    pub total_scenarios: usize,
    pub background_distractors: usize,
    pub total_active_documents: usize,
    pub categories: Vec<CategoryEqualInfoMetrics>,
    pub overall_flat_text_only: ArmMetrics,
    pub overall_hive_text_only: ArmMetrics,
    pub overall_flat_structured: ArmMetrics,
    pub overall_flat_equal_doc_signals: ArmMetrics,
    pub overall_hive_structured: ArmMetrics,
    pub bootstrap_resamples: usize,
    pub text_only_mrr_lift: BootstrapInterval,
    pub text_only_r1_lift: BootstrapInterval,
    pub structured_mrr_lift: BootstrapInterval,
    pub structured_r1_lift: BootstrapInterval,
    pub equal_doc_signals_mrr_lift: BootstrapInterval,
    pub equal_doc_signals_r1_lift: BootstrapInterval,
    pub hive_metadata_ablation_mrr_delta: BootstrapInterval,
    pub methodology_note: String,
}

struct EvalRecord {
    category: String,
    query: String,
    tags: Vec<String>,
    desired_kind: Option<MemoryKind>,
    target_id: String,
}

struct FlatDoc {
    id: String,
    embedding: Vec<f32>,
    tags: Vec<String>,
    kind: MemoryKind,
    importance: u8,
    q_value: f32,
    contradiction_penalty: f32,
}

#[derive(Clone, Copy)]
struct PerScenarioScores {
    r1: f64,
    r5: f64,
    mrr: f64,
    ndcg: f64,
}

fn ndcg_at_5(rank_1based: Option<usize>) -> f64 {
    match rank_1based {
        Some(r) if r <= 5 => 1.0 / (r as f64 + 1.0).log2(),
        _ => 0.0,
    }
}

fn mrr_at_5(rank_1based: Option<usize>) -> f64 {
    match rank_1based {
        Some(r) if (1..=5).contains(&r) => 1.0 / (r as f64),
        _ => 0.0,
    }
}

fn rank_to_scores(rank: Option<usize>) -> PerScenarioScores {
    PerScenarioScores {
        r1: if rank == Some(1) { 1.0 } else { 0.0 },
        r5: if rank.is_some() { 1.0 } else { 0.0 },
        mrr: mrr_at_5(rank),
        ndcg: ndcg_at_5(rank),
    }
}

fn aggregate_arm(scores: &[PerScenarioScores]) -> ArmMetrics {
    let n = scores.len().max(1) as f64;
    ArmMetrics {
        recall_at_1: scores.iter().map(|s| s.r1).sum::<f64>() / n,
        recall_at_5: scores.iter().map(|s| s.r5).sum::<f64>() / n,
        mrr_at_5: scores.iter().map(|s| s.mrr).sum::<f64>() / n,
        ndcg_at_5: scores.iter().map(|s| s.ndcg).sum::<f64>() / n,
    }
}

fn paired_bootstrap_ci(deltas: &[f64], resamples: usize, seed: u64) -> BootstrapInterval {
    if deltas.is_empty() {
        return BootstrapInterval {
            mean: 0.0,
            ci95_low: 0.0,
            ci95_high: 0.0,
        };
    }
    let n = deltas.len();
    let mean = deltas.iter().sum::<f64>() / (n as f64);
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut boot_means = Vec::with_capacity(resamples);
    for _ in 0..resamples {
        let mut s = 0.0;
        for _ in 0..n {
            s += deltas[rng.gen_range(0..n)];
        }
        boot_means.push(s / (n as f64));
    }
    boot_means.sort_by(|a, b| a.total_cmp(b));
    let low_idx = (((resamples - 1) as f64) * 0.025).round() as usize;
    let high_idx = (((resamples - 1) as f64) * 0.975).round() as usize;
    BootstrapInterval {
        mean,
        ci95_low: boot_means[low_idx.min(resamples - 1)],
        ci95_high: boot_means[high_idx.min(resamples - 1)],
    }
}

pub fn resolve_default_corpus_path() -> PathBuf {
    let cwd_candidate = PathBuf::from("benchmarks/corpus/blind_v1.1.1.json");
    if cwd_candidate.is_file() {
        return cwd_candidate;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../benchmarks/corpus/blind_v1.1.1.json")
}

pub fn resolve_default_holdout_path() -> PathBuf {
    let cwd_candidate = PathBuf::from("benchmarks/corpus/holdout_v1.1.2.json");
    if cwd_candidate.is_file() {
        return cwd_candidate;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../benchmarks/corpus/holdout_v1.1.2.json")
}

pub fn resolve_default_manifest_path() -> PathBuf {
    let cwd_candidate = PathBuf::from("benchmarks/MANIFEST.sha256");
    if cwd_candidate.is_file() {
        return cwd_candidate;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/MANIFEST.sha256")
}

fn verify_corpus_manifest(corpus_path: &Path, actual_sha256: &str, manifest_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(manifest_path) else {
        return false;
    };
    let file_name = corpus_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(entry_path) = parts.next() else {
            continue;
        };
        let entry_name = Path::new(entry_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if entry_name == file_name && hash.eq_ignore_ascii_case(actual_sha256) {
            return true;
        }
    }
    false
}

/// Runs an externalized, SHA-256 verified retrieval ablation ladder comparing FIVE arms:
/// 1. `flat_text_only` (cosine text-only)
/// 2. `hive_text_only` (HIVE system-level lift with query tags & kind stripped)
/// 3. `flat_structured` (cosine + identical query tags & desired_kind)
/// 4. `flat_equal_doc_signals` (cosine + identical query tags & kind + identical document importance,
///    learned Q-value, and contradiction penalty — true document-side & query-side parity)
/// 5. `hive_structured` (full HIVE micro-actor engine: hybrid lexical + relevance-gated MemRL +
///    2-hop causal spreading activation + stigmergy)
pub fn run_blind_retrieval_benchmark(
    corpus_path: &Path,
    manifest_path: Option<&Path>,
) -> Result<BlindSuiteReport, String> {
    let bytes = fs::read(corpus_path)
        .map_err(|e| format!("failed to read frozen corpus '{}': {e}", corpus_path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual_sha256 = hex::encode(hasher.finalize());

    let corpus_manifest_verified = manifest_path
        .map(|mp| verify_corpus_manifest(corpus_path, &actual_sha256, mp))
        .unwrap_or(false);

    let corpus: FrozenCorpus = serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed to parse corpus JSON '{}': {e}", corpus_path.display()))?;

    let mut node = HiveNode::new_in_memory("bench-frozen-blind");
    node.tier_policy.transition_cooldown_secs = 0;
    let embedder = LocalHashEmbedder::default();

    for d in &corpus.distractors {
        node.ingest_fast_bulk(IngestRequest {
            content: d.content.clone(),
            abstract_form: None,
            kind: d.kind,
            tier: d.tier,
            privacy_tier: PrivacyTier::LocalOnly,
            tags: d.tags.clone(),
            importance: d.importance,
            source_peer: None,
            ..Default::default()
        })
        .expect("distractor bulk ingest");
    }

    let mut evals: Vec<EvalRecord> = Vec::with_capacity(corpus.scenarios.len());
    let mut cat_order: Vec<String> = Vec::new();
    for (s_idx, sc) in corpus.scenarios.iter().enumerate() {
        if !cat_order.contains(&sc.category) {
            cat_order.push(sc.category.clone());
        }
        let mut doc_ids: Vec<String> = Vec::with_capacity(sc.docs.len());
        let mut target_id: Option<String> = None;

        for (d_idx, doc) in sc.docs.iter().enumerate() {
            let actor = node
                .ingest(IngestRequest {
                    content: doc.content.clone(),
                    abstract_form: None,
                    kind: doc.kind,
                    tier: doc.tier,
                    privacy_tier: PrivacyTier::LocalOnly,
                    tags: doc.tags.clone(),
                    importance: doc.importance,
                    source_peer: None,
                    ..Default::default()
                })
                .map_err(|e| format!("ingest failed on scenario {}: {e}", sc.id))?;
            for (r_idx, &reward) in doc.feedback_rewards.iter().enumerate() {
                node.apply_feedback(&FeedbackEvent {
                    query_id: format!("fb-{s_idx}-{d_idx}-{r_idx}"),
                    engram_id: actor.id.clone(),
                    origin_node: node.node_id.clone(),
                    reward,
                    session_id: format!("hist-sess-{r_idx}"),
                    co_recalled_ids: vec![],
                    features: None,
                    bid_score: Some(0.55),
                })
                .map_err(|e| {
                    format!(
                        "feedback failed on scenario {} doc {} step {}: {e}",
                        sc.id, d_idx, r_idx
                    )
                })?;
            }
            if doc.role == "target" {
                target_id = Some(actor.id.clone());
            }
            doc_ids.push(actor.id);
        }

        for edge in &sc.edges {
            if let (Some(src), Some(dst)) = (doc_ids.get(edge.from_idx), doc_ids.get(edge.to_idx)) {
                node.link_engrams(src, dst, edge.edge_type, edge.weight)
                    .map_err(|e| format!("link failed on scenario {}: {e}", sc.id))?;
                if edge.pheromone > 0.0 {
                    node.stigmergy.deposit_edge(src, dst, edge.pheromone);
                }
            }
        }

        let tid = target_id
            .ok_or_else(|| format!("scenario '{}' has no doc with role='target'", sc.id))?;
        evals.push(EvalRecord {
            category: sc.category.clone(),
            query: sc.query.clone(),
            tags: sc.query_tags.clone(),
            desired_kind: sc.desired_kind,
            target_id: tid,
        });
    }

    // Build flat baseline corpus over the EXACT same active documents — INCLUDING document-side
    // importance, learned Q-value, and contradiction penalty so Arm 4 tests true document+query parity!
    let flat_corpus: Vec<FlatDoc> = node
        .engrams
        .values()
        .filter(|e| e.is_active && !e.quarantined)
        .map(|e| {
            let contra_pen = e
                .edges
                .iter()
                .filter(|ed| ed.edge_type == EdgeType::Contradicts)
                .filter_map(|ed| node.engrams.get(&ed.target_id))
                .filter(|other| other.is_active && other.q_value > e.q_value)
                .map(|other| other.q_value)
                .fold(0.0_f32, f32::max);
            FlatDoc {
                id: e.id.clone(),
                embedding: e.embedding.clone(),
                tags: e.tags.iter().map(|t| t.to_lowercase()).collect(),
                kind: e.kind,
                importance: e.importance,
                q_value: e.q_value,
                contradiction_penalty: contra_pen,
            }
        })
        .collect();
    let total_active_documents = flat_corpus.len();

    let mut per_cat: HashMap<
        String,
        (
            Vec<PerScenarioScores>,
            Vec<PerScenarioScores>,
            Vec<PerScenarioScores>,
            Vec<PerScenarioScores>,
            Vec<PerScenarioScores>,
        ),
    > = HashMap::new();

    let mut all_ft = Vec::with_capacity(evals.len());
    let mut all_ht = Vec::with_capacity(evals.len());
    let mut all_fs = Vec::with_capacity(evals.len());
    let mut all_fe = Vec::with_capacity(evals.len());
    let mut all_hs = Vec::with_capacity(evals.len());

    for ev in &evals {
        let qv = embedder.embed(&ev.query);
        let q_tags_lower: Vec<String> = ev.tags.iter().map(|t| t.to_lowercase()).collect();

        // Arm 1: Flat Cosine (text-only)
        let mut ft_ranked: Vec<(f32, &str)> = flat_corpus
            .iter()
            .map(|d| (cosine_f32(&qv, &d.embedding), d.id.as_str()))
            .collect();
        ft_ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
        let ft_rank = ft_ranked
            .iter()
            .take(5)
            .position(|(_, id)| *id == ev.target_id)
            .map(|p| p + 1);

        // Arm 2: HIVE MIND (text-only query; tags=[], desired_kind=None, uniform Deep SLA)
        let mut q_text_only = QueryPacket::local(&ev.query, "blind-text-only");
        q_text_only.tags = Vec::new();
        q_text_only.desired_kind = None;
        q_text_only.sla = SlaBudget::Deep;
        q_text_only.top_k = 5;
        let ht_res = node.local_auction(&q_text_only);
        let ht_rank = ht_res
            .winners
            .iter()
            .take(5)
            .position(|w| w.engram_id == ev.target_id)
            .map(|p| p + 1);

        // Arm 3: Flat Cosine + Equal Query Metadata (same tags & desired_kind)
        let mut fs_ranked: Vec<(f32, &str)> = flat_corpus
            .iter()
            .map(|d| {
                let cos = cosine_f32(&qv, &d.embedding);
                let tag_score = if q_tags_lower.is_empty() {
                    0.0
                } else {
                    let hits = q_tags_lower
                        .iter()
                        .filter(|qt| d.tags.contains(qt))
                        .count();
                    (hits as f32) / (q_tags_lower.len() as f32)
                };
                let kind_score = match ev.desired_kind {
                    Some(k) if k == d.kind => 1.0_f32,
                    _ => 0.0_f32,
                };
                (cos + 0.25 * tag_score + 0.10 * kind_score, d.id.as_str())
            })
            .collect();
        fs_ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
        let fs_rank = fs_ranked
            .iter()
            .take(5)
            .position(|(_, id)| *id == ev.target_id)
            .map(|p| p + 1);

        // Arm 4: Flat Cosine + Equal Document-Side AND Query-Side Signals
        // Receives identical tags, desired_kind, document importance, learned Q-value, and contradiction penalty.
        let mut fe_ranked: Vec<(f32, &str)> = flat_corpus
            .iter()
            .map(|d| {
                let cos = cosine_f32(&qv, &d.embedding).max(0.0);
                let tag_score = if q_tags_lower.is_empty() {
                    0.0
                } else {
                    let hits = q_tags_lower
                        .iter()
                        .filter(|qt| d.tags.contains(qt))
                        .count();
                    (hits as f32) / (q_tags_lower.len() as f32)
                };
                let kind_score = match ev.desired_kind {
                    Some(k) if k == d.kind => 1.0_f32,
                    _ => 0.0_f32,
                };
                let rel_gate = ((cos + 0.40 * tag_score) / 0.35).clamp(0.08, 1.0);
                let doc_prior = rel_gate
                    * (0.35 * (d.q_value - 0.5) + 0.08 * ((d.importance as f32) / 10.0)
                        - 0.35 * d.contradiction_penalty);
                (cos + 0.25 * tag_score + 0.10 * kind_score + doc_prior, d.id.as_str())
            })
            .collect();
        fe_ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
        let fe_rank = fe_ranked
            .iter()
            .take(5)
            .position(|(_, id)| *id == ev.target_id)
            .map(|p| p + 1);

        // Arm 5: HIVE MIND (structured query: identical query_tags + desired_kind, uniform Deep SLA)
        let mut q_struct = QueryPacket::local(&ev.query, "blind-structured");
        q_struct.tags = ev.tags.clone();
        q_struct.desired_kind = ev.desired_kind;
        q_struct.sla = SlaBudget::Deep;
        q_struct.top_k = 5;
        let hs_res = node.local_auction(&q_struct);
        let hs_rank = hs_res
            .winners
            .iter()
            .take(5)
            .position(|w| w.engram_id == ev.target_id)
            .map(|p| p + 1);

        let s_ft = rank_to_scores(ft_rank);
        let s_ht = rank_to_scores(ht_rank);
        let s_fs = rank_to_scores(fs_rank);
        let s_fe = rank_to_scores(fe_rank);
        let s_hs = rank_to_scores(hs_rank);

        all_ft.push(s_ft);
        all_ht.push(s_ht);
        all_fs.push(s_fs);
        all_fe.push(s_fe);
        all_hs.push(s_hs);

        let entry = per_cat
            .entry(ev.category.clone())
            .or_insert_with(|| (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()));
        entry.0.push(s_ft);
        entry.1.push(s_ht);
        entry.2.push(s_fs);
        entry.3.push(s_fe);
        entry.4.push(s_hs);
    }

    let mut categories = Vec::new();
    for cat in cat_order {
        if let Some((ft, ht, fs, fe, hs)) = per_cat.get(&cat) {
            categories.push(CategoryEqualInfoMetrics {
                category: cat,
                scenarios: ft.len(),
                flat_text_only: aggregate_arm(ft),
                hive_text_only: aggregate_arm(ht),
                flat_structured: aggregate_arm(fs),
                flat_equal_doc_signals: aggregate_arm(fe),
                hive_structured: aggregate_arm(hs),
            });
        }
    }

    let bootstrap_resamples = 1000;
    let deltas = |a: &[PerScenarioScores], b: &[PerScenarioScores], f: fn(&PerScenarioScores) -> f64| -> Vec<f64> {
        a.iter().zip(b.iter()).map(|(x, y)| f(x) - f(y)).collect()
    };

    Ok(BlindSuiteReport {
        suite_name: corpus.suite_name,
        schema_version: corpus.schema_version,
        corpus_path: corpus_path.display().to_string(),
        corpus_sha256: actual_sha256,
        corpus_manifest_verified,
        total_scenarios: evals.len(),
        background_distractors: corpus.distractors.len(),
        total_active_documents,
        categories,
        overall_flat_text_only: aggregate_arm(&all_ft),
        overall_hive_text_only: aggregate_arm(&all_ht),
        overall_flat_structured: aggregate_arm(&all_fs),
        overall_flat_equal_doc_signals: aggregate_arm(&all_fe),
        overall_hive_structured: aggregate_arm(&all_hs),
        bootstrap_resamples,
        text_only_mrr_lift: paired_bootstrap_ci(&deltas(&all_ht, &all_ft, |s| s.mrr), bootstrap_resamples, 20261212),
        text_only_r1_lift: paired_bootstrap_ci(&deltas(&all_ht, &all_ft, |s| s.r1), bootstrap_resamples, 20261213),
        structured_mrr_lift: paired_bootstrap_ci(&deltas(&all_hs, &all_fs, |s| s.mrr), bootstrap_resamples, 20261214),
        structured_r1_lift: paired_bootstrap_ci(&deltas(&all_hs, &all_fs, |s| s.r1), bootstrap_resamples, 20261215),
        equal_doc_signals_mrr_lift: paired_bootstrap_ci(&deltas(&all_hs, &all_fe, |s| s.mrr), bootstrap_resamples, 20261217),
        equal_doc_signals_r1_lift: paired_bootstrap_ci(&deltas(&all_hs, &all_fe, |s| s.r1), bootstrap_resamples, 20261218),
        hive_metadata_ablation_mrr_delta: paired_bootstrap_ci(&deltas(&all_hs, &all_ht, |s| s.mrr), bootstrap_resamples, 20261216),
        methodology_note: "Five-arm ablation ladder isolating query-side parity, document-side parity (flat_equal_doc_signals receives identical tags, kind, importance, feedback Q-value, and contradiction penalty), and full HIVE system lift (lexical hybrid + relevance-gated MemRL + 2-hop spreading activation + stigmergy). Evaluators can substitute any unseen external corpus via --corpus / --holdout-corpus.".to_string(),
    })
}
