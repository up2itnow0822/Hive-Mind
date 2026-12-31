use std::sync::Arc;

use hive_core::{
    classify_conflict_pair, execute_turbo_recall, sync_vault, BloodBridge, ConflictKind, Embedder,
    HiveNode, IngestRequest, MemoryKind, MemoryTier, PrivacyTier, TurboRecallRequest,
    VaultSyncRequest,
};
use serde::Serialize;

use crate::turbo_bench::{build_bench_neural_embedder, run_turbo_head_to_head, TurboHeadToHeadReport};

#[derive(Debug, Clone, Serialize)]
pub struct P0GateCheck {
    pub name: String,
    pub passed: bool,
    pub observed: String,
    pub threshold: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct P0AcceptanceReport {
    pub all_passed: bool,
    pub checks: Vec<P0GateCheck>,
}

fn check_zero_overlap_paraphrase(embedder: Arc<dyn Embedder>, bridge: &BloodBridge) -> P0GateCheck {
    let mut node = HiveNode::with_embedder("p0-paraphrase", embedder);
    let target = node
        .ingest(IngestRequest {
            content: "The canine bolted across the verdant meadow chasing a swift lagomorph.".into(),
            kind: MemoryKind::Fact,
            tier: MemoryTier::Long,
            privacy_tier: PrivacyTier::LocalOnly,
            ..Default::default()
        })
        .unwrap();
    for distractor in [
        "SQLite write-ahead log checkpoint configuration for crash durability.",
        "Kubernetes rolling deployment pod disruption budget specification.",
        "Quarterly financial revenue report for datacenter server hardware.",
        "Ed25519 signature verification and replay nonce window validation.",
    ] {
        let _ = node.ingest(IngestRequest {
            content: distractor.into(),
            kind: MemoryKind::Fact,
            tier: MemoryTier::Long,
            privacy_tier: PrivacyTier::LocalOnly,
            ..Default::default()
        });
    }
    let req = TurboRecallRequest {
        query_text: "dog running over green grass after a rabbit".into(),
        top_k: 5,
        prefer_blood: true,
        ..Default::default()
    };
    let resp = execute_turbo_recall(&node, bridge, Some("default"), &req);
    let rank1_id = resp.hits.first().map(|h| h.engram_id.as_str()).unwrap_or("");
    let passed = rank1_id == target.id;
    P0GateCheck {
        name: "p0_2_zero_overlap_paraphrase_rank1".into(),
        passed,
        observed: format!(
            "rank1_match={}, top1_score={:.4}",
            passed,
            resp.hits.first().map(|h| h.score).unwrap_or(0.0)
        ),
        threshold: "rank1 == canine/meadow/lagomorph target".into(),
    }
}

fn check_temporal_migration(embedder: Arc<dyn Embedder>, bridge: &BloodBridge) -> P0GateCheck {
    let old_text = "Production database runs MySQL 8.0 for primary order storage.";
    let new_text = "Effective 2026-12-01, we migrated primary order storage from MySQL 8.0 to PostgreSQL 16.";
    let assess = classify_conflict_pair(old_text, new_text, Some(1_700_000_000), Some(1_733_011_200));

    let mut node = HiveNode::with_embedder("p0-temporal", embedder);
    let old_e = node
        .ingest(IngestRequest {
            content: old_text.into(),
            kind: MemoryKind::Fact,
            tier: MemoryTier::Long,
            privacy_tier: PrivacyTier::LocalOnly,
            ..Default::default()
        })
        .unwrap();
    let new_e = node
        .ingest(IngestRequest {
            content: new_text.into(),
            kind: MemoryKind::Fact,
            tier: MemoryTier::Long,
            privacy_tier: PrivacyTier::LocalOnly,
            ..Default::default()
        })
        .unwrap();
    let old_superseded = node
        .engrams
        .get(&old_e.id)
        .and_then(|a| a.superseded_by.as_deref())
        == Some(new_e.id.as_str());

    let req = TurboRecallRequest {
        query_text: "what database does production primary order storage run on".into(),
        top_k: 5,
        prefer_blood: true,
        ..Default::default()
    };
    let resp = execute_turbo_recall(&node, bridge, Some("default"), &req);
    let rank1_pg = resp.hits.first().is_some_and(|h| h.engram_id == new_e.id);
    let passed = assess.kind == ConflictKind::TemporalSupersession && old_superseded && rank1_pg;
    P0GateCheck {
        name: "p0_4_temporal_migration_postgres_rank1".into(),
        passed,
        observed: format!(
            "kind={:?}, superseded={}, rank1_pg={}",
            assess.kind, old_superseded, rank1_pg
        ),
        threshold: "TemporalSupersession & superseded=true & PostgreSQL16 rank1".into(),
    }
}

fn count_custom_note_files(dir: &std::path::Path) -> usize {
    ["", "wiki/concepts", "wiki/insights", "wiki/procedures", "wiki/entities", "notes"]
        .iter()
        .filter_map(|sub| std::fs::read_dir(if sub.is_empty() { dir.to_path_buf() } else { dir.join(sub) }).ok())
        .flatten()
        .flatten()
        .filter(|ent| ent.file_name().to_string_lossy().contains("custom-note"))
        .count()
}

fn check_wikilink_and_vault_roundtrip() -> P0GateCheck {
    let mut node = HiveNode::new_in_memory("p0-vault");
    let a = node.ingest(IngestRequest {
        content: "d3-force Physics: Barnes-Hut repulsion kernel".into(),
        kind: MemoryKind::Semantic, tier: MemoryTier::Long, ..Default::default()
    }).unwrap();
    let b = node.ingest(IngestRequest {
        content: "Blood Engine: Zero-copy staticlib accelerator".into(),
        kind: MemoryKind::Semantic, tier: MemoryTier::Long, ..Default::default()
    }).unwrap();
    let c = node.ingest(IngestRequest {
        content: "Overview: See [[d3-force Physics]] and [[Blood Engine]] for architecture.".into(),
        kind: MemoryKind::Insight, tier: MemoryTier::Long, ..Default::default()
    }).unwrap();
    let ingest_edges = [a.id.as_str(), b.id.as_str()]
        .iter()
        .filter(|tid| c.edges.iter().any(|e| e.target_id == **tid))
        .count();

    let dir = std::env::temp_dir().join(format!("hive_p0_vault_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let custom_md = "---\ncustom_owner_field: \"p0-preserve\"\n---\n\nSee [[d3-force Physics]], [[Blood Engine]], [[d3-force Physics|Force]], and [[Blood Engine#Summary]].\n";
    std::fs::write(dir.join("custom-note.md"), custom_md).unwrap();

    let req = VaultSyncRequest {
        vault_path: dir.to_string_lossy().to_string(),
        direction: "bidirectional".into(),
        tenant_id: Some("default".into()),
        dry_run: false,
        emit_canvas: false,
        emit_bases: false,
        mirror_typed_edges_as_wikilinks: true,
        default_privacy_tier: "local_only".into(),
        preserve_foreign_frontmatter: true,
    };
    let rep1 = sync_vault(&mut node, "default", Some(&dir), true, &req).unwrap();
    let _rep2 = sync_vault(&mut node, "default", Some(&dir), true, &req).unwrap();
    let custom_count = count_custom_note_files(&dir);
    let preserved = std::fs::read_to_string(dir.join("custom-note.md"))
        .map(|s| s.contains("custom_owner_field: \"p0-preserve\""))
        .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&dir);

    let passed = ingest_edges == 2 && rep1.wikilinks_resolved == 4 && custom_count == 1 && preserved;
    P0GateCheck {
        name: "p0_3_wikilinks_and_lossless_vault_roundtrip".into(),
        passed,
        observed: format!(
            "ingest_edges={}, sync_resolved={}, custom_files={}, preserved={}",
            ingest_edges, rep1.wikilinks_resolved, custom_count, preserved
        ),
        threshold: "ingest_edges=2, sync_resolved=4, custom_files=1, preserved=true".into(),
    }
}

fn cat_metric(rep: &TurboHeadToHeadReport, arm_id: &str, cat: &str) -> (f64, f64, f64) {
    rep.arms
        .iter()
        .find(|a| a.arm_id == arm_id)
        .and_then(|a| a.categories.iter().find(|c| c.category == cat))
        .map(|c| (c.recall_at_1, c.recall_at_10, c.mrr_at_10))
        .unwrap_or((0.0, 0.0, 0.0))
}

fn push_turbo_and_blood_gates(
    checks: &mut Vec<P0GateCheck>,
    rep: &TurboHeadToHeadReport,
    require_blood_ffi: bool,
) {
    let rust = rep.arms.iter().find(|a| a.arm_id == "hive_cortex_turbo_rust");
    let blood = rep.arms.iter().find(|a| a.arm_id == "hive_cortex_turbo_blood");
    let (Some(r), Some(b)) = (rust, blood) else {
        checks.push(P0GateCheck {
            name: "p0_1_blood_ffi_speed_and_accuracy".into(),
            passed: false,
            observed: "missing turbo arms".into(),
            threshold: "required".into(),
        });
        return;
    };

    let bs = &rep.blood_status;
    let s100k_p50 = rep
        .blood_scale_100k
        .as_ref()
        .map(|s| s.two_stage_p50_ms)
        .unwrap_or(999.0);
    let is_ci = std::env::var("CI").is_ok();
    let mrr_parity = b.mrr_at_10 + 0.005 >= r.mrr_at_10;

    let ffi_linked = hive_core::is_blood_ffi_linked();
    if !ffi_linked && !require_blood_ffi {
        let fallback_ok = bs.stats.errors == 0 && mrr_parity;
        checks.push(P0GateCheck {
            name: "p0_1_blood_ffi_calls_speed_and_parity".into(),
            passed: fallback_ok,
            observed: format!(
                "fallback={} (built without libhive_blood_engine.a), errors={}, mrr={:.3}/{:.3}",
                bs.active_backend, bs.stats.errors, b.mrr_at_10, r.mrr_at_10
            ),
            threshold: "rust_fallback, errors=0, mrr>=rust-0.005 (when Blood staticlib absent)".into(),
        });
    } else {
        let (p50_cap, p50_ratio, s100k_cap, need_p99, threshold) = if is_ci {
            (
                f64::INFINITY,
                1.15,
                25.0,
                false,
                "CI: blood_ffi, calls>0, p50<=1.15*rust, 100k<25.0ms, mrr>=rust-0.005",
            )
        } else {
            (
                0.25,
                1.0,
                2.5,
                true,
                "blood_ffi, calls>0, p50<0.25ms & <rust, 100k<2.5ms, mrr>=rust-0.005",
            )
        };
        let p50_vs_rust = if is_ci {
            b.p50_ms <= r.p50_ms * p50_ratio
        } else {
            b.p50_ms < r.p50_ms
        };
        let blood_ok = bs.active_backend == "blood_ffi"
            && bs.ffi_calls > 0
            && bs.stats.batch_hamming > 0
            && bs.stats.batch_cosine_i8 > 0
            && bs.stats.reranks > 0
            && bs.stats.errors == 0
            && b.p50_ms < p50_cap
            && p50_vs_rust
            && (!need_p99 || b.p99_ms < r.p99_ms)
            && s100k_p50 < s100k_cap
            && mrr_parity;
        checks.push(P0GateCheck {
            name: "p0_1_blood_ffi_calls_speed_and_parity".into(),
            passed: blood_ok,
            observed: format!(
                "backend={}, ffi={}, ham={}, cos={}, rr={}, blood_p50={:.3}ms vs rust={:.3}ms, blood_p99={:.3}ms vs rust_p99={:.3}ms, 100k_p50={:.3}ms, mrr={:.3}/{:.3}",
                bs.active_backend, bs.ffi_calls, bs.stats.batch_hamming, bs.stats.batch_cosine_i8,
                bs.stats.reranks, b.p50_ms, r.p50_ms, b.p99_ms, r.p99_ms, s100k_p50, b.mrr_at_10, r.mrr_at_10
            ),
            threshold: threshold.into(),
        });
    }

    let (_, para_r10, _) = cat_metric(rep, "hive_cortex_turbo_blood", "semantic_paraphrase");
    checks.push(P0GateCheck {
        name: "p0_2_semantic_paraphrase_r10".into(),
        passed: para_r10 >= 0.90,
        observed: format!("R@10={para_r10:.3}"),
        threshold: ">= 0.900".into(),
    });

    let (fresh_r1, _, _) = cat_metric(rep, "hive_cortex_turbo_blood", "temporal_freshness");
    checks.push(P0GateCheck {
        name: "p0_4_temporal_freshness_r1".into(),
        passed: fresh_r1 >= 0.75,
        observed: format!("R@1={fresh_r1:.3}"),
        threshold: ">= 0.750".into(),
    });

    let (mh_r1, _, mh_mrr) = cat_metric(rep, "hive_cortex_turbo_blood", "multihop_wikilink");
    checks.push(P0GateCheck {
        name: "p0_4_multihop_wikilink_r1_and_mrr10".into(),
        passed: mh_r1 >= 0.50 && mh_mrr >= 0.65,
        observed: format!("R@1={mh_r1:.3}, MRR@10={mh_mrr:.3}"),
        threshold: "R@1 >= 0.500 & MRR@10 >= 0.650".into(),
    });
}

pub fn run_p0_acceptance_gates(
    turbo_output: Option<&std::path::Path>,
    quiet: bool,
    require_blood_ffi: bool,
) -> (P0AcceptanceReport, TurboHeadToHeadReport) {
    let embedder = build_bench_neural_embedder();
    let bridge = BloodBridge::discover(None);
    let mut checks = vec![
        check_zero_overlap_paraphrase(embedder.clone(), &bridge),
        check_temporal_migration(embedder, &bridge),
        check_wikilink_and_vault_roundtrip(),
    ];
    bridge.quit();

    let turbo_rep = run_turbo_head_to_head(turbo_output, quiet);
    push_turbo_and_blood_gates(&mut checks, &turbo_rep, require_blood_ffi);
    let all_passed = checks.iter().all(|c| c.passed);

    if !quiet {
        println!("[Phase 1 P0.1–P0.5 Mandatory Acceptance Gates]");
        for c in &checks {
            let icon = if c.passed { "PASS" } else { "FAIL" };
            println!("  [{icon}] {:<48} observed={} (gate: {})", c.name, c.observed, c.threshold);
        }
        println!();
    } else if !all_passed || std::env::var("CI").is_ok() {
        eprintln!("[Phase 1 P0.1–P0.5 Mandatory Acceptance Gates]");
        for c in &checks {
            let icon = if c.passed { "PASS" } else { "FAIL" };
            eprintln!("  [{icon}] {:<48} observed={} (gate: {})", c.name, c.observed, c.threshold);
        }
    }
    (P0AcceptanceReport { all_passed, checks }, turbo_rep)
}
