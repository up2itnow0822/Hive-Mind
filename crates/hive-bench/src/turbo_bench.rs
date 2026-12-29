use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

use hive_core::{
    cosine_f32, execute_turbo_recall, now_unix_secs, BloodBridge, BloodStatusReport, EdgeType,
    Embedder, HiveNode, IngestRequest, LocalHashEmbedder, MemoryKind, MemoryTier, PrivacyTier,
    QueryPacket, SlaBudget, TurboRecallRequest,
};
use rand::Rng;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use serde::Serialize;

#[derive(Debug, Clone)]
struct LabeledQuery {
    _id: String,
    category: String,
    text: String,
    expected_ids: Vec<String>,
}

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

struct DomainSpec {
    name: &'static str,
    symbol: &'static str,
    err_code: &'static str,
    concept_a: &'static str,
    concept_b: &'static str,
    paraphrase_q: &'static str,
    bridge_anchor: &'static str,
    bridge_hop1: &'static str,
    bridge_target: &'static str,
    stale_claim: &'static str,
    fresh_claim: &'static str,
    superseded_claim: &'static str,
    active_claim: &'static str,
}

const DOMAINS: &[DomainSpec] = &[
    DomainSpec {
        name: "quadtree",
        symbol: "BH_QUAD_THETA_09",
        err_code: "ERR_QT_DEPTH_32",
        concept_a: "barnes-hut quadtree spatial decomposition",
        concept_b: "many-body repulsion force approximation",
        paraphrase_q: "hierarchical spatial tree approximating gravitational particle repulsion",
        bridge_anchor: "Canvas renderer suffered severe frame drops during dense graph zoom",
        bridge_hop1: "Profiling isolated pairwise O(N^2) charge loop inside viewport tick",
        bridge_target: "Switch force kernel to Barnes-Hut multipole theta=0.9 with Morton cell caching",
        stale_claim: "Provisional draft: set quadtree charge strength to -12 for early prototype",
        fresh_claim: "Verified production config: set quadtree charge strength to -45 with theta 0.9",
        superseded_claim: "Legacy rule: disable circle collision avoidance above 200 nodes",
        active_claim: "Authoritative rule: enable spatial hash grid circle collision up to 10000 nodes",
    },
    DomainSpec {
        name: "sqlite-wal",
        symbol: "SQLITE_WAL_SYNC_NORMAL",
        err_code: "ERR_WAL_CHECKPOINT_BUSY",
        concept_a: "sqlite write-ahead log atomic checkpointing",
        concept_b: "crash-safe rollback journal durability",
        paraphrase_q: "embedded relational log durability and atomic transaction recovery",
        bridge_anchor: "Nightly backup verification flagged transient reader contention spikes",
        bridge_hop1: "Long-lived read snapshots delayed passive WAL frame truncation",
        bridge_target: "Schedule bounded TRUNCATE checkpoint after online backup snapshot completes",
        stale_claim: "Provisional note: sqlite wal journal_mode memory speeds up test runs",
        fresh_claim: "Verified production rule: sqlite wal journal_mode WAL required for durable audit",
        superseded_claim: "Legacy backup path: copy raw .db file without online backup API",
        active_claim: "Authoritative backup path: use rusqlite online backup with Ed25519 manifest",
    },
    DomainSpec {
        name: "blood-daemon",
        symbol: "BLOOD_NDJSON_V1_PIPE",
        err_code: "ERR_BLOOD_PIPE_EOF",
        concept_a: "persistent stdin stdout ndjson coprocessor",
        concept_b: "native blood numerical accelerator",
        paraphrase_q: "long-lived line-delimited json ipc worker accelerating vector scoring",
        bridge_anchor: "Cold process spawn overhead dominated single-query rerank budgets",
        bridge_hop1: "Measuring exec latency showed 14ms process startup per batch call",
        bridge_target: "Keep persistent hive-blood-engine --daemon pipe open with automatic crash restart",
        stale_claim: "Provisional idea: spawn blood binary per HTTP request for isolation",
        fresh_claim: "Verified design: supervised persistent blood daemon achieves 0.15ms RPC roundtrip",
        superseded_claim: "Legacy protocol: binary msgpack framing over unix domain socket",
        active_claim: "Authoritative protocol: newline-delimited JSON ndjson-v1 over stdin stdout",
    },
    DomainSpec {
        name: "obsidian-vault",
        symbol: "HIVE_CORTEX_SCHEMA_MD",
        err_code: "ERR_VAULT_SYMLINK_ESCAPE",
        concept_a: "obsidian markdown yaml frontmatter wikilinks",
        concept_b: "local-first bidirectional vault sync",
        paraphrase_q: "flat markdown property metadata and double-bracket graph links in local folders",
        bridge_anchor: "Obsidian Graph View showed isolated islands despite populated YAML edges",
        bridge_hop1: "Obsidian core parser ignores frontmatter edge arrays when constructing visual graph",
        bridge_target: "Mirror confirmed typed edges as See also double-bracket body wikilinks",
        stale_claim: "Provisional note: store provenance as nested YAML object in frontmatter",
        fresh_claim: "Verified rule: flatten provenance_source provenance_reason provenance_at for Obsidian Properties",
        superseded_claim: "Legacy vault sync: allow arbitrary relative paths outside import directory",
        active_claim: "Authoritative vault sync: confine writes strictly under import-dir rejecting symlinks",
    },
    DomainSpec {
        name: "credential-guard",
        symbol: "MAX_PERCENT_DECODE_4",
        err_code: "ERR_CRED_DEPTH_OVERFLOW",
        concept_a: "iterative percent-decode secret scanner",
        concept_b: "served-only credential redaction",
        paraphrase_q: "defensive secret masking that catches url-encoded tokens before export",
        bridge_anchor: "Security audit tested obfuscated tokens smuggled inside encoded query strings",
        bridge_hop1: "Single-pass regex missed double-encoded %2567hp_ prefixes in note exports",
        bridge_target: "Run iterative percent decode up to depth 4 and fail closed redacting remainder to EOF",
        stale_claim: "Provisional note: redact credentials by mutating stored SQLite engram rows",
        fresh_claim: "Verified rule: preserve originals and apply credential redaction on served and exported views",
        superseded_claim: "Legacy auth: permit ?api_key= query string parameter on local websocket",
        active_claim: "Authoritative auth: reject all query-string credentials with HTTP 401 unconditionally",
    },
    DomainSpec {
        name: "enterprise-rbac",
        symbol: "ROUTE_REQUIRED_PERM_MAP",
        err_code: "ERR_RBAC_UNMAPPED_403",
        concept_a: "deny-by-default capability route table",
        concept_b: "multi-tenant isolation enforcement",
        paraphrase_q: "fail-closed role authorization preventing cross-tenant data leakage",
        bridge_anchor: "Penetration test probed newly introduced REST endpoint with Viewer token",
        bridge_hop1: "Unlisted middleware path defaulted to allow in legacy prototype proxy",
        bridge_target: "Require every REST route in route_required_permission returning 403 when unmapped",
        stale_claim: "Provisional note: allow cross-tenant engram lookup to return 403 forbidden",
        fresh_claim: "Verified rule: return 404 Not Found on cross-tenant ID access to prevent ID probing",
        superseded_claim: "Legacy analytics: emit contributor metrics when cohort size k >= 2",
        active_claim: "Authoritative analytics: clamp k_min >= 5 fail-closed using server-authenticated ingested_by",
    },
    DomainSpec {
        name: "hnsw-slab",
        symbol: "CONTIGUOUS_INT8_SLAB",
        err_code: "ERR_SLAB_DIM_MISMATCH",
        concept_a: "contiguous int8 binary quantized vector slab",
        concept_b: "hierarchical navigable small world search",
        paraphrase_q: "packed cache-friendly quantized embedding arrays paired with graph ann search",
        bridge_anchor: "Memory profiler flagged pointer chasing across fragmented per-actor Vec allocations",
        bridge_hop1: "L2 cache misses doubled during 100k vector sweep on Apple Silicon",
        bridge_target: "Pack f32 int8 and 1-bit u64 embeddings into flat contiguous slabs with free-list slots",
        stale_claim: "Provisional note: rebuild full HNSW index from scratch on every delete",
        fresh_claim: "Verified design: tombstone deleted slots and recycle via free-list with zero rebuild spike",
        superseded_claim: "Legacy recall: exact brute-force f32 scan for all corpus sizes",
        active_claim: "Authoritative recall: exact scan under 256 docs then HNSW plus binary slab prefilter",
    },
    DomainSpec {
        name: "stigmergy-ppr",
        symbol: "PPR_DAMPING_085_20",
        err_code: "ERR_PPR_DANGLING_MASS",
        concept_a: "personalized pagerank spreading activation",
        concept_b: "stigmergic pheromone trail reinforcement",
        paraphrase_q: "multi-hop graph random walk weighted by reinforced swarm trails",
        bridge_anchor: "Direct keyword search missed root-cause postmortem linked two hops away",
        bridge_hop1: "Single-hop neighbor lookup failed to traverse intermediate incident timeline note",
        bridge_target: "Execute 20-iteration sparse Personalized PageRank over bidirectional pheromone-weighted edges",
        stale_claim: "Provisional note: use graph PPR solely to re-score existing BM25 candidates",
        fresh_claim: "Verified rule: expand candidate union with every node achieving positive PPR mass",
        superseded_claim: "Legacy graph walk: propagate positive activation across contradicts edges",
        active_claim: "Authoritative graph walk: exclude contradicts edges from positive PPR spreading",
    },
    DomainSpec {
        name: "review-inbox",
        symbol: "INBOX_EVIDENCE_SHA256",
        err_code: "ERR_INBOX_DRIFT_409",
        concept_a: "owner-confirmed promotion review queue",
        concept_b: "hysteresis memory tier advancement",
        paraphrase_q: "human approval workflow preventing agents from self-promoting provisional memories",
        bridge_anchor: "Autonomous forager attempted to promote unverified web snippet into Perm tier",
        bridge_hop1: "Missing content hash check allowed stale approval after source note edited",
        bridge_target: "Bind every inbox proposal to evidence_sha256 returning 409 Conflict on drift",
        stale_claim: "Provisional note: let autonomous agents promote discoveries straight to Perm",
        fresh_claim: "Verified rule: saved discoveries always enter Short tier requiring explicit owner promotion",
        superseded_claim: "Legacy inbox sort: localeCompare alphabetical ordering on titles",
        active_claim: "Authoritative inbox sort: newest timestamp first with code-unit ID tie-break",
    },
    DomainSpec {
        name: "serendipity",
        symbol: "SERENDIPITY_BRIDGE_MAX12",
        err_code: "ERR_BRIDGE_CRED_BLOCK",
        concept_a: "cross-cluster serendipity bridge synthesis",
        concept_b: "bounded anchor neighbor discovery",
        paraphrase_q: "surfacing non-obvious links across disconnected knowledge clusters locally",
        bridge_anchor: "Teams in storage and rendering clusters solved identical spatial caching bugs separately",
        bridge_hop1: "Zero direct edges existed between ui-graph and blood-engine tag communities",
        bridge_target: "Score cross-cluster pairs combining cosine similarity shared terms graph distance and unblock bonus",
        stale_claim: "Provisional note: call external cloud LLM to judge every pairwise note combination",
        fresh_claim: "Verified rule: run bounded deterministic local-only discovery with explicit limitations",
        superseded_claim: "Legacy bridge scan: O(N^2) exhaustive scan across entire vault",
        active_claim: "Authoritative bridge scan: bound to 4 anchors 24 neighbors and 12 bridges max",
    },
    DomainSpec {
        name: "json-canvas",
        symbol: "JSONCANVAS_SPEC_1_0",
        err_code: "ERR_CANVAS_DANGLING_EDGE",
        concept_a: "obsidian json canvas spatial export",
        concept_b: "deterministic 16-hex node identifiers",
        paraphrase_q: "structured visual whiteboard file format with grouped cards and directed arrows",
        bridge_anchor: "Exported canvas files churned git diffs on every export due to random UUIDs",
        bridge_hop1: "Imported third-party canvas crashed renderer on missing toNode endpoint",
        bridge_target: "Derive 16-char lowercase hex IDs via SHA-256 and reject dangling edges with HTTP 400",
        stale_claim: "Provisional note: emit arbitrary uuid v4 strings for JSON Canvas node IDs",
        fresh_claim: "Verified rule: emit deterministic 16-char lowercase hex IDs compliant with JSON Canvas 1.0",
        superseded_claim: "Legacy canvas import: ignore unknown endpoints silently",
        active_claim: "Authoritative canvas import: validate duplicate IDs and dangling endpoints fail-closed",
    },
    DomainSpec {
        name: "guard-bee",
        symbol: "GUARD_BEE_QUARANTINE",
        err_code: "ERR_PROMPT_INJ_BLOCKED",
        concept_a: "prompt injection quarantine gate",
        concept_b: "quorum-signed defensive vaccine rules",
        paraphrase_q: "defensive intake firewall isolating untrusted web snippets in temporary memory",
        bridge_anchor: "Foraged external webpage embedded hidden system override directives",
        bridge_hop1: "Untrusted claim lacked multi-source corroboration before ingestion",
        bridge_target: "Quarantine injection attempts in Temp tier and require dry-run before applying vaccines",
        stale_claim: "Provisional note: admit external foraged facts directly into Long memory tier",
        fresh_claim: "Verified rule: external foraged content lands only in Temp or corroborated Short",
        superseded_claim: "Legacy federation: broadcast raw memory embeddings to peer nodes",
        active_claim: "Authoritative federation: publish only DP-noised coarse routing centroids",
    },
];

const FILLER_TOPICS: &[&str] = &[
    "telemetry histogram bucket calibration for microservice latency",
    "kubernetes pod disruption budget rolling upgrade checklist",
    "postgresql vacuum freeze autovacuum wraparound prevention",
    "tls certificate rotation automation using acme dns challenge",
    "github actions sha256 repository checkout workflow hardening",
    "rust async tokio rwlock contention profiling flamegraph",
    "html5 canvas high dpi device pixel ratio scaling matrix",
    "bezier curve midpoint label placement with viewport culling",
    "incremental bm25 postings list compression and stemming",
    "ed25519 request signature replay nonce window validation",
    "multi-tenant api key hashing and revocation reconciliation",
    "deterministic seeded pseudorandom benchmark harness design",
];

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
    let r1 = if top10.first().is_some_and(|id| exp_set.contains(id)) {
        1.0
    } else {
        0.0
    };
    let r5 = if top10.iter().take(5).any(|id| exp_set.contains(id)) {
        1.0
    } else {
        0.0
    };
    let r10 = if top10.iter().any(|id| exp_set.contains(id)) {
        1.0
    } else {
        0.0
    };

    let mut mrr = 0.0;
    let mut dcg = 0.0;
    for (i, id) in top10.iter().enumerate() {
        if exp_set.contains(id) {
            if mrr == 0.0 {
                mrr = 1.0 / ((i + 1) as f64);
            }
            dcg += 1.0 / ((i + 2) as f64).log2();
        }
    }
    let mut idcg = 0.0;
    for i in 0..exp_set.len().min(10) {
        idcg += 1.0 / ((i + 2) as f64).log2();
    }
    let ndcg = if idcg > 0.0 { dcg / idcg } else { 0.0 };
    (r1, r5, r10, mrr, ndcg)
}

fn build_corpus_and_queries() -> (HiveNode, Vec<LabeledQuery>) {
    let mut node = HiveNode::new_in_memory("cortex-head-to-head");
    let now = now_unix_secs();
    let mut queries: Vec<LabeledQuery> = Vec::with_capacity(DOMAINS.len() * 5);

    for (di, d) in DOMAINS.iter().enumerate() {
        // 1. Exact lexical + semantic anchor document
        let exact_actor = node
            .ingest(IngestRequest {
                content: format!(
                    "[{}] {} ({}): {} powering {} in HIVE MIND Cortex.",
                    d.symbol, d.err_code, d.name, d.concept_a, d.concept_b
                ),
                kind: MemoryKind::Semantic,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![d.name.into(), "core-spec".into()],
                importance: 8,
                ..Default::default()
            })
            .unwrap();
        if let Some(a) = node.engrams.get_mut(&exact_actor.id) {
            a.q_value = 0.85;
        }

        // 2. Multi-hop wikilink chain: anchor -> hop1 -> target (with pheromone trail!)
        let anchor_actor = node
            .ingest(IngestRequest {
                content: format!("Incident report ({}): {}", d.name, d.bridge_anchor),
                kind: MemoryKind::Episodic,
                tier: MemoryTier::Medium,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![d.name.into(), "incident".into()],
                importance: 6,
                ..Default::default()
            })
            .unwrap();
        let hop1_actor = node
            .ingest(IngestRequest {
                content: format!("Root cause trace ({}): {}", d.name, d.bridge_hop1),
                kind: MemoryKind::Insight,
                tier: MemoryTier::Medium,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![d.name.into(), "trace".into()],
                importance: 7,
                ..Default::default()
            })
            .unwrap();
        let target_actor = node
            .ingest(IngestRequest {
                content: format!("Actionable resolution: {}", d.bridge_target),
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![d.name.into(), "resolution".into()],
                importance: 10,
                ..Default::default()
            })
            .unwrap();
        if let Some(a) = node.engrams.get_mut(&target_actor.id) {
            a.q_value = 0.94;
        }
        node.link_engrams(&anchor_actor.id, &hop1_actor.id, EdgeType::Causes, 0.95)
            .unwrap();
        node.link_engrams(&hop1_actor.id, &target_actor.id, EdgeType::Refines, 0.95)
            .unwrap();
        node.stigmergy
            .deposit_edge(&anchor_actor.id, &hop1_actor.id, 1.8);
        node.stigmergy
            .deposit_edge(&hop1_actor.id, &target_actor.id, 2.0);

        // 3. Stale provisional (>45d old) vs fresh high-Q authoritative memory
        let stale_actor = node
            .ingest(IngestRequest {
                content: d.stale_claim.to_string(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Short,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![d.name.into(), "draft".into()],
                importance: 3,
                ..Default::default()
            })
            .unwrap();
        if let Some(a) = node.engrams.get_mut(&stale_actor.id) {
            a.created_at = now - 60 * 86_400;
            a.last_activated_at = now - 55 * 86_400;
            a.q_value = 0.30;
        }

        let fresh_actor = node
            .ingest(IngestRequest {
                content: d.fresh_claim.to_string(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![d.name.into(), "verified".into()],
                importance: 9,
                ..Default::default()
            })
            .unwrap();
        if let Some(a) = node.engrams.get_mut(&fresh_actor.id) {
            a.created_at = now - 120;
            a.last_activated_at = now - 30;
            a.q_value = 0.92;
        }

        // 4. Superseded outdated claim vs authoritative active successor
        let old_actor = node
            .ingest(IngestRequest {
                content: d.superseded_claim.to_string(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Medium,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![d.name.into(), "legacy".into()],
                importance: 4,
                ..Default::default()
            })
            .unwrap();
        let active_actor = node
            .ingest(IngestRequest {
                content: d.active_claim.to_string(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![d.name.into(), "authoritative".into()],
                importance: 10,
                ..Default::default()
            })
            .unwrap();
        if let Some(a) = node.engrams.get_mut(&old_actor.id) {
            a.superseded_by = Some(active_actor.id.clone());
            a.q_value = 0.20;
        }
        node.link_engrams(&old_actor.id, &active_actor.id, EdgeType::Contradicts, 0.9)
            .unwrap();
        if let Some(a) = node.engrams.get_mut(&active_actor.id) {
            a.q_value = 0.95;
        }

        // Emit 5 deterministic queries per domain (60 total)
        queries.push(LabeledQuery {
            _id: format!("q_{di:02}_exact"),
            category: "exact_lexical".into(),
            text: format!("{} {}", d.symbol, d.err_code),
            expected_ids: vec![exact_actor.id.clone()],
        });
        queries.push(LabeledQuery {
            _id: format!("q_{di:02}_para"),
            category: "semantic_paraphrase".into(),
            text: d.paraphrase_q.to_string(),
            expected_ids: vec![exact_actor.id.clone()],
        });
        queries.push(LabeledQuery {
            _id: format!("q_{di:02}_multihop"),
            category: "multihop_wikilink".into(),
            text: d.bridge_anchor.to_string(),
            expected_ids: vec![target_actor.id.clone()],
        });
        queries.push(LabeledQuery {
            _id: format!("q_{di:02}_fresh"),
            category: "temporal_freshness".into(),
            text: format!("{} verified production config rule", d.name),
            expected_ids: vec![fresh_actor.id.clone()],
        });
        queries.push(LabeledQuery {
            _id: format!("q_{di:02}_contra"),
            category: "contradiction_superseded".into(),
            text: format!("{} authoritative rule policy", d.name),
            expected_ids: vec![active_actor.id.clone()],
        });
    }

    // Add 1,100 deterministic realistic distractors so corpus N >= 1,196 (well above HNSW threshold 256).
    let mut rng = ChaCha8Rng::seed_from_u64(0x434F_5254_4558_2026);
    for i in 0..1100 {
        let t1 = FILLER_TOPICS[i % FILLER_TOPICS.len()];
        let t2 = FILLER_TOPICS[(i * 7 + 3) % FILLER_TOPICS.len()];
        let dom = DOMAINS[i % DOMAINS.len()].name;
        let rev: u32 = rng.gen_range(100..9999);
        let age_days: i64 = rng.gen_range(1..120);
        let actor = node
            .ingest(IngestRequest {
                content: format!(
                    "Operational log #{i} (rev-{rev}) in {dom}: reviewed {t1} alongside {t2} with status nominal."
                ),
                kind: MemoryKind::Episodic,
                tier: if i % 5 == 0 { MemoryTier::Medium } else { MemoryTier::Short },
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![dom.into(), format!("batch-{}", i % 20)],
                importance: 4,
                ..Default::default()
            })
            .unwrap();
        if let Some(a) = node.engrams.get_mut(&actor.id) {
            a.created_at = now - age_days * 86_400;
            a.last_activated_at = now - age_days * 86_400;
            a.q_value = 0.45 + (i % 10) as f32 * 0.02;
        }
    }

    (node, queries)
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
    // Warmup pass (first 10 queries)
    for q in queries.iter().take(10) {
        let _ = exec_fn(&q.text);
    }

    let mut latencies_us: Vec<f64> = Vec::with_capacity(queries.len() * repeats);
    let mut cat_acc: HashMap<String, (usize, f64, f64, f64, f64, f64)> = HashMap::new();
    let mut sum_r1 = 0.0;
    let mut sum_r5 = 0.0;
    let mut sum_r10 = 0.0;
    let mut sum_mrr = 0.0;
    let mut sum_ndcg = 0.0;

    let wall_start = Instant::now();
    for pass in 0..repeats {
        for q in queries {
            let t0 = Instant::now();
            let ranked = exec_fn(&q.text);
            let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
            latencies_us.push(elapsed_us);

            if pass == 0 {
                let (r1, r5, r10, mrr, ndcg) = evaluate_ranking(&ranked, &q.expected_ids);
                sum_r1 += r1;
                sum_r5 += r5;
                sum_r10 += r10;
                sum_mrr += mrr;
                sum_ndcg += ndcg;

                let entry = cat_acc
                    .entry(q.category.clone())
                    .or_insert((0, 0.0, 0.0, 0.0, 0.0, 0.0));
                entry.0 += 1;
                entry.1 += r1;
                entry.2 += r5;
                entry.3 += r10;
                entry.4 += mrr;
                entry.5 += ndcg;
            }
        }
    }
    let wall_secs = wall_start.elapsed().as_secs_f64().max(1e-9);
    let total_measured = latencies_us.len();
    latencies_us.sort_by(|a, b| a.total_cmp(b));

    let p50_us = percentile(&latencies_us, 0.50);
    let p95_us = percentile(&latencies_us, 0.95);
    let p99_us = percentile(&latencies_us, 0.99);
    let nq = queries.len().max(1) as f64;

    let mut categories: Vec<CategoryAccuracy> = cat_acc
        .into_iter()
        .map(|(cat, (cnt, r1, r5, r10, mrr, ndcg))| {
            let c = cnt.max(1) as f64;
            CategoryAccuracy {
                category: cat,
                queries: cnt,
                recall_at_1: r1 / c,
                recall_at_5: r5 / c,
                recall_at_10: r10 / c,
                mrr_at_10: mrr / c,
                ndcg_at_10: ndcg / c,
            }
        })
        .collect();
    categories.sort_by(|a, b| a.category.cmp(&b.category));

    HeadToHeadArmReport {
        arm_id: arm_id.to_string(),
        label: label.to_string(),
        engine: engine.to_string(),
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

pub fn run_turbo_head_to_head(output_path: Option<&Path>, quiet: bool) -> TurboHeadToHeadReport {
    let (mut node, queries) = build_corpus_and_queries();
    let bridge = BloodBridge::discover(None);
    let embedder = LocalHashEmbedder::default();
    let total_docs = node.engrams.len();
    let active_docs = node.turbo_index.active_count();
    let repeats = 3usize;

    // Pre-collect active f32 embeddings for Arm (b) brute-force f32 cosine
    let active_vecs: Vec<(String, Vec<f32>)> = node
        .engrams
        .values()
        .filter(|a| a.is_active && a.deleted_at.is_none() && !a.quarantined && a.superseded_by.is_none())
        .map(|a| (a.id.clone(), a.embedding.clone()))
        .collect();

    // (a) BM25-only
    let arm_bm25 = run_arm(
        "bm25_only",
        "BM25+ Lexical Only",
        "rust",
        &queries,
        repeats,
        |q| {
            node.turbo_index
                .search_bm25_plus(q, Some("default"), 10)
                .into_iter()
                .map(|(id, _)| id)
                .collect()
        },
    );

    // (b) Brute-force f32 cosine
    let arm_brute = run_arm(
        "brute_force_f32_cosine",
        "Brute-Force f32 Cosine",
        "rust",
        &queries,
        repeats,
        |q| {
            let qv = embedder.embed(q);
            let mut scored: Vec<(String, f32)> = active_vecs
                .iter()
                .map(|(id, v)| (id.clone(), cosine_f32(&qv, v)))
                .collect();
            scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            scored.into_iter().take(10).map(|(id, _)| id).collect()
        },
    );

    // (c) MapMe-style 5-signal availability-renormalized linear blend (faithful to mapme-dossier.md §§2.1-2.5):
    //     DEFAULT_WEIGHTS = { vector: 0.45, bm25: 0.30, graph: 0.15, recency: 0.05, persona: 0.05 }
    //     Unweighted bidirectional PPR (damping=0.85, 20 iters, no Hive Mind pheromones/edge boosts/hop-0 discount),
    //     uniform persona=0.5 (no MemRL Q-utility or Hive Mind memory tiers), 90d recency half-life, 30d 0.7x provisional damp.
    let now_ref = now_unix_secs();
    let arm_mapme = run_arm(
        "mapme_5signal_linear",
        "MapMe-Style 5-Signal Linear Blend",
        "rust",
        &queries,
        repeats,
        |q| run_mapme_5signal_baseline(&node, &embedder, q, now_ref),
    );

    // (d) Hive Mind v2 baseline recall
    let arm_v2 = run_arm(
        "hive_mind_v2_baseline",
        "Hive Mind v2.0.2 Baseline Recall",
        "rust",
        &queries,
        repeats,
        |q| {
            let mut pkt = QueryPacket::local(q, "bench-session");
            pkt.sla = SlaBudget::Standard;
            pkt.top_k = 10;
            pkt.tenant_id = Some("default".into());
            node.local_auction(&pkt)
                .winners
                .into_iter()
                .map(|b| b.engram_id)
                .collect()
        },
    );

    // (e) Hive Mind Cortex Turbo (Rust slab + HNSW + BM25+ + 2-hop PPR/pheromone + RRF)
    let arm_turbo_rust = run_arm(
        "hive_cortex_turbo_rust",
        "Hive Mind Cortex Turbo (Rust)",
        "rust",
        &queries,
        repeats,
        |q| {
            let req = TurboRecallRequest {
                query_text: q.to_string(),
                top_k: 10,
                fusion: "rrf".into(),
                prefer_blood: false,
                ..Default::default()
            };
            execute_turbo_recall(&node, &bridge, Some("default"), &req)
                .hits
                .into_iter()
                .map(|h| h.engram_id)
                .collect()
        },
    );

    // (f) Hive Mind Cortex Turbo + Blood native rerank
    let mut blood_engine_seen = "rust";
    let arm_turbo_blood = run_arm(
        "hive_cortex_turbo_blood",
        "Hive Mind Cortex Turbo + Blood Native Rerank",
        if bridge.is_blood_available() {
            "blood"
        } else {
            "rust_fallback"
        },
        &queries,
        repeats,
        |q| {
            let req = TurboRecallRequest {
                query_text: q.to_string(),
                top_k: 10,
                fusion: "rrf".into(),
                prefer_blood: true,
                ..Default::default()
            };
            let resp = execute_turbo_recall(&node, &bridge, Some("default"), &req);
            if resp.engine == "blood" {
                blood_engine_seen = "blood";
            }
            resp.hits.into_iter().map(|h| h.engram_id).collect()
        },
    );

    let blood_status = bridge.status();
    bridge.quit();

    let report = TurboHeadToHeadReport {
        generated_at: chrono::Utc::now().to_rfc3339(),
        host_os: std::env::consts::OS.to_string(),
        host_arch: std::env::consts::ARCH.to_string(),
        build_profile: if cfg!(debug_assertions) {
            "debug".into()
        } else {
            "release".into()
        },
        corpus_total_docs: total_docs,
        corpus_active_docs: active_docs,
        total_queries: queries.len(),
        blood_status,
        arms: vec![
            arm_bm25,
            arm_brute,
            arm_mapme,
            arm_v2,
            arm_turbo_rust,
            arm_turbo_blood,
        ],
    };

    if let Some(out_path) = output_path {
        if let Some(parent) = out_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            let _ = std::fs::write(out_path, json);
        }
    }

    if !quiet {
        println!(
            "==================================================================================================="
        );
        println!(
            "  HIVE MIND CORTEX — 6-Arm Head-to-Head Retrieval Benchmark ({} docs, {} labeled queries, Blood={})",
            report.corpus_total_docs,
            report.total_queries,
            blood_engine_seen
        );
        println!(
            "==================================================================================================="
        );
        println!(
            "{:<45} | {:>5} | {:>5} | {:>5} | {:>5} | {:>6} | {:>7} | {:>7} | {:>7}",
            "Arm", "R@1", "R@5", "R@10", "MRR10", "NDCG10", "p50 ms", "p95 ms", "QPS"
        );
        println!("{}", "-".repeat(107));
        for a in &report.arms {
            println!(
                "{:<45} | {:>5.3} | {:>5.3} | {:>5.3} | {:>5.3} | {:>6.3} | {:>7.3} | {:>7.3} | {:>7.1}",
                a.label,
                a.recall_at_1,
                a.recall_at_5,
                a.recall_at_10,
                a.mrr_at_10,
                a.ndcg_at_10,
                a.p50_ms,
                a.p95_ms,
                a.qps,
            );
        }
        println!(
            "==================================================================================================="
        );
        if let Some(p) = output_path {
            println!("  Saved JSON report -> {}", p.display());
        }
    }

    report
}

/// Faithful clean-room implementation of the MapMe-style 5-signal availability-renormalized
/// linear blend documented in `docs/reverse-engineering/mapme-dossier.md` §§2.1–2.5:
/// - `DEFAULT_WEIGHTS = { vector: 0.45, bm25: 0.30, graph: 0.15, recency: 0.05, persona: 0.05 }`
/// - `bm25Width = max(k*5, 50)`, `vecWidth = max(k*5, 50)` filtered by validity before bounding
/// - Unweighted 20-iteration sparse PPR (`damping = 0.85`) from top 5 seeds (no pheromones,
///   no typed-edge boosts, no hop-0 discount)
/// - Uniform `persona = 0.5` (no MemRL Q-utility or Hive Mind memory tiers)
/// - 90-day recency half-life & 30-day `0.7x` provisional age damping
fn run_mapme_5signal_baseline(
    node: &HiveNode,
    embedder: &LocalHashEmbedder,
    query: &str,
    now_ref: i64,
) -> Vec<String> {
    let is_valid = |id: &str| -> bool {
        node.engrams.get(id).is_some_and(|a| {
            a.is_active
                && a.deleted_at.is_none()
                && !a.quarantined
                && !a.provenance.revoked
                && a.superseded_by.is_none()
                && a.tier != MemoryTier::Archived
        })
    };

    let qv = embedder.embed(query);
    let vec_hits: Vec<(String, f64)> = node
        .turbo_index
        .search_vector(&qv, Some("default"), 100)
        .into_iter()
        .filter(|(id, _)| is_valid(id))
        .take(50)
        .collect();
    let bm25_hits: Vec<(String, f64)> = node
        .turbo_index
        .search_bm25_plus(query, Some("default"), 100)
        .into_iter()
        .filter(|(id, _)| is_valid(id))
        .take(50)
        .collect();

    let mut vec_map: HashMap<String, f64> = HashMap::with_capacity(vec_hits.len());
    for (id, cos) in &vec_hits {
        vec_map.insert(id.clone(), ((cos + 1.0) * 0.5).clamp(0.0, 1.0));
    }
    let max_bm = bm25_hits
        .iter()
        .map(|(_, s)| *s)
        .fold(0.0_f64, f64::max)
        .max(1e-9);
    let mut bm_map: HashMap<String, f64> = HashMap::with_capacity(bm25_hits.len());
    for (id, s) in &bm25_hits {
        bm_map.insert(id.clone(), (s / max_bm).clamp(0.0, 1.0));
    }

    // Seed top-5 distinct notes from BM25 + vector
    let mut seed_scores: HashMap<String, f64> = HashMap::new();
    for (id, &s) in &bm_map {
        *seed_scores.entry(id.clone()).or_insert(0.0) += s * 0.5;
    }
    for (id, &s) in &vec_map {
        *seed_scores.entry(id.clone()).or_insert(0.0) += s * 0.5;
    }
    let mut seeds: Vec<(String, f64)> = seed_scores.into_iter().collect();
    seeds.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    seeds.truncate(5);

    // Unweighted 20-iter sparse PPR (damping = 0.85, no pheromones/edge-type boost/hop-0 discount)
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    let mut visited: HashSet<String> = seeds.iter().map(|(id, _)| id.clone()).collect();
    let mut frontier: Vec<String> = seeds.iter().map(|(id, _)| id.clone()).collect();
    for _ in 0..2 {
        let mut next_f = Vec::new();
        for u in &frontier {
            if let Some(a) = node.engrams.get(u) {
                let mut nbs = Vec::new();
                for ed in &a.edges {
                    if ed.edge_type != EdgeType::Contradicts && is_valid(&ed.target_id) {
                        nbs.push(ed.target_id.clone());
                        if visited.insert(ed.target_id.clone()) {
                            next_f.push(ed.target_id.clone());
                        }
                    }
                }
                if !nbs.is_empty() {
                    adj.insert(u.clone(), nbs);
                }
            }
        }
        frontier = next_f;
    }

    let mut ppr_map: HashMap<String, f64> = HashMap::new();
    if !adj.is_empty() && !seeds.is_empty() {
        let seed_sum: f64 = seeds.iter().map(|(_, w)| w.max(1e-6)).sum::<f64>().max(1e-9);
        let mut s_vec: HashMap<String, f64> = HashMap::new();
        for (id, w) in &seeds {
            s_vec.insert(id.clone(), w.max(1e-6) / seed_sum);
        }
        let mut r = s_vec.clone();
        let d = 0.85_f64;
        for _ in 0..20 {
            let mut next_r: HashMap<String, f64> = HashMap::with_capacity(visited.len());
            let mut dangling = 0.0;
            for (u, &mass) in &r {
                if let Some(nbs) = adj.get(u) {
                    let share = d * mass / (nbs.len() as f64);
                    for v in nbs {
                        *next_r.entry(v.clone()).or_insert(0.0) += share;
                    }
                } else {
                    dangling += mass;
                }
            }
            let tele = (1.0 - d) + d * dangling;
            for (sid, &sw) in &s_vec {
                *next_r.entry(sid.clone()).or_insert(0.0) += tele * sw;
            }
            r = next_r;
        }
        let max_r = r.values().copied().fold(0.0_f64, f64::max);
        if max_r > 1e-12 {
            for (k, v) in r {
                let norm = (v / max_r).clamp(0.0, 1.0);
                if norm > 1e-6 {
                    ppr_map.insert(k, norm);
                }
            }
        }
    }

    let mut union_ids: HashSet<String> = HashSet::new();
    for (id, _) in &vec_hits {
        union_ids.insert(id.clone());
    }
    for (id, _) in &bm25_hits {
        union_ids.insert(id.clone());
    }
    for id in ppr_map.keys() {
        union_ids.insert(id.clone());
    }

    // Availability-renormalized weights (0.45 / 0.30 / 0.15 / 0.05 / 0.05)
    let w_v: f64 = if !vec_hits.is_empty() { 0.45 } else { 0.0 };
    let w_b: f64 = if !bm25_hits.is_empty() { 0.30 } else { 0.0 };
    let w_g: f64 = if !ppr_map.is_empty() { 0.15 } else { 0.0 };
    let w_r: f64 = 0.05;
    let w_p: f64 = 0.05;
    let w_sum: f64 = (w_v + w_b + w_g + w_r + w_p).max(1e-9);
    let (wv, wb, wg, wr, wp) = (
        w_v / w_sum,
        w_b / w_sum,
        w_g / w_sum,
        w_r / w_sum,
        w_p / w_sum,
    );

    let mut scored: Vec<(String, f64)> = union_ids
        .into_iter()
        .filter_map(|id| {
            let a = node.engrams.get(&id)?;
            if !is_valid(&id) {
                return None;
            }
            let vs = vec_map.get(&id).copied().unwrap_or_else(|| {
                ((cosine_f32(&qv, &a.embedding) as f64 + 1.0) * 0.5).clamp(0.0, 1.0)
            });
            let bs = bm_map.get(&id).copied().unwrap_or(0.0);
            let gs = ppr_map.get(&id).copied().unwrap_or(0.0);
            let age_secs = (now_ref - a.last_activated_at).max(0) as f64;
            let rs = 0.5_f64.powf(age_secs / (90.0 * 86_400.0)).clamp(0.0, 1.0);
            let ps = 0.5;
            let is_prov = !matches!(a.tier, MemoryTier::Long | MemoryTier::Perm) && !a.tier_locked;
            let damp = if is_prov && (now_ref - a.created_at) > 30 * 86_400 {
                0.7
            } else {
                1.0
            };
            let score = (wv * vs + wb * bs + wg * gs + wr * rs + wp * ps) * damp;
            Some((id, score))
        })
        .collect();

    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    scored.into_iter().take(10).map(|(id, _)| id).collect()
}
