use std::sync::Arc;

use hive_core::{
    now_unix_secs, EdgeType, Embedder, HiveNode, IngestRequest, MemoryKind, MemoryTier, PrivacyTier,
};
use rand::Rng;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

#[derive(Debug, Clone)]
pub struct LabeledQuery {
    pub _id: String,
    pub category: String,
    pub text: String,
    pub expected_ids: Vec<String>,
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
        active_claim: "Authoritative recall: exact scan under 4096 docs then HNSW plus binary slab prefilter",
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

fn ingest_labeled(
    node: &mut HiveNode,
    content: String,
    kind: MemoryKind,
    tier: MemoryTier,
    tags: Vec<String>,
    importance: u8,
) -> String {
    node.ingest(IngestRequest {
        content,
        kind,
        tier,
        privacy_tier: PrivacyTier::LocalOnly,
        tags,
        importance,
        ..Default::default()
    })
    .unwrap()
    .id
}

fn ingest_domain_bundle(
    node: &mut HiveNode,
    di: usize,
    d: &DomainSpec,
    now: i64,
    queries: &mut Vec<LabeledQuery>,
) {
    let exact_id = ingest_labeled(
        node,
        format!("[{}] {} ({}): {} powering {} in HIVE MIND Cortex.", d.symbol, d.err_code, d.name, d.concept_a, d.concept_b),
        MemoryKind::Semantic,
        MemoryTier::Long,
        vec![d.name.into(), "core-spec".into()],
        8,
    );
    if let Some(a) = node.engrams.get_mut(&exact_id) { a.q_value = 0.85; }

    let anchor_id = ingest_labeled(node, format!("Incident report ({}): {}", d.name, d.bridge_anchor), MemoryKind::Episodic, MemoryTier::Medium, vec![d.name.into(), "incident".into()], 6);
    let hop1_id = ingest_labeled(node, format!("Root cause trace ({}): {}", d.name, d.bridge_hop1), MemoryKind::Insight, MemoryTier::Medium, vec![d.name.into(), "trace".into()], 7);
    let target_id = ingest_labeled(node, format!("Actionable resolution: {}", d.bridge_target), MemoryKind::Procedural, MemoryTier::Perm, vec![d.name.into(), "resolution".into()], 10);
    if let Some(a) = node.engrams.get_mut(&target_id) { a.q_value = 0.94; }
    node.link_engrams(&anchor_id, &hop1_id, EdgeType::Causes, 0.95).unwrap();
    node.link_engrams(&hop1_id, &target_id, EdgeType::Refines, 0.95).unwrap();
    node.stigmergy.deposit_edge(&anchor_id, &hop1_id, 1.8);
    node.stigmergy.deposit_edge(&hop1_id, &target_id, 2.0);

    let stale_id = ingest_labeled(node, d.stale_claim.into(), MemoryKind::Fact, MemoryTier::Short, vec![d.name.into(), "draft".into()], 3);
    if let Some(a) = node.engrams.get_mut(&stale_id) {
        a.created_at = now - 60 * 86_400;
        a.last_activated_at = now - 55 * 86_400;
        a.q_value = 0.30;
    }
    let fresh_id = ingest_labeled(node, d.fresh_claim.into(), MemoryKind::Fact, MemoryTier::Long, vec![d.name.into(), "verified".into()], 9);
    if let Some(a) = node.engrams.get_mut(&fresh_id) {
        a.created_at = now - 120;
        a.last_activated_at = now - 30;
        a.q_value = 0.92;
    }

    let old_id = ingest_labeled(node, d.superseded_claim.into(), MemoryKind::Fact, MemoryTier::Medium, vec![d.name.into(), "legacy".into()], 4);
    let active_id = ingest_labeled(node, d.active_claim.into(), MemoryKind::Fact, MemoryTier::Perm, vec![d.name.into(), "authoritative".into()], 10);
    if let Some(a) = node.engrams.get_mut(&old_id) { a.superseded_by = Some(active_id.clone()); a.q_value = 0.20; }
    node.link_engrams(&old_id, &active_id, EdgeType::Contradicts, 0.9).unwrap();
    if let Some(a) = node.engrams.get_mut(&active_id) { a.q_value = 0.95; }

    queries.push(LabeledQuery { _id: format!("q_{di:02}_exact"), category: "exact_lexical".into(), text: format!("{} {}", d.symbol, d.err_code), expected_ids: vec![exact_id.clone()] });
    queries.push(LabeledQuery { _id: format!("q_{di:02}_para"), category: "semantic_paraphrase".into(), text: d.paraphrase_q.into(), expected_ids: vec![exact_id] });
    queries.push(LabeledQuery { _id: format!("q_{di:02}_multihop"), category: "multihop_wikilink".into(), text: d.bridge_anchor.into(), expected_ids: vec![target_id] });
    queries.push(LabeledQuery { _id: format!("q_{di:02}_fresh"), category: "temporal_freshness".into(), text: format!("{} verified production config rule", d.name), expected_ids: vec![fresh_id] });
    queries.push(LabeledQuery { _id: format!("q_{di:02}_contra"), category: "contradiction_superseded".into(), text: format!("{} authoritative rule policy", d.name), expected_ids: vec![active_id] });
}

fn ingest_distractors(node: &mut HiveNode, now: i64) {
    let mut rng = ChaCha8Rng::seed_from_u64(0x434F_5254_4558_2026);
    for i in 0..1100 {
        let t1 = FILLER_TOPICS[i % FILLER_TOPICS.len()];
        let t2 = FILLER_TOPICS[(i * 7 + 3) % FILLER_TOPICS.len()];
        let dom = DOMAINS[i % DOMAINS.len()].name;
        let rev: u32 = rng.gen_range(100..9999);
        let age_days: i64 = rng.gen_range(1..120);
        let id = ingest_labeled(
            node,
            format!("Operational log #{i} (rev-{rev}) in {dom}: reviewed {t1} alongside {t2} with status nominal."),
            MemoryKind::Episodic,
            if i % 5 == 0 { MemoryTier::Medium } else { MemoryTier::Short },
            vec![dom.into(), format!("batch-{}", i % 20)],
            4,
        );
        if let Some(a) = node.engrams.get_mut(&id) {
            a.created_at = now - age_days * 86_400;
            a.last_activated_at = now - age_days * 86_400;
            a.q_value = 0.45 + (i % 10) as f32 * 0.02;
        }
    }
}

fn prewarm_corpus_embeddings(embedder: &dyn Embedder) {
    let mut texts: Vec<String> = Vec::with_capacity(1300);
    for d in DOMAINS {
        texts.push(format!("[{}] {} ({}): {} powering {} in HIVE MIND Cortex.", d.symbol, d.err_code, d.name, d.concept_a, d.concept_b));
        texts.push(format!("Incident report ({}): {}", d.name, d.bridge_anchor));
        texts.push(format!("Root cause trace ({}): {}", d.name, d.bridge_hop1));
        texts.push(format!("Actionable resolution: {}", d.bridge_target));
        texts.push(d.stale_claim.into());
        texts.push(d.fresh_claim.into());
        texts.push(d.superseded_claim.into());
        texts.push(d.active_claim.into());
        texts.push(format!("{} {}", d.symbol, d.err_code));
        texts.push(d.paraphrase_q.into());
        texts.push(d.bridge_anchor.into());
        texts.push(format!("{} verified production config rule", d.name));
        texts.push(format!("{} authoritative rule policy", d.name));
    }
    let mut rng = ChaCha8Rng::seed_from_u64(0x434F_5254_4558_2026);
    for i in 0..1100 {
        let t1 = FILLER_TOPICS[i % FILLER_TOPICS.len()];
        let t2 = FILLER_TOPICS[(i * 7 + 3) % FILLER_TOPICS.len()];
        let dom = DOMAINS[i % DOMAINS.len()].name;
        let rev: u32 = rng.gen_range(100..9999);
        let _age_days: i64 = rng.gen_range(1..120);
        texts.push(format!("Operational log #{i} (rev-{rev}) in {dom}: reviewed {t1} alongside {t2} with status nominal."));
    }
    for chunk in texts.chunks(64) {
        let refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
        let _ = embedder.embed_batch(&refs);
    }
    for d in DOMAINS {
        let _ = embedder.embed_query(&format!("{} {}", d.symbol, d.err_code));
        let _ = embedder.embed_query(d.paraphrase_q);
        let _ = embedder.embed_query(d.bridge_anchor);
        let _ = embedder.embed_query(&format!("{} verified production config rule", d.name));
        let _ = embedder.embed_query(&format!("{} authoritative rule policy", d.name));
    }
}

pub fn build_corpus_and_queries(embedder: Arc<dyn Embedder>) -> (HiveNode, Vec<LabeledQuery>) {
    prewarm_corpus_embeddings(embedder.as_ref());
    let mut node = HiveNode::with_embedder("cortex-head-to-head", embedder);
    let now = now_unix_secs();
    let mut queries = Vec::with_capacity(DOMAINS.len() * 5);
    for (di, d) in DOMAINS.iter().enumerate() {
        ingest_domain_bundle(&mut node, di, d, now, &mut queries);
    }
    ingest_distractors(&mut node, now);
    (node, queries)
}
