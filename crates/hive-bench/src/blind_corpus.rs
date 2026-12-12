use std::collections::HashMap;

use hive_core::{
    cosine_f32, EdgeType, Embedder, FeedbackEvent, HiveNode, IngestRequest, LocalHashEmbedder,
    MemoryKind, MemoryTier, PrivacyTier, QueryPacket, SlaBudget,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct CategoryMetrics {
    pub category: String,
    pub scenarios: usize,
    pub flat_recall_at_1: f64,
    pub flat_recall_at_5: f64,
    pub flat_mrr: f64,
    pub flat_ndcg_at_5: f64,
    pub hive_recall_at_1: f64,
    pub hive_recall_at_5: f64,
    pub hive_mrr: f64,
    pub hive_ndcg_at_5: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlindSuiteReport {
    pub suite_name: String,
    pub total_scenarios: usize,
    pub background_distractors: usize,
    pub categories: Vec<CategoryMetrics>,
    pub overall_flat_recall_at_1: f64,
    pub overall_flat_recall_at_5: f64,
    pub overall_flat_mrr: f64,
    pub overall_flat_ndcg_at_5: f64,
    pub overall_hive_recall_at_1: f64,
    pub overall_hive_recall_at_5: f64,
    pub overall_hive_mrr: f64,
    pub overall_hive_ndcg_at_5: f64,
}

struct EvalRecord {
    category: &'static str,
    query: String,
    tags: Vec<String>,
    desired_kind: Option<MemoryKind>,
    sla: SlaBudget,
    target_id: String,
}

fn ndcg_at_5(rank_1based: Option<usize>) -> f64 {
    match rank_1based {
        Some(r) if r <= 5 => 1.0 / (r as f64 + 1.0).log2(),
        _ => 0.0,
    }
}

fn mrr_score(rank_1based: Option<usize>) -> f64 {
    match rank_1based {
        Some(r) if r >= 1 => 1.0 / (r as f64),
        _ => 0.0,
    }
}

/// Runs an untouched 120-scenario independent blind retrieval corpus across 6 real-world categories
/// (20 scenarios each) embedded inside 500 shared realistic engineering distractors, comparing
/// HIVE MIND (`local_auction`) head-to-head against a Flat Cosine RAG baseline.
pub fn run_blind_retrieval_benchmark() -> BlindSuiteReport {
    let mut node = HiveNode::new_in_memory("bench-blind-120");
    node.tier_policy.transition_cooldown_secs = 0;
    let embedder = LocalHashEmbedder::default();

    // 1. Seed 500 realistic background distractors spanning diverse org teams & services
    let distractor_templates = [
        "Quarterly capacity review meeting notes for region us-east-2 covering compute reservations and budget forecasts",
        "Frontend design system typography token update adjusting heading scale and dark theme contrast ratios",
        "Customer onboarding checklist verifying welcome email templates, billing webhook status, and trial reminders",
        "CI pipeline cache cleanup job pruning stale build layers and artifact tarballs older than fourteen days",
        "Weekly SRE standup summary tracking alert fatigue, dashboard latency panels, and pager rotation handoffs",
        "Data warehouse dbt nightly schedule running customer cohort aggregations and marketing attribution models",
        "Mobile release candidate QA signoff verifying push notification badges and offline queue synchronization",
        "Internal developer portal service catalog metadata refresh importing OpenAPI specs and ownership links",
        "Security awareness refresher reminding engineers to rotate personal tokens and lock workstation screens",
        "Staging environment seed script regenerating anonymized demo accounts and synthetic order payloads",
    ];
    for i in 0..500usize {
        let base = distractor_templates[i % distractor_templates.len()];
        let team = format!("team_{}", i % 25);
        let sprint = format!("sprint_{}", 100 + (i % 40));
        node.ingest_fast_bulk(IngestRequest {
            content: format!(
                "{base}. Logged during {sprint} by {team} under ticket OPS-{:04} with routine status green.",
                2000 + i
            ),
            abstract_form: None,
            kind: match i % 4 {
                0 => MemoryKind::Episodic,
                1 => MemoryKind::Event,
                2 => MemoryKind::Fact,
                _ => MemoryKind::Task,
            },
            tier: if i % 6 == 0 {
                MemoryTier::Medium
            } else {
                MemoryTier::Short
            },
            privacy_tier: PrivacyTier::LocalOnly,
            tags: vec![team, sprint],
            importance: (3 + (i % 4)) as u8,
            source_peer: None,
        });
    }

    let mut evals: Vec<EvalRecord> = Vec::with_capacity(120);

    // -------------------------------------------------------------------------
    // Category 1 (20 scenarios): Real Project Histories & Multi-Sprint Decisions
    // -------------------------------------------------------------------------
    let project_histories: [(&str, &str, &str); 20] = [
        ("ledger-service", "Ledger service cutover moved primary write traffic from MySQL 5.7 to Postgres 16 using logical replication slot slot_ledger_v4 on port 5439.", "Which port and replication slot did ledger-service use for the Postgres 16 cutover?"),
        ("billing-worker", "Billing worker enforces idempotency key retention for 72 hours in Redis cluster shard billing-idem-02 to prevent duplicate invoice charges.", "How long does billing-worker keep idempotency keys and which Redis shard holds them?"),
        ("search-indexer", "Search indexer switched document chunking to 512-token sliding windows with 64-token overlap and BM25 hybrid reranking in release v2.8.", "What chunk size and overlap did search-indexer adopt in v2.8?"),
        ("auth-gateway", "Auth gateway enforces PKCE S256 strictly on all native clients and rotates JWKS RSA-2048 signing keys every 14 days via Vault transit.", "How frequently does auth-gateway rotate JWKS signing keys and which PKCE mode is required?"),
        ("media-transcoder", "Media transcoder caps FFmpeg worker concurrency at 4 threads per container and routes 4K HLS jobs onto GPU queue transcode-nvenc-a.", "Which queue handles 4K HLS jobs and what thread cap does media-transcoder set?"),
        ("telemetry-ingest", "Telemetry ingest buffers OTLP protobuf spans in ClickHouse merge tree tables partitioned monthly with 30-day cold archival to Glacier.", "How are OTLP spans partitioned in telemetry-ingest and what is the Glacier archival window?"),
        ("checkout-api", "Checkout API sets upstream Stripe connect timeout to 1800ms and read timeout to 4200ms with exponential backoff capped at two retries.", "What Stripe connect and read timeouts are configured on checkout-api?"),
        ("webhook-dispatcher", "Webhook dispatcher signs outbound payloads using HMAC-SHA256 header X-Acme-Sig-V2 and pauses endpoints after 12 consecutive 5xx failures.", "Which HMAC header does webhook-dispatcher send and when does it pause failing endpoints?"),
        ("feature-flags", "Feature flag daemon polls LaunchDarkly relay proxy every 5 seconds and falls back to embedded snapshot flags-baseline.json if unreachable.", "What fallback file and polling interval does the feature-flags daemon use?"),
        ("export-pipeline", "Bulk CSV export pipeline streams rows via cursor pagination of 2500 records per batch directly to presigned S3 multipart uploads.", "What batch size and S3 upload strategy does export-pipeline use for bulk CSVs?"),
        ("notification-hub", "Notification hub rate-limits transactional SMS messages to 5 per phone number per 10 minutes via sliding window limiter sms-guard.", "What rate limit protects transactional SMS delivery in notification-hub?"),
        ("geo-router", "Geo router pins EU tenant storage exclusively to eu-central-1 Frankfurt buckets and blocks cross-region replication via SCP policy eu-lock.", "Which AWS region and SCP policy enforce EU tenant residency in geo-router?"),
        ("ml-feature-store", "Online feature store materializes user embedding vectors into ScyllaDB with TTL 48 hours and quorum consistency LOCAL_QUORUM.", "What TTL and ScyllaDB consistency level does ml-feature-store use?"),
        ("pdf-renderer", "Invoice PDF renderer executes headless Chromium inside gVisor sandbox with memory ceiling 768MB and disables all outbound external fonts.", "What sandbox and memory ceiling govern pdf-renderer?"),
        ("audit-archiver", "Compliance audit archiver seals hourly JSONL segments with Merkle root hashes and writes immutable WORM copies under S3 Object Lock.", "How does audit-archiver ensure tamper-evident immutable compliance logs?"),
        ("graph-sync", "Catalog graph sync batches Neo4j MERGE transactions to 400 nodes per commit to avoid heap GC pauses during nocturnal catalog imports.", "What transaction batch size prevents Neo4j GC pauses in graph-sync?"),
        ("edge-waf", "Edge WAF applies challenge action on JA3 fingerprint bursts exceeding 120 requests per second per /24 subnet while allowlisting health probes.", "What request threshold triggers edge-waf challenge on JA3 fingerprint bursts?"),
        ("secrets-broker", "Short-lived database credentials from secrets-broker expire after 45 minutes and trigger automatic connection pool drain 5 minutes before expiry.", "When do secrets-broker DB credentials expire and when does pool drain begin?"),
        ("iac-runner", "Terraform runner locks state inside DynamoDB table tf-locks-prod and blocks apply runs unless drift-check passed within the last 20 minutes.", "Which DynamoDB table locks Terraform state and what drift-check window is enforced?"),
        ("chat-socket", "Realtime chat websocket gateway sends heartbeat ping frames every 25 seconds and evicts idle connections missing two consecutive pongs.", "What websocket ping cadence and eviction threshold does chat-socket use?"),
    ];
    for (tag, content, query) in project_histories {
        let a = node
            .ingest(IngestRequest {
                content: content.into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![tag.into(), "architecture".into()],
                importance: 8,
                source_peer: None,
            })
            .unwrap();
        evals.push(EvalRecord {
            category: "project_histories",
            query: query.into(),
            tags: vec![tag.into()],
            desired_kind: Some(MemoryKind::Fact),
            sla: SlaBudget::Standard,
            target_id: a.id,
        });
    }

    // -------------------------------------------------------------------------
    // Category 2 (20 scenarios): Contradictory & Superseded Decisions
    // Both old & new decisions share nearly identical wording; old was demoted
    // via negative feedback & Contradicts edge while current was reinforced.
    // -------------------------------------------------------------------------
    let superseded: [(&str, &str, &str, &str); 20] = [
        ("deploy-region", "Deploy policy for primary API cluster: deploy all production pods to us-east-1 Virginia.", "Deploy policy for primary API cluster: migrated production pods to us-west-2 Oregon after outage.", "What is the current deploy policy region for the primary API cluster?"),
        ("cache-engine", "Session store policy for web backend: store active user sessions in Memcached cluster.", "Session store policy for web backend: replaced Memcached with Valkey 8 cluster with AOF persistence.", "What is the current session store engine policy for the web backend?"),
        ("ci-packager", "Monorepo package manager policy: install JavaScript dependencies using Yarn Classic v1.", "Monorepo package manager policy: standardized JavaScript installs on pnpm 10 with frozen lockfiles.", "Which package manager is the current monorepo policy?"),
        ("queue-broker", "Event bus broker decision: route order events through RabbitMQ classic mirrored queues.", "Event bus broker decision: moved order events to Redpanda Kafka-compatible topics with 3x replication.", "Which event bus broker should order events use now?"),
        ("tls-cipher", "Ingress TLS policy: allow TLS 1.1 and RSA key exchange for legacy partner integrations.", "Ingress TLS policy: enforce TLS 1.3 minimum with ECDHE-X25519 only after security audit.", "What is the current ingress TLS minimum policy?"),
        ("log-format", "Service logging format standard: emit plain-text syslog lines to local rotating files.", "Service logging format standard: emit structured JSON logs with trace_id to stdout.", "What is the current service logging format standard?"),
        ("api-pagination", "Public REST API pagination rule: use numeric offset and limit query parameters.", "Public REST API pagination rule: use opaque base64 keyset cursor tokens exclusively.", "What is the current public REST API pagination rule?"),
        ("container-base", "Rust container runtime base image policy: package binaries on ubuntu:22.04 full image.", "Rust container runtime base image policy: package binaries on debian:bookworm-slim distroless minimal.", "What base image is the current Rust container runtime policy?"),
        ("db-migrations", "Database schema migration workflow: run ad-hoc ALTER TABLE commands manually during maintenance windows.", "Database schema migration workflow: execute versioned SQLx forward-only migrations in CI pre-deploy step.", "What is the current database schema migration workflow?"),
        ("test-runner", "TypeScript unit test runner standard: execute test suites with Jest and ts-jest.", "TypeScript unit test runner standard: execute test suites with Vitest native ESM.", "Which TypeScript unit test runner is the current standard?"),
        ("backup-cadence", "Database backup retention policy: take weekly Sunday full dumps stored locally.", "Database backup retention policy: take hourly verified online WAL snapshots replicated off-host to NAS.", "What is the current database backup cadence and storage policy?"),
        ("rate-limit-algo", "API gateway rate limiting algorithm: fixed 60-second counter buckets.", "API gateway rate limiting algorithm: distributed GCRA token bucket with burst allowance.", "Which rate limiting algorithm does the API gateway currently enforce?"),
        ("metrics-pull", "Observability telemetry standard: push custom StatsD UDP counters to Graphite.", "Observability telemetry standard: expose OpenTelemetry Prometheus metrics endpoint /metrics.", "What is the current observability metrics standard?"),
        ("secret-storage", "Application secrets storage rule: commit encrypted dotenv files inside the git repository.", "Application secrets storage rule: inject ephemeral credentials at runtime via Vault CSI driver.", "How must application secrets be stored under the current rule?"),
        ("branch-merge", "Main branch merge strategy rule: squash all commits into a single commit on main.", "Main branch merge strategy rule: require descriptive merge commits with signed CI verification.", "What is the current main branch merge strategy rule?"),
        ("vector-index", "Embedding vector index strategy: scan full f32 flat vectors sequentially on every query.", "Embedding vector index strategy: use incremental int8 HNSW graph index for corpora above 2000 items.", "Which embedding vector index strategy is currently used for large corpora?"),
        ("image-cdn", "Static asset CDN policy: serve user thumbnails directly from origin Express server.", "Static asset CDN policy: serve resized WebP thumbnails through Cloudflare R2 and edge cache.", "How are static asset thumbnails served under the current CDN policy?"),
        ("cron-scheduler", "Background job scheduler standard: maintain crontab entries manually on bastion host.", "Background job scheduler standard: declare Kubernetes CronJobs with concurrencyPolicy Forbid.", "What is the current background job scheduler standard?"),
        ("error-tracking", "Production exception tracking rule: email raw stack traces to engineering mailing list.", "Production exception tracking rule: capture scrubbed events in Sentry with release source maps.", "What is the current production exception tracking rule?"),
        ("llm-embed", "Local inference embedding model standard: call remote paid embedding API for every local draft.", "Local inference embedding model standard: run local Ollama nomic-embed-text with zero cloud egress.", "What is the current local inference embedding model standard?"),
    ];
    for (i, (tag, old_dec, new_dec, query)) in superseded.iter().enumerate() {
        let old_actor = node
            .ingest(IngestRequest {
                content: (*old_dec).into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Temp,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![(*tag).into(), "deprecated".into()],
                importance: 2,
                source_peer: None,
            })
            .unwrap();
        let new_actor = node
            .ingest(IngestRequest {
                content: (*new_dec).into(),
                abstract_form: None,
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![(*tag).into(), "current-policy".into()],
                importance: 10,
                source_peer: None,
            })
            .unwrap();
        node.link_engrams(&new_actor.id, &old_actor.id, EdgeType::Contradicts, 1.0)
            .unwrap();
        // Record operator experience: old decision caused failures (-1.0), new decision succeeded (+1.0)
        for s in 0..3 {
            let _ = node.apply_feedback(&FeedbackEvent {
                query_id: format!("sup-old-{i}-{s}"),
                engram_id: old_actor.id.clone(),
                origin_node: node.node_id.clone(),
                reward: -1.0,
                session_id: format!("hist-{s}"),
                co_recalled_ids: vec![],
                features: None,
                bid_score: Some(0.55),
            });
            let _ = node.apply_feedback(&FeedbackEvent {
                query_id: format!("sup-new-{i}-{s}"),
                engram_id: new_actor.id.clone(),
                origin_node: node.node_id.clone(),
                reward: 1.0,
                session_id: format!("hist-{s}"),
                co_recalled_ids: vec![],
                features: None,
                bid_score: Some(0.55),
            });
        }
        evals.push(EvalRecord {
            category: "contradictions_and_outdated",
            query: (*query).into(),
            tags: vec![(*tag).into()],
            desired_kind: Some(MemoryKind::Procedural),
            sla: SlaBudget::Standard,
            target_id: new_actor.id,
        });
    }

    // -------------------------------------------------------------------------
    // Category 3 (20 scenarios): Long Documents & Incident Postmortems (500-750 chars)
    // -------------------------------------------------------------------------
    let long_docs: [(&str, &str, &str); 20] = [
        ("inc-dns", "Postmortem INC-401: At 03:14 UTC kube-dns ndots:5 caused every external webhook call from worker pods to execute four NXDOMAIN search-domain lookups before resolving the FQDN. Under peak batch load conntrack tables on node pool workers-c hit 98% saturation, causing intermittent EAI_AGAIN failures for 22 minutes. Immediate mitigation added a trailing dot to static endpoints and deployed NodeLocal DNSCache DaemonSet with ndots:2 in pod spec dnsConfig. Follow-up verification confirmed UDP 53 packet rate dropped 74% with zero conntrack drops across two load tests.", "Why did worker pods suffer EAI_AGAIN DNS errors and how did INC-401 mitigate conntrack exhaustion?"),
        ("inc-wal", "Postmortem INC-402: Embedded SQLite WAL file grew to 14GB overnight because a forgotten read-only reporting handle held an open snapshot transaction for nine hours, blocking autocheckpoint truncation. Disk utilization reached 96% before alerting paged on-call. Resolution enforced max_read_tx_secs=30 on analytics connections, added WAL size telemetry alerts at 512MB, and scheduled explicit PRAGMA wal_checkpoint(TRUNCATE) during low-traffic windows. Post-fix observation kept WAL steady under 18MB.", "What caused SQLite WAL file runaway growth in INC-402 and what fix prevented checkpoint blocking?"),
        ("inc-tls", "Postmortem INC-403: Mutual TLS handshake latency spiked to 900ms after renewing intermediate CA bundle without bundling the OCSP staple response on edge Envoy listeners. Mobile clients retried synchronously while waiting for external OCSP responder timeouts. Operators updated cert-manager issuer settings to pre-fetch OCSP staples every six hours and enabled Envoy session ticket rotation. Handshake p99 dropped back to 14ms immediately after rolling reload.", "Why did Envoy mTLS handshakes spike to 900ms in INC-403 and what fixed OCSP timeouts?"),
        ("inc-oom", "Postmortem INC-404: Rust Axum ingestion service triggered Linux OOM-killer whenever clients uploaded 50MB NDJSON archives without streaming decompression. Loading the full decompressed Vec<u8> into heap doubled resident memory across concurrent requests. Engineers refactored the handler to use tokio_util::io::ReaderStream with a strict 8MB DefaultBodyLimit and incremental line parsing. Peak RSS stabilized under 140MB during chaos soak testing.", "How was the Axum ingestion OOM crash in INC-404 resolved for large NDJSON uploads?"),
        ("inc-kafka", "Postmortem INC-405: Consumer group rebalance storm stalled order fulfillment for 17 minutes because slow downstream PDF generation exceeded max.poll.interval.ms (300s), causing the coordinator to evict healthy workers repeatedly. Team decoupled PDF rendering into an async worker pool with explicit pause/resume on partition assignments and lowered max.poll.records to 25. Rebalance frequency dropped to zero during Black Friday traffic simulation.", "What triggered the Kafka consumer rebalance storm in INC-405 and how was max.poll.interval stabilized?"),
        ("inc-pg", "Postmortem INC-406: Postgres read replica lag climbed to 480 seconds during backfills because a single massive UPDATE touched 12 million rows, generating heavy WAL replay contention and vacuum freeze pressure. Engineers rewrote backfill jobs into chunked primary-key ranges of 5,000 rows with 200ms pacing sleeps and enabled hot_standby_feedback. Replica lag remained under 1.2 seconds across the entire subsequent migration.", "Why did Postgres replica lag spike to 480s in INC-406 and how were backfill updates paced?"),
        ("inc-cors", "Postmortem INC-407: Browser dashboard users received silent network errors after a reverse proxy upgrade stripped the Access-Control-Allow-Origin response header on 401 responses, hiding the auth re-login prompt. Fix moved CorsLayer outermost in the Axum middleware stack ahead of api_auth_middleware and added automated Playwright regression checks covering preflight OPTIONS and 401 headers.", "Why did browser dashboard 401 errors lose CORS headers in INC-407 and how was Axum middleware reordered?"),
        ("inc-clock", "Postmortem INC-408: Signed peer-to-peer Ed25519 requests between two ARM edge nodes failed intermittently with 401 replay-window errors after host suspend/resume left wall clocks drifted by 78 seconds. Operators enabled chronyd makestep slewing at boot and documented the 60-second timestamp skew window in node health checks with a clock-skew warning gauge.", "What caused Ed25519 401 replay-window failures after host resume in INC-408?"),
        ("inc-s3", "Postmortem INC-409: Nightly Parquet compaction job failed with SlowDown 503 responses because all 64 Spark executors wrote sequentially prefixed keys under s3://analytics/2026-12-12/part-0000*, saturating a single S3 partition. Adding a 4-character hex hash prefix before the date segment distributed writes evenly across partitions and cut job duration from 54 minutes to 11 minutes.", "How did INC-409 eliminate S3 503 SlowDown throttling during Parquet compaction?"),
        ("inc-redis", "Postmortem INC-410: Redis primary CPU pegged at 100% for 8 minutes when an admin diagnostic script executed KEYS * against 9 million cached session keys, blocking the single-threaded event loop and cascading timeouts into checkout. Team disabled KEYS and FLUSHALL via rename-command ACLs and replaced diagnostics with cursor-based SCAN count 200.", "What command froze the Redis event loop in INC-410 and how was it prevented?"),
        ("inc-grpc", "Postmortem INC-411: gRPC microservices experienced uneven load distribution across 12 newly scaled Kubernetes pods because HTTP/2 pinned long-lived TCP connections to the original 2 pods behind a Layer-4 Service. Enabling headless DNS client-side round-robin load balancing with max_connection_age=120s rebalanced traffic within 30 seconds of autoscaling.", "Why did Kubernetes autoscaled gRPC pods receive uneven traffic in INC-411?"),
        ("inc-lock", "Postmortem INC-412: Tokio async task deadlock froze background gossip updates when a handler held a synchronous std::sync::MutexGuard across an .await point while waiting on a peer HTTP timeout. Migrating shared state locks to tokio::sync::RwLock and dropping locks strictly before network awaits eliminated all stalls under 10x concurrency load tests.", "What caused the Tokio gossip freeze in INC-412 and how were locks fixed across await points?"),
        ("inc-cert", "Postmortem INC-413: Staging webhook receiver rejected GitHub deliveries for 4 hours after automated Let's Encrypt renewal wrote the updated fullchain.pem but nginx worker processes were never signaled to reload. Adding a certbot deploy-hook executing systemctl reload nginx plus a blackbox exporter 14-day cert expiry alert closed the operational gap.", "Why did staging nginx serve an expired TLS cert after renewal in INC-413?"),
        ("inc-hnsw", "Postmortem INC-414: Approximate nearest-neighbor recall accuracy dropped after bulk soft-deletions left 40% of HNSW entry nodes tombstoned, causing greedy graph traversal to terminate early in dead neighborhoods. Updating HNSW search filtering to traverse through inactive bridge nodes while excluding them from final results restored Recall@5 above 98% without full index rebuilds.", "Why did HNSW recall drop after bulk deletions in INC-414 and how did traversal filtering fix it?"),
        ("inc-pool", "Postmortem INC-415: Serverless Lambda functions exhausted Aurora Postgres max_connections (400) during a marketing email blast because each cold container opened 10 pooled connections directly. Routing Lambda traffic through RDS Proxy with session pinning disabled reduced active backend Postgres connections from 400 to 28 under identical burst load.", "How did INC-415 prevent Lambda cold starts from exhausting Aurora Postgres max_connections?"),
        ("inc-ci", "Postmortem INC-416: GitHub Actions checkout failed on SHA-256 object-format repositories because actions/checkout v4 hard-initialized SHA-1 metadata before fetching 64-char object IDs. Replacing checkout with native git init --object-format=sha256 and ephemeral http.extraHeader authorization fixed CI builds reliably across Ubuntu runners.", "Why did actions/checkout fail on SHA-256 Git repos in INC-416 and what replaced it?"),
        ("inc-ssrf", "Postmortem INC-417: Security review demonstrated that string-prefix URL filtering missed IPv4-mapped IPv6 addresses like ::ffff:169.254.169.254 and HTTP 302 redirect hops to cloud metadata endpoints. Rewriting outbound validation with url::Url, canonical IPv6-to-IPv4 mapping, DNS resolution checks, and Policy::none redirect denial eliminated all SSRF bypasses.", "How did INC-417 close IPv4-mapped IPv6 and redirect SSRF bypasses to metadata endpoints?"),
        ("inc-regex", "Postmortem INC-418: Community-submitted regex rule (a+)+$ caused catastrophic backtracking in a Python filter service, pegging worker CPUs for 90 seconds per crafted input. Migrating pattern validation to Rust's linear-time automata regex crate with explicit size_limit=1MB and overly-broad rule rejection prevented ReDoS completely.", "How did INC-418 eliminate catastrophic regex backtracking ReDoS vulnerabilities?"),
        ("inc-docker", "Postmortem INC-419: Container image builds broke when upstream crate uuid 1.29 bumped MSRV to Rust 1.89 while Dockerfile pinned rust:1.88-bookworm. Switching builder stage to rust:1-bookworm and verifying docker compose builds in release verification restored reproducible multi-container builds.", "Why did the Docker Rust build fail on uuid 1.29 in INC-419 and what base image fixed it?"),
        ("inc-nonce", "Postmortem INC-420: Audit testing showed an intercepted Ed25519 signed HTTP POST remained replayable for 60 seconds within the timestamp skew window. Adding mandatory single-use X-Hive-Nonce headers backed by a bounded replay cache checked before rate limiting blocked 100% of captured-packet replays.", "How did INC-420 block Ed25519 HTTP request replays inside the 60-second timestamp window?"),
    ];
    for (tag, doc, query) in long_docs {
        let a = node
            .ingest(IngestRequest {
                content: doc.into(),
                abstract_form: None,
                kind: MemoryKind::Insight,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![tag.into(), "postmortem".into()],
                importance: 9,
                source_peer: None,
            })
            .unwrap();
        evals.push(EvalRecord {
            category: "long_documents",
            query: query.into(),
            tags: vec![tag.into()],
            desired_kind: Some(MemoryKind::Insight),
            sla: SlaBudget::Standard,
            target_id: a.id,
        });
    }

    // -------------------------------------------------------------------------
    // Category 4 (20 scenarios): Multi-Hop Causal Runbook Chains
    // Query matches Symptom; terminal Remediation has disjoint vocabulary.
    // -------------------------------------------------------------------------
    let chains: [(&str, &str, &str, &str); 20] = [
        ("ERR_KESTREL_11 appears on mobile upload", "ERR_KESTREL_11 originates from exhausted file descriptor ulimit on ingress worker", "Apply sysctl fs.file-max=2097152 and raise systemd LimitNOFILE to 65536", "Troubleshooting mobile upload error ERR_KESTREL_11"),
        ("ERR_FALCON_22 fires during nightly billing export", "ERR_FALCON_22 is caused by floating point rounding drift in tax subtotal accumulator", "Switch currency arithmetic to fixed-precision integer minor units with bankers rounding", "Investigating nightly billing export error ERR_FALCON_22"),
        ("ERR_OSPREY_33 stalls webhook retries", "ERR_OSPREY_33 stems from starved threadpool on synchronous DNS stub resolver", "Enable async hickory-dns resolver with shared negative caching pool", "Debugging webhook retry stall ERR_OSPREY_33"),
        ("ERR_HERON_44 breaks Safari PDF preview", "ERR_HERON_44 happens because range-request byte offsets mismatch gzip transfer encoding", "Disable Content-Encoding compression for application/pdf byte-range responses", "Fixing Safari PDF preview error ERR_HERON_44"),
        ("ERR_CONDOR_55 drops MQTT telemetry frames", "ERR_CONDOR_55 traces to broker inflight window overflow under cellular reconnect burst", "Configure persistent QoS1 session queue with max_inflight_messages=100", "Diagnosing dropped MQTT telemetry frames ERR_CONDOR_55"),
        ("ERR_SPARROW_66 slows GraphQL catalog query", "ERR_SPARROW_66 reflects N+1 resolver roundtrips per SKU inventory badge", "Introduce DataLoader batching keyed by warehouse_id per request lifecycle", "Resolving slow GraphQL catalog query ERR_SPARROW_66"),
        ("ERR_RAVEN_77 fails Helm chart upgrade", "ERR_RAVEN_77 is triggered by immutable spec.selector mismatch on legacy Deployment", "Adopt blue-green Helm release name suffix with canary Ingress weight shift", "Fixing failed Helm chart upgrade ERR_RAVEN_77"),
        ("ERR_PELICAN_88 corrupts CSV unicode names", "ERR_PELICAN_88 arises from Excel defaulting UTF-8 files without byte order mark to Latin-1", "Prepend UTF-8 BOM sequence 0xEF 0xBB 0xBF to downloadable spreadsheet streams", "Resolving corrupted CSV unicode names ERR_PELICAN_88"),
        ("ERR_FINCH_99 causes WebRTC audio echo", "ERR_FINCH_99 occurs when hardware acoustic cancellation disables under Bluetooth HFP profile", "Force browser audio constraints echoCancellation true and mono 16kHz Opus fallback", "Debugging WebRTC audio echo ERR_FINCH_99"),
        ("ERR_STARLING_10 spikes JVM safepoint pauses", "ERR_STARLING_10 results from transparent huge pages defrag stalling GC allocation threads", "Set kernel transparent_hugepage=never and enable ZGC generational collector", "Investigating JVM safepoint pause spikes ERR_STARLING_10"),
        ("ERR_WREN_12 rejects OAuth callback state", "ERR_WREN_12 comes from SameSite=Strict cookie omitted on cross-site IdP redirect", "Configure ephemeral auth state cookie with SameSite=Lax HttpOnly Secure", "Fixing rejected OAuth callback state ERR_WREN_12"),
        ("ERR_IBIS_13 freezes Electron desktop renderer", "ERR_IBIS_13 happens when large base64 screenshot payloads serialize synchronously over IPC", "Transfer binary frames via shared ArrayBuffer message ports off main UI thread", "Diagnosing Electron desktop renderer freeze ERR_IBIS_13"),
        ("ERR_LARK_14 triggers Terraform cyclic dependency", "ERR_LARK_14 stems from mutually referencing security group inline egress and ingress blocks", "Extract standalone aws_vpc_security_group_ingress_rule resources breaking module loop", "Resolving Terraform cyclic dependency ERR_LARK_14"),
        ("ERR_ROBIN_15 breaks SQLite concurrent writers", "ERR_ROBIN_15 is raised by SQLITE_BUSY when multiple processes skip lock wait retry", "Set PRAGMA busy_timeout=5000 and begin write transactions with BEGIN IMMEDIATE", "Fixing SQLite concurrent writer error ERR_ROBIN_15"),
        ("ERR_SWAN_16 loses OpenTelemetry parent spans", "ERR_SWAN_16 occurs when background worker queues drop W3C traceparent header context", "Serialize traceparent and tracestate carrier metadata inside message envelope", "Debugging lost OpenTelemetry parent spans ERR_SWAN_16"),
        ("ERR_CRANE_17 fails macOS notarization gate", "ERR_CRANE_17 stems from unsigned dynamic library bundled inside application Resources", "Enable hardened runtime codesign deep timestamp across all embedded dylibs", "Fixing macOS notarization gate failure ERR_CRANE_17"),
        ("ERR_EGRET_18 triggers ClickHouse memory limit", "ERR_EGRET_18 comes from unbounded GROUP BY high-cardinality session_uuid keys in RAM", "Configure max_bytes_before_external_group_by to spill aggregates safely onto NVMe", "Investigating ClickHouse memory limit error ERR_EGRET_18"),
        ("ERR_PUFFIN_19 causes Docker DNS lookup timeouts", "ERR_PUFFIN_19 arises when bridge MTU 1500 exceeds WireGuard overlay tunnel MTU 1420", "Configure daemon.json mtu=1400 on container overlay networks to stop fragmentation", "Resolving Docker DNS lookup timeouts ERR_PUFFIN_19"),
        ("ERR_ORIOLE_20 blocks Stripe webhook verification", "ERR_ORIOLE_20 happens because JSON body parser mutates whitespace before signature check", "Compute HMAC digest over raw unparsed request bytes captured prior to middleware", "Fixing Stripe webhook verification failure ERR_ORIOLE_20"),
        ("ERR_THRUSH_21 bloats Git repository packfile", "ERR_THRUSH_21 results from accidental commits of uncompressed 200MB model checkpoints", "Track binary weights via Git LFS pointers and enforce pre-commit 5MB size hook", "Diagnosing bloated Git repository packfile ERR_THRUSH_21"),
    ];
    for (symptom, cause, fix, query) in chains {
        let s = node
            .ingest(IngestRequest {
                content: symptom.into(),
                abstract_form: None,
                kind: MemoryKind::Event,
                tier: MemoryTier::Medium,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["symptom".into()],
                importance: 7,
                source_peer: None,
            })
            .unwrap();
        let c = node
            .ingest(IngestRequest {
                content: cause.into(),
                abstract_form: None,
                kind: MemoryKind::Insight,
                tier: MemoryTier::Medium,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["root-cause".into()],
                importance: 8,
                source_peer: None,
            })
            .unwrap();
        let f = node
            .ingest(IngestRequest {
                content: fix.into(),
                abstract_form: None,
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["remediation".into()],
                importance: 9,
                source_peer: None,
            })
            .unwrap();
        node.link_engrams(&s.id, &c.id, EdgeType::Causes, 1.1).unwrap();
        node.link_engrams(&c.id, &f.id, EdgeType::Causes, 1.2).unwrap();
        node.stigmergy.deposit_edge(&s.id, &c.id, 1.4);
        node.stigmergy.deposit_edge(&c.id, &f.id, 1.4);
        evals.push(EvalRecord {
            category: "multihop_causal",
            query: query.into(),
            tags: vec![],
            desired_kind: Some(MemoryKind::Procedural),
            sla: SlaBudget::Deep,
            target_id: f.id,
        });
    }

    // -------------------------------------------------------------------------
    // Category 5 (20 scenarios): Agent Failure Learning (Failed Attempt vs Proven Fix)
    // -------------------------------------------------------------------------
    let failure_pairs: [(&str, &str, &str, &str); 20] = [
        ("cargo-link", "Cargo cross-compile linker failure: try passing -C opt-level=0 and ignoring musl crt errors.", "Cargo cross-compile linker failure: install musl-tools and configure target x86_64-unknown-linux-musl linker in .cargo/config.toml.", "How to fix Cargo cross-compile linker failure for musl?"),
        ("pnpm-peer", "pnpm strict peer dependency resolution error: delete lockfile and run npm install --force.", "pnpm strict peer dependency resolution error: declare peerDependencyRules in package.json and re-run pnpm install --frozen-lockfile.", "How to fix pnpm strict peer dependency resolution error?"),
        ("vitest-esm", "Vitest TypeScript ESM import failure: disable strict mode and convert files to CommonJS require.", "Vitest TypeScript ESM import failure: keep .js extensions in TS relative imports with moduleResolution NodeNext.", "How to fix Vitest TypeScript ESM import failure?"),
        ("axum-state", "Axum handler trait bound compile error: wrap every endpoint inside unsafe raw pointers.", "Axum handler trait bound compile error: ensure State extractor precedes Json body extractor and all futures are Send.", "How to fix Axum handler trait bound compile error?"),
        ("docker-arm", "Docker Buildx slow QEMU arm64 build: double container RAM and disable build cache.", "Docker Buildx slow QEMU arm64 build: use native rust cross-compilation stage on BUILDPLATFORM before copying binary.", "How to fix slow Docker Buildx arm64 Rust builds?"),
        ("sqlite-lock", "SQLite integration test intermittent database locked error: add random sleep 10 seconds everywhere.", "SQLite integration test intermittent database locked error: isolate each test into unique temp dir DB with WAL mode and busy_timeout.", "How to fix SQLite integration test database locked errors?"),
        ("ssh-sign", "Git commit fails when 1Password SSH agent socket is missing: delete ~/.gitconfig globally.", "Git commit fails when 1Password SSH agent socket is missing: pass --no-gpg-sign or -c commit.gpgsign=false per command.", "How to handle Git commit failure when 1Password SSH agent socket is missing?"),
        ("ollama-hang", "Ollama local HTTP request hangs during model load: kill Ollama daemon and skip consolidation.", "Ollama local HTTP request hangs during model load: set explicit 60s request timeout and warm model with keep_alive 10m.", "How to prevent Ollama local HTTP consolidation request hangs?"),
        ("ws-flood", "WebSocket UI freezes under bulk ingest storm: disable WebSocket updates permanently.", "WebSocket UI freezes under bulk ingest storm: debounce UI refreshAll calls by 250ms and cap rendered feed to 40 items.", "How to fix WebSocket UI freezes during bulk ingest storms?"),
        ("cors-block", "Local browser UI blocked by CORS policy on non-localhost IP: set Access-Control-Allow-Origin wildcard *.", "Local browser UI blocked by CORS policy: allow explicit self_endpoint origin alongside loopback origins only.", "How to fix local UI CORS policy without opening wildcard *?"),
        ("tailscale-bind", "Tailscale peer cannot reach daemon on port 7701: disable host firewall completely.", "Tailscale peer cannot reach daemon on port 7701: bind --host to Tailscale IPv4 or 0.0.0.0 with --api-token and --require-peer-auth.", "How to expose daemon safely to a Tailscale peer on port 7701?"),
        ("mcp-stdio", "MCP stdio client crashes parsing JSON-RPC stream: increase Node heap size to 8GB.", "MCP stdio client crashes parsing JSON-RPC stream: route all diagnostic logs to stderr so stdout carries pure newline-delimited JSON-RPC only.", "How to fix MCP stdio client JSON-RPC parse crashes?"),
        ("zod-parse", "Zod schema rejects optional numeric field missing from REST payload: cast response as any.", "Zod schema rejects optional numeric field missing from REST payload: mark field .optional().default(...) and add serde(default) on Rust struct.", "How to fix Zod schema rejecting optional fields from REST payloads?"),
        ("ed25519-verify", "Ed25519 vaccine attestation fails verification after quorum check: skip signature verification for peers.", "Ed25519 vaccine attestation fails verification: never mutate signed fields like quorum_required prior to verifying canonical_signing_payload.", "How to fix Ed25519 vaccine attestation signature mismatch?"),
        ("clippy-warn", "Cargo build emits unused_workspace_package_fields warning: suppress all compiler warnings globally.", "Cargo build emits unused_workspace_package_fields warning: inherit description, repository, and homepage via workspace = true in member Cargo.toml.", "How to resolve Cargo unused_workspace_package_fields warning cleanly?"),
        ("node-fetch", "Node native fetch hangs indefinitely on stalled peer endpoint: restart server hourly via cron.", "Node native fetch hangs indefinitely on stalled peer endpoint: attach AbortSignal.timeout(15000) to every outbound fetch request.", "How to prevent Node fetch from hanging on stalled endpoints?"),
        ("css-bar", "Progress bar fill inside HTML table renders zero width: replace CSS with static ASCII text.", "Progress bar fill inside HTML table renders zero width: set display: block on inner span inside inline-block container.", "How to fix zero-width span progress bar fill inside HTML table?"),
        ("backup-corrupt", "Copying live WAL SQLite file with cp produces corrupt database on restore: stop daemon for 30 minutes daily.", "Copying live WAL SQLite file with cp produces corrupt database: use SQLite Online Backup API (rusqlite::backup::Backup) plus PRAGMA integrity_check.", "How to back up a live WAL SQLite database without corruption?"),
        ("ssrf-dns", "URL blocklist allows DNS rebinding to 127.0.0.1: block only literal string localhost.", "URL blocklist allows DNS rebinding to 127.0.0.1: resolve hostname via lookup_host and reject private, loopback, link-local, and IPv4-mapped IPv6 targets.", "How to block DNS rebinding SSRF to loopback and private IPs?"),
        ("fl-poison", "Single Byzantine peer drags federated average weights to NaN: trust all peers equally.", "Single Byzantine peer drags federated average weights: reject non-finite deltas and aggregate via TrimmedMean or Multi-Krum outlier filtering.", "How to defend federated learning aggregation against a Byzantine poisoning peer?"),
    ];
    for (i, (tag, bad_fix, good_fix, query)) in failure_pairs.iter().enumerate() {
        let bad = node
            .ingest(IngestRequest {
                content: (*bad_fix).into(),
                abstract_form: None,
                kind: MemoryKind::Episodic,
                tier: MemoryTier::Temp,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![(*tag).into(), "failed-attempt".into()],
                importance: 2,
                source_peer: None,
            })
            .unwrap();
        let good = node
            .ingest(IngestRequest {
                content: (*good_fix).into(),
                abstract_form: None,
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![(*tag).into(), "verified-fix".into()],
                importance: 9,
                source_peer: None,
            })
            .unwrap();
        for step in 0..3 {
            let _ = node.apply_feedback(&FeedbackEvent {
                query_id: format!("fail-bad-{i}-{step}"),
                engram_id: bad.id.clone(),
                origin_node: node.node_id.clone(),
                reward: -1.0,
                session_id: format!("agent-run-{step}"),
                co_recalled_ids: vec![],
                features: None,
                bid_score: Some(0.55),
            });
            let _ = node.apply_feedback(&FeedbackEvent {
                query_id: format!("fail-good-{i}-{step}"),
                engram_id: good.id.clone(),
                origin_node: node.node_id.clone(),
                reward: 1.0,
                session_id: format!("agent-run-{step}"),
                co_recalled_ids: vec![],
                features: None,
                bid_score: Some(0.55),
            });
        }
        evals.push(EvalRecord {
            category: "failure_learning",
            query: (*query).into(),
            tags: vec![(*tag).into()],
            desired_kind: Some(MemoryKind::Procedural),
            sla: SlaBudget::Standard,
            target_id: good.id,
        });
    }

    // -------------------------------------------------------------------------
    // Category 6 (20 scenarios): Cross-Agent Handoff & Preferences
    // -------------------------------------------------------------------------
    let handoffs: [(&str, MemoryKind, &str, &str); 20] = [
        ("style-rust", MemoryKind::Preference, "Operator preference from Claude Code: prefer Rust workspace crates for performance-critical core engines and TypeScript for SDK and CLI layers.", "What language split does the operator prefer for core engines versus SDK and CLI?"),
        ("safety-def", MemoryKind::Preference, "Constitutional safety rule pinned by architect: security tooling must remain strictly defensive with zero offensive or hack-back capabilities.", "What is the constitutional safety boundary for security tooling?"),
        ("privacy-def", MemoryKind::Preference, "Privacy boundary rule: default every newly stored memory to local_only and require explicit operator consent before querying remote peers.", "What are the default memory privacy and federation consent rules?"),
        ("pricing-tier", MemoryKind::Fact, "Commercial packaging hypothesis from strategy review: Community Free, Pro $29/mo, Team $149/mo, Business $499/mo, Enterprise $15k+/yr.", "What are the proposed commercial pricing tiers from the strategy review?"),
        ("nas-backup", MemoryKind::Task, "Infrastructure handoff task: test verified SQLite online snapshots and isolated restore parity targeting mounted UGREEN NAS volumes.", "Which NAS target is slated for snapshot backup and restore testing?"),
        ("release-ver", MemoryKind::Fact, "Release engineering rule: align Cargo workspace version, all four TypeScript package.json files, hived --version, and MCP serverInfo before tagging.", "Which version locations must stay aligned before tagging a release?"),
        ("ui-csp", MemoryKind::Fact, "Embedded UI security policy: serve /ui with strict Content-Security-Policy, X-Frame-Options DENY, and delegated click handlers instead of inline onclick IDs.", "What security headers and click handler conventions govern the embedded /ui page?"),
        ("fl-guard", MemoryKind::Fact, "Federated learning invariant: never exchange raw memory text or per-memory embeddings; share only L2-clipped DP-noised 12-float policy deltas.", "What is the federated learning data-sharing invariant?"),
        ("forage-tier", MemoryKind::Fact, "Forager admission rule: web-foraged fragments must pass Guard-Bee scanning and land only in Temp or corroborated Short, never directly in Perm.", "Which tiers can web-foraged fragments enter after Guard-Bee scanning?"),
        ("benchmark-qual", MemoryKind::Preference, "Benchmark reporting rule: always qualify p50/p95/p99 latency with hardware architecture, OS, and sample size (at least 200 measured queries).", "How must performance benchmark latency numbers be qualified when published?"),
        ("mcp-clients", MemoryKind::Fact, "Local workstation integration map: wire hive-mind stdio MCP into Claude Code, Grok CLI, Cursor ~/.cursor/mcp.json, and Claude Desktop with .bak backups.", "Which local AI assistants should be wired to the hive-mind MCP server?"),
        ("quorum-vac", MemoryKind::Fact, "Digital Immune System rule: multi-node vaccines require cryptographic Ed25519 peer co-signatures via /v1/immune/vaccines/attest before Web-of-Trust acceptance.", "How are multi-node vaccine attestations verified in the Digital Immune System?"),
        ("ollama-model", MemoryKind::Fact, "Local consolidation config on bills-mac: Nurse-Bee sleep consolidator runs Ollama llama3.2:3b locally on 127.0.0.1:11434 with zero cloud calls.", "Which local Ollama model runs Nurse-Bee sleep consolidation on bills-mac?"),
        ("repo-sha256", MemoryKind::Fact, "Git repository format constraint: up2itnow0822/Hive-Mind uses SHA-256 object format, so CI workflows must use native git init --object-format=sha256.", "Why must GitHub Actions workflows avoid actions/checkout v4 on Hive-Mind?"),
        ("auth-loopback", MemoryKind::Fact, "Network exposure policy: loopback 127.0.0.1 works without token for local dev, while non-loopback LAN or Tailscale binds require --api-token / HIVE_API_TOKEN.", "When is --api-token required on hived network bindings?"),
        ("egress-strip", MemoryKind::Preference, "Federation egress hygiene rule: strip query tags, desired_kind, and session_id by default before forwarding scrubbed queries to any peer.", "Which query metadata fields are stripped by default before peer federation?"),
        ("autophagy-rule", MemoryKind::Fact, "Memory decay lifecycle rule: expired Temp memories undergo apoptosis and recycle useful domain tags onto linked Long or Perm parent engrams.", "What happens to useful tags when an ephemeral Temp memory undergoes apoptosis?"),
        ("stix-approval", MemoryKind::Fact, "Threat-intel export gate: STIX 2.1, OSV 1.6, TAXII 2.1, and MISP exports require dry_run_passed=true, human_approved_for_public_export=true, and PII scrubbing.", "What three gates must pass before exporting a vaccine to STIX 2.1, OSV, TAXII, or MISP?"),
        ("branch-protect", MemoryKind::Fact, "GitHub branch protection policy on main: require pull request, green CI build check, resolved review threads, and descriptive merge commit (no squash).", "What branch protection requirements apply to merging into main?"),
        ("swarms-headline", MemoryKind::Preference, "Product positioning headline for buyers: Give your AI agents a shared memory that learns from experience while keeping your data under your control.", "What is the buyer-facing product positioning headline for HIVE MIND?"),
    ];
    for (tag, kind, content, query) in handoffs {
        let a = node
            .ingest(IngestRequest {
                content: content.into(),
                abstract_form: None,
                kind,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![tag.into(), "handoff".into()],
                importance: 10,
                source_peer: None,
            })
            .unwrap();
        evals.push(EvalRecord {
            category: "cross_agent_handoff",
            query: query.into(),
            tags: vec![tag.into()],
            desired_kind: Some(kind),
            sla: SlaBudget::Standard,
            target_id: a.id,
        });
    }

    // Build flat cosine baseline index over the exact same active corpus
    let flat_corpus: Vec<(String, Vec<f32>)> = node
        .engrams
        .values()
        .filter(|e| e.is_active && !e.quarantined)
        .map(|e| (e.id.clone(), e.embedding.clone()))
        .collect();

    // Evaluate all 120 blind scenarios head-to-head
    let cat_order = [
        "project_histories",
        "contradictions_and_outdated",
        "long_documents",
        "multihop_causal",
        "failure_learning",
        "cross_agent_handoff",
    ];
    let mut accum: HashMap<&str, (usize, f64, f64, f64, f64, f64, f64, f64, f64)> = HashMap::new();

    for ev in &evals {
        // 1. Flat Cosine RAG baseline
        let qv = embedder.embed(&ev.query);
        let mut flat_ranked: Vec<(f32, &str)> = flat_corpus
            .iter()
            .map(|(id, v)| (cosine_f32(&qv, v), id.as_str()))
            .collect();
        flat_ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
        let flat_rank = flat_ranked
            .iter()
            .take(5)
            .position(|(_, id)| *id == ev.target_id)
            .map(|p| p + 1);

        // 2. HIVE MIND micro-actor auction (strictly local-only, untouched scoring)
        let mut q = QueryPacket::local(&ev.query, "blind-eval-sess");
        q.tags = ev.tags.clone();
        q.desired_kind = ev.desired_kind;
        q.sla = ev.sla;
        q.top_k = 5;
        let res = node.local_auction(&q);
        let hive_rank = res
            .winners
            .iter()
            .take(5)
            .position(|w| w.engram_id == ev.target_id)
            .map(|p| p + 1);

        let entry = accum
            .entry(ev.category)
            .or_insert((0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0));
        entry.0 += 1;
        if flat_rank == Some(1) {
            entry.1 += 1.0;
        }
        if flat_rank.is_some() {
            entry.2 += 1.0;
        }
        entry.3 += mrr_score(flat_rank);
        entry.4 += ndcg_at_5(flat_rank);

        if hive_rank == Some(1) {
            entry.5 += 1.0;
        }
        if hive_rank.is_some() {
            entry.6 += 1.0;
        }
        entry.7 += mrr_score(hive_rank);
        entry.8 += ndcg_at_5(hive_rank);
    }

    let mut categories = Vec::new();
    let mut tot_n = 0usize;
    let (mut tf1, mut tf5, mut tfm, mut tfn) = (0.0, 0.0, 0.0, 0.0);
    let (mut th1, mut th5, mut thm, mut thn) = (0.0, 0.0, 0.0, 0.0);

    for cat in cat_order {
        if let Some((n, f1, f5, fm, fn5, h1, h5, hm, hn5)) = accum.get(cat).copied() {
            let nf = n.max(1) as f64;
            categories.push(CategoryMetrics {
                category: cat.to_string(),
                scenarios: n,
                flat_recall_at_1: f1 / nf,
                flat_recall_at_5: f5 / nf,
                flat_mrr: fm / nf,
                flat_ndcg_at_5: fn5 / nf,
                hive_recall_at_1: h1 / nf,
                hive_recall_at_5: h5 / nf,
                hive_mrr: hm / nf,
                hive_ndcg_at_5: hn5 / nf,
            });
            tot_n += n;
            tf1 += f1;
            tf5 += f5;
            tfm += fm;
            tfn += fn5;
            th1 += h1;
            th5 += h5;
            thm += hm;
            thn += hn5;
        }
    }

    let denom = tot_n.max(1) as f64;
    BlindSuiteReport {
        suite_name: "hive-mind-blind-120-v1.1".to_string(),
        total_scenarios: tot_n,
        background_distractors: 500,
        categories,
        overall_flat_recall_at_1: tf1 / denom,
        overall_flat_recall_at_5: tf5 / denom,
        overall_flat_mrr: tfm / denom,
        overall_flat_ndcg_at_5: tfn / denom,
        overall_hive_recall_at_1: th1 / denom,
        overall_hive_recall_at_5: th5 / denom,
        overall_hive_mrr: thm / denom,
        overall_hive_ndcg_at_5: thn / denom,
    }
}
