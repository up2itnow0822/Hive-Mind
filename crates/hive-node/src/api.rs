use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, Mutex, RwLock};
use tower_http::cors::{AllowOrigin, CorsLayer};

use hive_core::federation::{
    select_routing_peers, synthesize_federated_bids, AggregationStrategy,
    FederatedLearningAggregator, FlRoundResult,
};
use hive_core::{
    build_graph_snapshot, compute_graph_layout, create_verified_backup_from_node,
    decide_inbox_item, discover_serendipity_bridges, dry_run_verify_vaccine, execute_turbo_recall,
    export_json_canvas, generate_obsidian_bases, list_backups, list_inbox_items, now_unix_secs,
    sync_vault, validate_and_import_json_canvas, validate_outbound_url, verify_backup_anchored,
    BackupCreateReport, BackupSummary, BackupVerificationReport, BloodBridge, BloodStatusReport,
    CoarseRoutingManifest, ContradictionResolution, ContradictionSideBySide, ContradictionStatus,
    DefensiveAntibody, EdgeType, EgressAuditEntry, EngramCorrectionRequest, EngramInspectionDetail,
    EngramListPage, EngramQueryFilter, FederationMode, FederationPolicy, FeedbackEvent,
    ForageAdmissionReport, ForageCandidate, GraphLayoutRequest, GraphLayoutResponse,
    GraphSnapshotQuery, GraphSnapshotResponse, HardSwitchRequest, HiveError, HiveEvent, HiveNode,
    InboxDecideRequest, InboxDecideResponse, InboxError, InboxListQuery, InboxListResponse,
    IngestRequest, MemoryMutationAudit, MigrationExportResponse, MigrationFormat,
    MigrationImportRequest, MigrationJobRecord, MispPushRequest, MitosisSplitResult, NodeStatus,
    PolicyUpdatePacket, ProvenanceChainNode, ProvenanceSigner, QueryPacket, QuickFixAction,
    RecallBid, RecallCoalition, ResolveContradictionRequest, RoiPricingAssumptions,
    SerendipityDiscoverRequest, SerendipityQuery, SerendipityResponse, SleepCycleReport,
    SourceRevocationRecord, TaxiiPushRequest, TlpMarking, TrustZone, TurboRecallRequest,
    TurboRecallResponse, UsageTelemetryRecord, VaccineAttestation, VaccineDryRunReport,
    VaccinePackage, VaccineRevocation, VaultBasesQuery, VaultCanvasImportRequest,
    VaultCanvasImportResponse, VaultCanvasQuery, VaultSyncRequest, VaultSyncResponse, FEATURE_DIM,
};

use crate::egress::{EgressError, GovernedHttpClient, OutboundGate};
use crate::enterprise_api::{enterprise_auth_middleware, enterprise_routes, AuthContext};
use crate::ui::visualizer_html;

const MAX_RATE_LIMIT_ENTRIES: usize = 1024;
const MAX_SEEN_NONCES: usize = 4096;
const NONCE_TTL_SECS: i64 = 120;

#[derive(Debug, Clone)]
pub struct ScopedHiveEvent {
    pub tenant_id: Option<String>,
    pub event: HiveEvent,
}

#[derive(Clone)]
pub struct AppState {
    pub node: Arc<RwLock<HiveNode>>,
    pub aggregator: Arc<RwLock<FederatedLearningAggregator>>,
    pub fl_lock: Arc<Mutex<()>>,
    pub tx: broadcast::Sender<ScopedHiveEvent>,
    pub egress: GovernedHttpClient,
    pub self_endpoint: String,
    pub peer_endpoints: Arc<RwLock<HashMap<String, String>>>,
    pub require_peer_auth: bool,
    pub allow_private_net: bool,
    pub allow_private_intel_push: bool,
    pub api_token: Option<String>,
    pub enterprise_auth: bool,
    pub import_dir: Option<PathBuf>,
    pub backup_dir: Option<PathBuf>,
    /// Supervised native Blood accelerator bridge (with deterministic Rust fallback).
    pub blood: Arc<BloodBridge>,
    /// Per-peer fixed-window rate limiter: `peer_id -> (window_start, request_count)`
    pub rate_limits: Arc<RwLock<HashMap<String, (Instant, u32)>>>,
    /// Bounded replay-protection nonce cache: `"{peer_id}:{nonce}" -> seen_unix_secs`
    pub seen_nonces: Arc<RwLock<HashMap<String, i64>>>,
}

impl AppState {
    #[allow(dead_code)]
    pub fn new(node: HiveNode, self_endpoint: String) -> Self {
        Self::new_with_config(node, self_endpoint, false, true, false, None, None)
    }

    pub fn new_with_config(
        node: HiveNode,
        self_endpoint: String,
        require_peer_auth: bool,
        allow_private_net: bool,
        allow_private_intel_push: bool,
        api_token: Option<String>,
        import_dir: Option<PathBuf>,
    ) -> Self {
        let (tx, _) = broadcast::channel(512);
        let egress = GovernedHttpClient::new();
        let restored_eps = node.restored_peer_endpoints.clone();
        Self {
            node: Arc::new(RwLock::new(node)),
            aggregator: Arc::new(RwLock::new(FederatedLearningAggregator::with_strategy(
                AggregationStrategy::TrimmedMean { trim_ratio: 0.25 },
            ))),
            fl_lock: Arc::new(Mutex::new(())),
            tx,
            egress,
            self_endpoint,
            peer_endpoints: Arc::new(RwLock::new(restored_eps)),
            require_peer_auth,
            allow_private_net,
            allow_private_intel_push,
            api_token,
            enterprise_auth: false,
            import_dir,
            backup_dir: None,
            blood: Arc::new(BloodBridge::discover(None)),
            rate_limits: Arc::new(RwLock::new(HashMap::new())),
            seen_nonces: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Verifies peer shunning unconditionally, validates Ed25519 mutual-auth signature + replay
    /// nonce cache BEFORE rate limiting, and enforces bounded per-peer rate limits (120 req/min).
    pub async fn verify_peer_request(
        &self,
        headers: &HeaderMap,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Option<String>, (StatusCode, String)> {
        let peer_id = headers
            .get("x-hive-node-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        // Always enforce shunned-peer blocking even when require_peer_auth is false
        if let Some(pid) = &peer_id {
            let node = self.node.read().await;
            if node.immune.is_peer_shunned(pid) {
                return Err((StatusCode::FORBIDDEN, format!("peer '{pid}' is shunned")));
            }
        }

        let sig = headers.get("x-hive-signature").and_then(|v| v.to_str().ok());
        let ts_raw = headers.get("x-hive-timestamp").and_then(|v| v.to_str().ok());
        let nonce = headers
            .get("x-hive-nonce")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        let peer_auth_enforced = self.require_peer_auth || self.enterprise_auth;
        if !peer_auth_enforced && sig.is_none() {
            if let Some(pid) = &peer_id {
                self.enforce_rate_limit(pid).await?;
            }
            return Ok(peer_id);
        }

        let pid = peer_id.ok_or((
            StatusCode::UNAUTHORIZED,
            "missing X-Hive-Node-Id header".to_string(),
        ))?;
        let sig_hex = sig.ok_or((
            StatusCode::UNAUTHORIZED,
            "missing X-Hive-Signature header".to_string(),
        ))?;
        let ts: i64 = ts_raw
            .and_then(|s| s.parse().ok())
            .ok_or((StatusCode::UNAUTHORIZED, "invalid X-Hive-Timestamp".to_string()))?;
        if peer_auth_enforced && nonce.trim().is_empty() {
            return Err((
                StatusCode::UNAUTHORIZED,
                "missing X-Hive-Nonce replay protection header".to_string(),
            ));
        }

        let header_pk = headers
            .get("x-hive-pubkey")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let pinned_pk = {
            let node = self.node.read().await;
            node.peer_public_keys.get(&pid).cloned()
        };

        let pk = match (pinned_pk, header_pk) {
            (Some(pinned), Some(hdr)) if pinned != hdr => {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    format!("Ed25519 key mismatch for peer '{pid}'"),
                ));
            }
            (Some(pinned), _) => pinned,
            (None, Some(hdr)) if !peer_auth_enforced => hdr,
            _ => {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    format!("peer '{pid}' has no pinned Ed25519 public key"),
                ));
            }
        };

        let now = now_unix_secs();
        if !ProvenanceSigner::verify_http_request_with_nonce(
            &pk,
            &pid,
            method,
            path,
            ts,
            nonce,
            body,
            sig_hex,
            now,
            60,
        ) {
            return Err((
                StatusCode::UNAUTHORIZED,
                "invalid Ed25519 request signature or replay timestamp expired".to_string(),
            ));
        }

        // Enforce single-use replay nonce cache
        if !nonce.is_empty() {
            let cache_key = format!("{pid}:{nonce}");
            let mut nonces = self.seen_nonces.write().await;
            if nonces.len() >= MAX_SEEN_NONCES {
                nonces.retain(|_, seen_at| now - *seen_at <= NONCE_TTL_SECS);
                if nonces.len() >= MAX_SEEN_NONCES {
                    nonces.clear();
                }
            }
            if nonces.contains_key(&cache_key) {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "replayed X-Hive-Nonce rejected".to_string(),
                ));
            }
            nonces.insert(cache_key, now);
        }

        // Rate-limit strictly AFTER cryptographic verification so spoofed headers cannot DoS honest peers
        self.enforce_rate_limit(&pid).await?;

        Ok(Some(pid))
    }

    async fn enforce_rate_limit(&self, pid: &str) -> Result<(), (StatusCode, String)> {
        let mut rl = self.rate_limits.write().await;
        let now_inst = Instant::now();
        if rl.len() >= MAX_RATE_LIMIT_ENTRIES {
            rl.retain(|_, (start, _)| now_inst.duration_since(*start) < Duration::from_secs(60));
            if rl.len() >= MAX_RATE_LIMIT_ENTRIES {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate limiter table saturated".to_string(),
                ));
            }
        }
        let entry = rl.entry(pid.to_string()).or_insert((now_inst, 0));
        if now_inst.duration_since(entry.0) >= Duration::from_secs(60) {
            *entry = (now_inst, 1);
        } else {
            entry.1 = entry.1.saturating_add(1);
            if entry.1 > 120 {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("peer '{pid}' exceeded rate limit"),
                ));
            }
        }
        Ok(())
    }

    pub async fn flush_events(&self) {
        let drained: Vec<ScopedHiveEvent> = {
            let mut node = self.node.write().await;
            let raw = std::mem::take(&mut node.events);
            raw.into_iter()
                .map(|event| {
                    let tenant_id = match &event {
                        HiveEvent::EngramIngested { engram_id, .. }
                        | HiveEvent::TierTransition { engram_id, .. } => {
                            node.engrams.get(engram_id).map(|e| e.tenant_id.clone())
                        }
                        _ => None,
                    };
                    ScopedHiveEvent { tenant_id, event }
                })
                .collect()
        };
        for ev in drained {
            let _ = self.tx.send(ev);
        }
    }
}

fn is_allowed_cors_origin(origin: &HeaderValue, self_endpoint: &str) -> bool {
    let Ok(s) = origin.to_str() else {
        return false;
    };
    let lower = s.trim_end_matches('/').to_ascii_lowercase();
    if lower == self_endpoint.trim_end_matches('/').to_ascii_lowercase() {
        return true;
    }
    lower == "http://127.0.0.1"
        || lower.starts_with("http://127.0.0.1:")
        || lower == "http://localhost"
        || lower.starts_with("http://localhost:")
        || lower == "http://[::1]"
        || lower.starts_with("http://[::1]:")
}

pub fn build_router(state: AppState) -> Router {
    let self_ep = state.self_endpoint.clone();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _| {
            is_allowed_cors_origin(origin, &self_ep)
        }))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            HeaderName::from_static("x-hive-tenant-id"),
        ]);

    Router::new()
        .route("/", get(visualizer_html))
        .route("/ui", get(visualizer_html))
        .route("/health", get(health))
        .route("/v1/status", get(status))
        .route("/v1/engrams", get(list_engrams))
        .route(
            "/v1/engrams/:id",
            get(inspect_engram)
                .patch(correct_engram)
                .delete(delete_engram),
        )
        .route("/v1/engrams/:id/pin", post(pin_engram))
        .route("/v1/engrams/:id/quarantine", post(quarantine_engram))
        .route("/v1/engrams/:id/forget", post(forget_engram))
        .route("/v1/engrams/:id/restore", post(restore_engram))
        .route("/v1/engrams/:id/provenance", get(get_engram_provenance))
        .route("/v1/audit/mutations", get(get_mutation_audit))
        .route("/v1/contradictions", get(list_contradictions))
        .route("/v1/contradictions/scan", post(scan_contradictions))
        .route("/v1/contradictions/:id/resolve", post(resolve_contradiction))
        .route("/v1/provenance/revocations", get(list_revoked_sources))
        .route("/v1/provenance/sources/revoke", post(revoke_source_body))
        .route("/v1/provenance/sources/:source_id/revoke", post(revoke_source_path))
        .route("/v1/analytics/roi", get(get_roi_report))
        .route("/v1/analytics/roi/record", post(record_roi_telemetry))
        .route("/v1/migrate/export", post(migrate_export))
        .route("/v1/migrate/import", post(migrate_import))
        .route("/v1/migrate/jobs", get(list_migration_jobs))
        .route("/v1/migrate/jobs/:job_id/rollback", post(rollback_migration_job))
        .route("/v1/graph", get(get_swarm_graph))
        .route("/v1/graph/snapshot", get(cortex_graph_snapshot))
        .route("/v1/graph/layout", post(cortex_graph_layout))
        .route("/v1/vault/sync", post(cortex_vault_sync))
        .route(
            "/v1/vault/canvas",
            get(cortex_vault_canvas_export).post(cortex_vault_canvas_import),
        )
        .route("/v1/vault/bases", get(cortex_vault_bases))
        .route("/v1/inbox", get(cortex_inbox_list))
        .route("/v1/inbox/:id/decide", post(cortex_inbox_decide))
        .route(
            "/v1/serendipity",
            get(cortex_serendipity_get).post(cortex_serendipity_post),
        )
        .route("/v1/recall/turbo", post(cortex_recall_turbo))
        .route("/v1/blood/status", get(cortex_blood_status))
        .route("/v1/ingest", post(ingest))
        .route("/v1/link", post(link_engrams))
        .route("/v1/recall", post(recall))
        .route("/v1/feedback", post(feedback))
        .route("/v1/engrams/:id/hard-switch", post(hard_switch))
        .route("/v1/sleep", post(run_sleep))
        .route("/v1/mitosis/split", post(mitosis_split))
        .route("/v1/forage/admit", post(forage_admit))
        .route("/v1/federation/manifest", get(get_manifest))
        .route(
            "/v1/federation/consent",
            get(get_federation_consent).post(update_federation_consent),
        )
        .route("/v1/audit/egress", get(get_egress_audit))
        .route("/v1/federation/peers", post(register_peer))
        .route("/v1/federation/trust-peer", post(trust_peer))
        .route("/v1/federation/auction", post(remote_auction))
        .route("/v1/federation/fl-update", post(get_fl_update))
        .route("/v1/federation/apply-policy", post(apply_policy))
        .route("/v1/federation/fl-round", post(run_fl_round))
        .route("/v1/immune/antibodies", get(list_antibodies).post(receive_antibody))
        .route("/v1/immune/vaccines", post(create_and_verify_vaccine))
        .route("/v1/immune/vaccines/attest", post(attest_vaccine))
        .route("/v1/immune/vaccines/:id/revoke", post(revoke_vaccine))
        .route("/v1/immune/revocations", post(receive_revocation))
        .route("/v1/immune/vaccines/:id/stix", get(export_stix))
        .route("/v1/immune/vaccines/:id/osv", get(export_osv))
        .route("/v1/immune/vaccines/:id/misp", get(export_misp))
        .route("/v1/immune/vaccines/:id/push/taxii", post(push_taxii))
        .route("/v1/immune/vaccines/:id/push/misp", post(push_misp))
        .route("/v1/bridge/import-memory-db", post(import_memory_db))
        .route("/v1/bridge/import-memory-md", post(import_memory_md))
        .route("/v1/bridge/export-memory-md", get(export_memory_md))
        .route("/v1/admin/backups", get(list_admin_backups))
        .route("/v1/admin/backup", post(create_admin_backup))
        .route("/v1/admin/backup/verify", post(verify_admin_backup))
        .route("/v1/events", get(ws_events))
        .merge(enterprise_routes())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enterprise_auth_middleware,
        ))
        .layer(cors)
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "hived",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

/// Persists a compliance audit entry under `--enterprise-auth`, logging and failing closed (`503`)
/// on persistence error rather than silently discarding failures (N9/NEW-L4).
fn record_compliance_audit_strict(
    node: &mut HiveNode,
    tenant_id: &str,
    auth: &AuthContext,
    method_or_action: &str,
    resource: &str,
    details: &serde_json::Value,
) -> Result<(), (StatusCode, String)> {
    node.record_enterprise_audit(
        tenant_id,
        &auth.principal.subject,
        auth.principal.role.as_str(),
        method_or_action,
        resource,
        "allowed",
        details,
    )
    .map_err(|e| {
        tracing::error!(
            error = %e,
            action = method_or_action,
            resource = resource,
            "enterprise compliance audit persistence failed"
        );
        (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("enterprise compliance audit write failed: {e}"),
        )
    })?;
    Ok(())
}

async fn status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<Json<NodeStatus>, (StatusCode, String)> {
    if state.enterprise_auth && auth.principal.auth_method == "local_unauth" {
        state
            .verify_peer_request(&headers, "GET", "/v1/status", b"")
            .await?;
        let node = state.node.read().await;
        if node.federation_policy.mode == FederationMode::LocalOnly
            || !node.federation_policy.allow_fl_updates
        {
            return Err((
                StatusCode::FORBIDDEN,
                "peer FL status sync disabled while local_only or allow_fl_updates=false".into(),
            ));
        }
        return Ok(Json(node.status_for_tenant(Some("__peer_fl_sync__"))));
    }
    let node = state.node.read().await;
    Ok(Json(node.status_for_tenant(auth.scoped_tenant())))
}

/// Server-side paginated, filtered, full-text searchable inspection across the ENTIRE dataset (P1.1 / E2).
async fn list_engrams(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(mut filter): Query<EngramQueryFilter>,
) -> Result<Json<EngramListPage>, (StatusCode, String)> {
    if !auth.principal.role.is_cross_tenant() {
        if let Some(req_tid) = filter.tenant_id.as_deref() {
            if req_tid.trim() != auth.principal.tenant_id {
                return Err((
                    StatusCode::FORBIDDEN,
                    "cross-tenant engram listing denied".into(),
                ));
            }
        }
        filter.tenant_id = Some(auth.principal.tenant_id.clone());
    } else if filter.tenant_id.is_none() {
        filter.tenant_id = auth.effective_tenant.clone();
    }
    let node = state.node.read().await;
    let page = node
        .query_engrams_page(&filter)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(page))
}

async fn inspect_engram(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<EngramInspectionDetail>, (StatusCode, String)> {
    let node = state.node.read().await;
    auth.ensure_engram_tenant(&node, &id)?;
    let detail = node
        .inspect_engram(&id)
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(Json(detail))
}

async fn correct_engram(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<EngramCorrectionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let updated = {
        let mut node = state.node.write().await;
        auth.ensure_engram_tenant(&node, &id)?;
        node.correct_engram(&id, req)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    state.flush_events().await;
    Ok(Json(serde_json::json!({
        "updated": true,
        "id": updated.id,
        "revision": updated.provenance.revision,
        "content_digest": updated.provenance.content_digest,
        "tier": updated.tier,
        "privacy_tier": updated.privacy_tier,
    })))
}

#[derive(Deserialize, Default)]
struct OperatorActionReq {
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

async fn pin_engram(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: Option<Json<OperatorActionReq>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let actor = req.actor.unwrap_or_else(|| auth.principal.subject.clone());
    let reason = req.reason.unwrap_or_else(|| "operator_pin".into());
    let updated = {
        let mut node = state.node.write().await;
        auth.ensure_engram_tenant(&node, &id)?;
        node.pin_engram(&id, &actor, &reason)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    state.flush_events().await;
    Ok(Json(serde_json::json!({
        "pinned": true,
        "id": updated.id,
        "tier": updated.tier,
        "tier_locked": updated.tier_locked
    })))
}

async fn quarantine_engram(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: Option<Json<OperatorActionReq>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let actor = req.actor.unwrap_or_else(|| auth.principal.subject.clone());
    let reason = req.reason.unwrap_or_else(|| "operator_quarantine".into());
    let updated = {
        let mut node = state.node.write().await;
        auth.ensure_engram_tenant(&node, &id)?;
        node.quarantine_engram(&id, &actor, &reason)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    state.flush_events().await;
    Ok(Json(serde_json::json!({
        "quarantined": updated.quarantined,
        "id": updated.id,
        "tier": updated.tier
    })))
}

async fn forget_engram(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: Option<Json<OperatorActionReq>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let actor = req.actor.unwrap_or_else(|| auth.principal.subject.clone());
    let reason = req.reason.unwrap_or_else(|| "operator_forget".into());
    let updated = {
        let mut node = state.node.write().await;
        auth.ensure_engram_tenant(&node, &id)?;
        node.forget_engram(&id, &actor, &reason)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    state.flush_events().await;
    Ok(Json(serde_json::json!({
        "forgotten": true,
        "id": updated.id,
        "tier": updated.tier,
        "is_active": updated.is_active
    })))
}

#[derive(Deserialize, Default)]
struct DeleteEngramQuery {
    #[serde(default)]
    hard: bool,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

async fn delete_engram(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Query(q): Query<DeleteEngramQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let actor = q.actor.unwrap_or_else(|| auth.principal.subject.clone());
    let reason = q.reason.unwrap_or_else(|| "operator_delete".into());
    let mut node = state.node.write().await;
    auth.ensure_engram_tenant(&node, &id)?;
    let tid = node
        .engrams
        .get(&id)
        .map(|e| e.tenant_id.clone())
        .unwrap_or_else(|| auth.principal.tenant_id.clone());
    if q.hard {
        node.hard_delete_engram(&id, &actor, &reason)
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tid,
                &auth,
                "DELETE",
                &format!("/v1/engrams/{id}?hard=true"),
                &serde_json::json!({"action": "engram.hard_delete", "reason": reason}),
            )?;
        }
        Ok(Json(serde_json::json!({
            "deleted": true,
            "hard": true,
            "id": id
        })))
    } else {
        let updated = node
            .soft_delete_engram(&id, &actor, &reason)
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tid,
                &auth,
                "DELETE",
                &format!("/v1/engrams/{id}"),
                &serde_json::json!({"action": "engram.soft_delete", "reason": reason}),
            )?;
        }
        Ok(Json(serde_json::json!({
            "deleted": true,
            "hard": false,
            "reversible": true,
            "id": updated.id,
            "deleted_at": updated.deleted_at
        })))
    }
}

async fn restore_engram(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: Option<Json<OperatorActionReq>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let actor = req.actor.unwrap_or_else(|| auth.principal.subject.clone());
    let reason = req.reason.unwrap_or_else(|| "operator_restore".into());
    let updated = {
        let mut node = state.node.write().await;
        auth.ensure_engram_tenant(&node, &id)?;
        node.restore_engram(&id, &actor, &reason)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    state.flush_events().await;
    Ok(Json(serde_json::json!({
        "restored": true,
        "id": updated.id,
        "tier": updated.tier,
        "is_active": updated.is_active
    })))
}

#[derive(Deserialize, Default)]
struct MutationAuditQuery {
    engram_id: Option<String>,
    limit: Option<usize>,
}

async fn get_mutation_audit(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<MutationAuditQuery>,
) -> Result<Json<Vec<MemoryMutationAudit>>, (StatusCode, String)> {
    let node = state.node.read().await;
    if let Some(eid) = q.engram_id.as_deref() {
        auth.ensure_engram_tenant(&node, eid)?;
    }
    let mut items = node
        .load_mutation_audit(q.engram_id.as_deref(), q.limit.unwrap_or(100))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(tid) = auth.scoped_tenant() {
        items.retain(|m| node.engram_belongs_to_tenant(&m.engram_id, tid));
    }
    Ok(Json(items))
}

#[derive(Deserialize, Default)]
struct ContradictionListQuery {
    status: Option<String>,
}

async fn list_contradictions(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<ContradictionListQuery>,
) -> Json<Vec<ContradictionSideBySide>> {
    let st = q.status.as_deref().and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
        "open" => Some(ContradictionStatus::Open),
        "superseded" => Some(ContradictionStatus::Superseded),
        "merged" => Some(ContradictionStatus::Merged),
        "retained_both" => Some(ContradictionStatus::RetainedBoth),
        "deferred" => Some(ContradictionStatus::Deferred),
        _ => None,
    });
    let node = state.node.read().await;
    Json(node.list_contradictions_for_tenant(st, auth.scoped_tenant()))
}

async fn scan_contradictions(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<Vec<ContradictionResolution>>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    let found = node
        .scan_contradictions_for_tenant(auth.scoped_tenant())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(found))
}

async fn resolve_contradiction(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<ResolveContradictionRequest>,
) -> Result<Json<ContradictionResolution>, (StatusCode, String)> {
    let ingested_by = if auth.principal.auth_method == "local_unauth" {
        None
    } else {
        Some(auth.principal.subject.as_str())
    };
    let mut node = state.node.write().await;
    auth.ensure_contradiction_tenant(&node, &id)?;
    let res = node
        .resolve_contradiction_by(&id, req, ingested_by)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(res))
}

async fn get_engram_provenance(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<Vec<ProvenanceChainNode>>, (StatusCode, String)> {
    let node = state.node.read().await;
    auth.ensure_engram_tenant(&node, &id)?;
    let chain = node
        .get_provenance_chain(&id)
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(Json(chain))
}

async fn list_revoked_sources(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Json<Vec<SourceRevocationRecord>> {
    let node = state.node.read().await;
    Json(node.list_revoked_sources_for_tenant(auth.scoped_tenant()))
}

#[derive(Deserialize)]
struct RevokeSourceBodyReq {
    source_id: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    tenant_id: Option<String>,
}

async fn revoke_source_body(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<RevokeSourceBodyReq>,
) -> Result<Json<SourceRevocationRecord>, (StatusCode, String)> {
    let tid = auth.write_tenant(req.tenant_id.as_deref())?;
    let reason = req.reason.unwrap_or_else(|| "operator_source_revocation".into());
    let actor = req.actor.unwrap_or_else(|| auth.principal.subject.clone());
    let mut node = state.node.write().await;
    let rec = node
        .revoke_source_for_tenant(&req.source_id, &reason, &actor, &tid)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if state.enterprise_auth {
        record_compliance_audit_strict(
            &mut node,
            &tid,
            &auth,
            "POST",
            &format!("/v1/provenance/sources/revoke:{}", req.source_id),
            &serde_json::json!({"action": "provenance.source_revoke", "reason": reason, "affected": rec.affected_engram_ids.len()}),
        )?;
    }
    Ok(Json(rec))
}

async fn revoke_source_path(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(source_id): Path<String>,
    body: Option<Json<OperatorActionReq>>,
) -> Result<Json<SourceRevocationRecord>, (StatusCode, String)> {
    let tid = auth.write_tenant(None)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let reason = req.reason.unwrap_or_else(|| "operator_source_revocation".into());
    let actor = req.actor.unwrap_or_else(|| auth.principal.subject.clone());
    let mut node = state.node.write().await;
    let rec = node
        .revoke_source_for_tenant(&source_id, &reason, &actor, &tid)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if state.enterprise_auth {
        record_compliance_audit_strict(
            &mut node,
            &tid,
            &auth,
            "POST",
            &format!("/v1/provenance/sources/{source_id}/revoke"),
            &serde_json::json!({"action": "provenance.source_revoke", "reason": reason, "affected": rec.affected_engram_ids.len()}),
        )?;
    }
    Ok(Json(rec))
}

#[derive(Deserialize, Default)]
struct RoiQuery {
    format: Option<String>,
    input_usd_per_1m: Option<f64>,
    cached_usd_per_1m: Option<f64>,
    output_usd_per_1m: Option<f64>,
    embedding_usd_per_1m: Option<f64>,
    hive_infra_usd_per_1k_ops: Option<f64>,
    model_name: Option<String>,
    effective_date: Option<String>,
}

async fn get_roi_report(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<RoiQuery>,
) -> Response {
    let mut pricing = RoiPricingAssumptions::default();
    if let Some(v) = q.input_usd_per_1m.filter(|v| v.is_finite() && *v >= 0.0) {
        pricing.input_usd_per_1m_tokens = v;
    }
    if let Some(v) = q.cached_usd_per_1m.filter(|v| v.is_finite() && *v >= 0.0) {
        pricing.cached_input_usd_per_1m_tokens = v;
    }
    if let Some(v) = q.output_usd_per_1m.filter(|v| v.is_finite() && *v >= 0.0) {
        pricing.output_usd_per_1m_tokens = v;
    }
    if let Some(v) = q.embedding_usd_per_1m.filter(|v| v.is_finite() && *v >= 0.0) {
        pricing.embedding_usd_per_1m_tokens = v;
    }
    if let Some(v) = q.hive_infra_usd_per_1k_ops.filter(|v| v.is_finite() && *v >= 0.0) {
        pricing.hive_infra_usd_per_1k_ops = v;
    }
    if let Some(m) = q.model_name.filter(|s| !s.trim().is_empty()) {
        pricing.model_name = m;
    }
    if let Some(d) = q.effective_date.filter(|s| !s.trim().is_empty()) {
        pricing.effective_date = d;
    }

    let node = state.node.read().await;
    let scoped = auth.scoped_tenant();
    if q.format.as_deref().map(|s| s.eq_ignore_ascii_case("csv")).unwrap_or(false) {
        let csv = node.export_roi_csv_for_tenant(Some(pricing), scoped);
        (
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"hive-roi-report.csv\"",
                ),
            ],
            csv,
        )
            .into_response()
    } else {
        Json(node.compute_roi_summary_for_tenant(Some(pricing), scoped)).into_response()
    }
}

async fn record_roi_telemetry(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(mut rec): Json<UsageTelemetryRecord>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let requested = if rec.tenant_id.trim().is_empty() || rec.tenant_id == hive_core::DEFAULT_TENANT_ID {
        None
    } else {
        Some(rec.tenant_id.as_str())
    };
    rec.tenant_id = auth.write_tenant(requested)?;
    let mut node = state.node.write().await;
    node.record_usage_telemetry(rec)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({ "recorded": true })))
}

#[derive(Deserialize)]
struct MigrateExportReq {
    #[serde(default = "default_portable_format")]
    format: MigrationFormat,
    #[serde(default, alias = "privacy_ceiling")]
    max_privacy_tier: Option<hive_core::PrivacyTier>,
}

fn default_portable_format() -> MigrationFormat {
    MigrationFormat::HivePortableV1
}

async fn migrate_export(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<MigrateExportReq>,
) -> Result<Json<MigrationExportResponse>, (StatusCode, String)> {
    let node = state.node.read().await;
    let res = node
        .export_migration_for_tenant(req.format, req.max_privacy_tier, auth.scoped_tenant())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(res))
}

async fn migrate_import(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(mut req): Json<MigrationImportRequest>,
) -> Result<Json<MigrationJobRecord>, (StatusCode, String)> {
    let tid = auth.write_tenant(req.tenant_id.as_deref())?;
    req.tenant_id = Some(tid);
    let ingested_by = if auth.principal.auth_method == "local_unauth" {
        None
    } else {
        Some(auth.principal.subject.as_str())
    };
    let mut node = state.node.write().await;
    let job = node
        .import_migration_by(req, ingested_by)
        .map_err(|e| match e {
            hive_core::HiveError::NotFound(m) => (StatusCode::NOT_FOUND, m),
            hive_core::HiveError::Security(m) => (StatusCode::FORBIDDEN, m),
            other => (StatusCode::BAD_REQUEST, other.to_string()),
        })?;
    Ok(Json(job))
}

async fn list_migration_jobs(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Json<Vec<MigrationJobRecord>> {
    let node = state.node.read().await;
    let mut jobs = node.list_migration_jobs();
    if let Some(tid) = auth.scoped_tenant() {
        jobs.retain(|j| j.tenant_id == tid);
    }
    Json(jobs)
}

async fn rollback_migration_job(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(job_id): Path<String>,
    body: Option<Json<OperatorActionReq>>,
) -> Result<Json<MigrationJobRecord>, (StatusCode, String)> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let actor = req.actor.unwrap_or_else(|| auth.principal.subject.clone());
    let mut node = state.node.write().await;
    auth.ensure_migration_job_tenant(&node, &job_id)?;
    let job = node
        .rollback_migration_job_for_tenant(&job_id, &actor, auth.scoped_tenant())
        .map_err(|e| match e {
            hive_core::HiveError::NotFound(m) => (StatusCode::NOT_FOUND, m),
            hive_core::HiveError::Security(m) => (StatusCode::FORBIDDEN, m),
            other => (StatusCode::BAD_REQUEST, other.to_string()),
        })?;
    Ok(Json(job))
}

async fn ingest(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(mut req): Json<IngestRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let tid = auth.write_tenant(req.tenant_id.as_deref())?;
    req.tenant_id = Some(tid);
    let requested_privacy = req.privacy_tier;
    let ingested_by = if auth.principal.auth_method == "local_unauth" {
        None
    } else {
        Some(auth.principal.subject.clone())
    };
    let actor = {
        let mut node = state.node.write().await;
        node.ingest_with_actor(req, ingested_by)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    state.flush_events().await;
    let privacy_capped = actor.privacy_tier != requested_privacy;
    let warning = if privacy_capped {
        Some(format!(
            "Requested privacy_tier '{}' was capped to '{}' because tier '{}' is restricted to local-only storage; ingest or promote to tier 'medium', 'long', or 'perm' to enable federated sharing.",
            requested_privacy.as_str(),
            actor.privacy_tier.as_str(),
            actor.tier.as_str(),
        ))
    } else {
        None
    };
    let mut payload = serde_json::json!({
        "id": actor.id,
        "tenant_id": actor.tenant_id,
        "tier": actor.tier,
        "privacy_tier": actor.privacy_tier,
        "q_value": actor.q_value,
        "edge_count": actor.edges.len(),
        "privacy_capped": privacy_capped,
    });
    if let Some(w) = warning {
        payload["warning"] = serde_json::Value::String(w);
    }
    Ok(Json(payload))
}

#[derive(Deserialize)]
struct LinkRequest {
    from_id: String,
    to_id: String,
    edge_type: EdgeType,
    weight: f32,
}

async fn link_engrams(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<LinkRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    auth.ensure_engram_tenant(&node, &req.from_id)?;
    auth.ensure_engram_tenant(&node, &req.to_id)?;
    node.link_engrams(&req.from_id, &req.to_id, req.edge_type, req.weight)
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(Json(serde_json::json!({ "linked": true })))
}

async fn recall(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(mut query): Json<QueryPacket>,
) -> Result<Json<RecallCoalition>, (StatusCode, String)> {
    if !auth.principal.role.is_cross_tenant() {
        if let Some(req_tid) = query.tenant_id.as_deref() {
            if req_tid.trim() != auth.principal.tenant_id {
                return Err((
                    StatusCode::FORBIDDEN,
                    "cross-tenant recall denied".into(),
                ));
            }
        }
        query.tenant_id = Some(auth.principal.tenant_id.clone());
    } else if query.tenant_id.is_none() {
        query.tenant_id = auth.effective_tenant.clone();
    }
    if query.query_id.is_empty() {
        query.query_id = uuid::Uuid::new_v4().to_string();
    }
    let start = std::time::Instant::now();

    let (local_res, peer_targets, sanitized_q, local_id, policy) = {
        let mut node = state.node.write().await;
        let mut local_res = node.local_auction(&query);
        let pol = node.federation_policy.clone();
        if query.include_peers && !pol.allow_peer_recall {
            let reason = format!(
                "Outbound peer recall blocked: node federation mode is '{}' (allow_peer_recall=false). Grant explicit consent via POST /v1/federation/consent or --federation-mode explicit-opt-in.",
                pol.mode.as_str()
            );
            node.record_egress_blocked(EgressAuditEntry {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: now_unix_secs(),
                direction: "outbound".into(),
                kind: "peer_recall".into(),
                target_peer: "all_peers".into(),
                endpoint: "/v1/federation/auction".into(),
                bytes_sent: 0,
                fields_sent: Vec::new(),
                payload_preview: query.query_text.clone(),
                metadata_stripped: pol.strip_query_metadata,
                allowed: false,
                outcome: "blocked".into(),
                http_status: None,
                reason: Some(reason.clone()),
                tenant_id: query.tenant_id.clone(),
            })
            .map_err(|audit_err| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!(
                        "{reason} (AND blocked egress audit persistence failed: {audit_err})"
                    ),
                )
            })?;
            local_res.federation_blocked_reason = Some(reason);
            (local_res, Vec::new(), String::new(), node.node_id.clone(), pol)
        } else {
            let (sanitized_q, _) = node.sentry.scrub(&query.query_text);
            let qvec = node.embed_text(&sanitized_q);
            let manifests: Vec<CoarseRoutingManifest> =
                node.peer_manifests.values().cloned().collect();
            let targets = if query.include_peers {
                select_routing_peers(
                    &qvec,
                    &query.tags,
                    &manifests,
                    &node.peer_reputation,
                    &node.immune,
                    node.controller.profile.peer_fanout,
                )
            } else {
                Vec::new()
            };
            (local_res, targets, sanitized_q, node.node_id.clone(), pol)
        }
    };
    state.flush_events().await;

    if peer_targets.is_empty() {
        return Ok(Json(local_res));
    }

    let endpoints = state.peer_endpoints.read().await.clone();
    let strip_meta = policy.strip_query_metadata;
    let remote_query = QueryPacket {
        query_id: query.query_id.clone(),
        query_text: sanitized_q.clone(),
        desired_kind: if strip_meta { None } else { query.desired_kind },
        tags: if strip_meta { Vec::new() } else { query.tags.clone() },
        session_id: if strip_meta {
            "redacted-session".to_string()
        } else {
            query.session_id.clone()
        },
        caller_zone: TrustZone::TrustedPeer(local_id.clone()),
        sla: query.sla,
        top_k: query.top_k,
        include_peers: false,
        tenant_id: query.tenant_id.clone(),
    };

    // Fan-out parallel async governed Ed25519-signed HTTP auctions through centralized GovernedHttpClient
    let mut handles = Vec::new();
    for pid in peer_targets {
        if let Some(url) = endpoints.get(&pid).cloned() {
            let st_clone = state.clone();
            let rq = remote_query.clone();
            let expected_pid = pid.clone();
            let preview = sanitized_q.clone();
            handles.push(tokio::spawn(async move {
                match st_clone
                    .egress
                    .governed_signed_post_json(
                        &st_clone,
                        OutboundGate::PeerRecall,
                        "peer_recall",
                        &expected_pid,
                        &url,
                        "/v1/federation/auction",
                        &rq,
                        &preview,
                        true,
                        strip_meta,
                        st_clone.allow_private_net,
                    )
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        (expected_pid, resp.json::<RecallCoalition>().await.ok(), None)
                    }
                    Ok(_) => (expected_pid, None, None),
                    Err(EgressError::AuditUnavailable(msg))
                    | Err(EgressError::ConsentDenied(msg)) => (expected_pid, None, Some(msg)),
                    Err(_) => (expected_pid, None, None),
                }
            }));
        }
    }

    let mut raw_remote_bids: Vec<RecallBid> = Vec::new();
    let mut peers_queried = 0usize;
    let mut blocked_reason: Option<String> = None;
    for h in handles {
        if let Ok((expected_pid, coalition_opt, err_opt)) = h.await {
            if let Some(reason) = err_opt {
                if blocked_reason.is_none() {
                    blocked_reason = Some(reason);
                }
            }
            if let Some(coalition) = coalition_opt {
                peers_queried += 1;
                for mut bid in coalition.winners {
                    // Force origin_node to the actually queried peer to defeat cross-peer framing
                    bid.origin_node = expected_pid.clone();
                    raw_remote_bids.push(bid);
                }
            }
        }
    }

    if let Some(reason) = blocked_reason {
        if peers_queried == 0 {
            let mut blocked_res = local_res;
            blocked_res.federation_blocked_reason = Some(reason);
            return Ok(Json(blocked_res));
        }
    }

    // Guard-Cell scan & trust-weighted quorum synthesis
    let (winners, contradictions) = {
        let mut node = state.node.write().await;
        let mut safe_remote = Vec::new();
        for bid in raw_remote_bids {
            let scan = node.injection_guard.scan(&bid.content);
            if scan.is_malicious || node.immune.is_fingerprint_blocked(&scan.fingerprint) {
                node.record_remote_injection_threat(
                    &bid.origin_node,
                    &scan.matched_rules,
                    &scan.fingerprint,
                );
                continue;
            }
            safe_remote.push(bid);
        }
        synthesize_federated_bids(
            &node.node_id,
            local_res.winners,
            safe_remote,
            &node.peer_reputation,
            query.top_k,
        )
    };
    state.flush_events().await;

    Ok(Json(RecallCoalition {
        query_id: query.query_id,
        winners,
        contradictions,
        woken_local_actors: local_res.woken_local_actors,
        peers_queried,
        latency_ms: start.elapsed().as_secs_f64() * 1000.0,
        index_strategy: local_res.index_strategy,
        federation_blocked_reason: None,
    }))
}

async fn feedback(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(mut ev): Json<FeedbackEvent>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let trans = {
        let mut node = state.node.write().await;
        auth.ensure_engram_tenant(&node, &ev.engram_id)?;
        // Validate every co_recalled_id belongs to caller's tenant before creating any shortcut edge (C2/C-01)
        for co_id in &ev.co_recalled_ids {
            if co_id != &ev.engram_id {
                auth.ensure_engram_tenant(&node, co_id)?;
            }
        }
        if ev.origin_node.trim().is_empty() {
            ev.origin_node = node.node_id.clone();
        } else if ev.origin_node != node.node_id && !auth.principal.role.is_cross_tenant() {
            return Err((
                StatusCode::FORBIDDEN,
                "cross-peer reputation mutation via origin_node requires fleet_admin role".into(),
            ));
        }
        node.apply_feedback(&ev)
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?
    };
    state.flush_events().await;
    Ok(Json(serde_json::json!({
        "applied": true,
        "tier_transition": trans
    })))
}

async fn hard_switch(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<HardSwitchRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let trans = {
        let mut node = state.node.write().await;
        auth.ensure_engram_tenant(&node, &id)?;
        node.hard_switch_tier(&id, &req)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    state.flush_events().await;
    Ok(Json(serde_json::json!({ "transition": trans })))
}

async fn run_sleep(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<SleepCycleReport>, (StatusCode, String)> {
    let report = {
        let mut node = state.node.write().await;
        node.run_sleep_cycle_for_tenant(now_unix_secs(), auth.scoped_tenant())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    };
    state.flush_events().await;
    Ok(Json(report))
}

#[derive(Deserialize)]
struct ForageBatchRequest {
    candidates: Vec<ForageCandidate>,
}

async fn forage_admit(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ForageBatchRequest>,
) -> Result<Json<ForageAdmissionReport>, (StatusCode, String)> {
    let tid = auth.write_tenant(None)?;
    let ingested_by = if auth.principal.auth_method == "local_unauth" {
        None
    } else {
        Some(auth.principal.subject.clone())
    };
    let report = {
        let mut node = state.node.write().await;
        node.admit_forage_batch_for_tenant(&req.candidates, Some(&tid), ingested_by)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    };
    state.flush_events().await;
    Ok(Json(report))
}

async fn get_manifest(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<Json<CoarseRoutingManifest>, (StatusCode, String)> {
    if state.enterprise_auth && auth.principal.auth_method == "local_unauth" {
        state
            .verify_peer_request(&headers, "GET", "/v1/federation/manifest", b"")
            .await?;
        let node = state.node.read().await;
        if node.federation_policy.mode == FederationMode::LocalOnly {
            return Err((
                StatusCode::FORBIDDEN,
                "peer manifest exchange disabled while node is in local_only mode".into(),
            ));
        }
    }
    let mut node = state.node.write().await;
    Ok(Json(node.publish_routing_manifest_cached(
        Some(state.self_endpoint.clone()),
        0.08,
    )))
}

async fn get_federation_consent(State(state): State<AppState>) -> Json<FederationPolicy> {
    let node = state.node.read().await;
    Json(node.federation_policy.clone())
}

#[derive(Deserialize)]
struct UpdateConsentReq {
    mode: Option<FederationMode>,
    allow_peer_recall: Option<bool>,
    allow_fl_updates: Option<bool>,
    allow_gossip: Option<bool>,
    allow_peer_discovery: Option<bool>,
    strip_query_metadata: Option<bool>,
    updated_by: Option<String>,
}

async fn update_federation_consent(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<UpdateConsentReq>,
) -> Result<Json<FederationPolicy>, (StatusCode, String)> {
    let updated = state
        .egress
        .apply_consent_update_atomically(&state, |node| {
            let mut policy = match req.mode {
                Some(m) => FederationPolicy::for_mode(
                    m,
                    req.updated_by.clone().unwrap_or_else(|| "operator-api".into()),
                ),
                None => node.federation_policy.clone(),
            };
            if let Some(v) = req.allow_peer_recall {
                policy.allow_peer_recall = v;
            }
            if let Some(v) = req.allow_fl_updates {
                policy.allow_fl_updates = v;
            }
            if let Some(v) = req.allow_gossip {
                policy.allow_gossip = v;
            }
            if let Some(v) = req.allow_peer_discovery {
                policy.allow_peer_discovery = v;
            }
            if let Some(v) = req.strip_query_metadata {
                policy.strip_query_metadata = v;
            }
            if let Some(by) = req.updated_by {
                policy.updated_by = by;
            }
            // If any outbound permission was explicitly turned on while mode was still local_only, promote mode to explicit_opt_in
            if req.mode.is_none()
                && policy.mode == FederationMode::LocalOnly
                && (policy.allow_peer_recall
                    || policy.allow_fl_updates
                    || policy.allow_gossip
                    || policy.allow_peer_discovery)
            {
                policy.mode = if policy.allow_gossip {
                    FederationMode::MeshEnabled
                } else {
                    FederationMode::ExplicitOptIn
                };
            }
            node.set_federation_policy(policy)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        })
        .await?;
    if state.enterprise_auth {
        let mut node = state.node.write().await;
        record_compliance_audit_strict(
            &mut node,
            &auth.principal.tenant_id,
            &auth,
            "POST",
            "/v1/federation/consent",
            &serde_json::json!({
                "action": "federation.consent_update",
                "mode": updated.mode.as_str(),
            }),
        )?;
    }
    state.flush_events().await;
    Ok(Json(updated))
}

#[derive(Deserialize)]
struct EgressAuditQuery {
    limit: Option<usize>,
}

async fn get_egress_audit(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<EgressAuditQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let node = state.node.read().await;
    let durable_audit_store = node.has_durable_store();
    // Strictly tenant-filter outbound egress entries BEFORE applying `limit` for non-FleetAdmin callers (C-03/H2/N7)
    if let Some(tid) = auth.scoped_tenant() {
        let (entries, total_matching) = node
            .recent_egress_audit_for_tenant(tid, limit)
            .map_err(|e| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "error": "egress_audit_ledger_unavailable",
                        "detail": e.to_string(),
                        "durable_audit_store": durable_audit_store,
                        "audit_degraded": true,
                        "audit_write_failures": node.audit_write_failures,
                        "last_audit_error": node.last_audit_error,
                    })),
                )
            })?;
        let window_count = entries.len();
        let blocked_count = entries.iter().filter(|e| !e.allowed || e.outcome == "blocked").count();
        let total_bytes_sent: usize = entries.iter().map(|e| e.bytes_sent).sum();
        let confirmed_bytes_sent: usize = entries
            .iter()
            .filter(|e| e.outcome == "sent")
            .map(|e| e.bytes_sent)
            .sum();
        return Ok(Json(serde_json::json!({
            "tenant_scope": tid,
            "federation_policy": node.federation_policy,
            "durable_audit_store": durable_audit_store,
            "audit_degraded": node.audit_degraded,
            "count": window_count,
            "window_count": window_count,
            "total_matching": total_matching,
            "window_limit": limit,
            "truncated": total_matching > window_count,
            "blocked_count": blocked_count,
            "total_bytes_sent": total_bytes_sent,
            "confirmed_bytes_sent": confirmed_bytes_sent,
            "entries": entries,
        })));
    }
    let entries = node.recent_egress_audit(limit).map_err(|e| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "egress_audit_ledger_unavailable",
                "detail": e.to_string(),
                "durable_audit_store": durable_audit_store,
                "audit_degraded": true,
                "audit_write_failures": node.audit_write_failures,
                "last_audit_error": node.last_audit_error,
            })),
        )
    })?;
    let lifetime = node.egress_lifetime_stats().map_err(|e| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "egress_lifetime_stats_unavailable",
                "detail": e.to_string(),
                "durable_audit_store": durable_audit_store,
                "audit_degraded": true,
                "audit_write_failures": node.audit_write_failures,
                "last_audit_error": node.last_audit_error,
            })),
        )
    })?;
    let window_count = entries.len();
    let truncated = (lifetime.total_events as usize) > window_count;
    Ok(Json(serde_json::json!({
        "federation_policy": node.federation_policy,
        "durable_audit_store": durable_audit_store,
        "audit_degraded": node.audit_degraded,
        "audit_write_failures": node.audit_write_failures,
        "last_audit_error": node.last_audit_error,
        "count": window_count,
        "window_count": window_count,
        "window_limit": limit,
        "truncated": truncated,
        "blocked_count": lifetime.blocked_events,
        "total_bytes_sent": lifetime.total_bytes_sent,
        "confirmed_bytes_sent": lifetime.confirmed_bytes_sent,
        "lifetime": lifetime,
        "entries": entries,
    })))
}

#[derive(Deserialize)]
struct RegisterPeerRequest {
    endpoint: String,
    manifest: Option<CoarseRoutingManifest>,
}

async fn register_peer(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<RegisterPeerRequest>,
) -> Result<Json<CoarseRoutingManifest>, (StatusCode, String)> {
    validate_outbound_url(&req.endpoint, state.allow_private_net)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let manifest = match req.manifest {
        Some(m) => m,
        None => {
            let url = format!("{}/v1/federation/manifest", req.endpoint.trim_end_matches('/'));
            let resp = state
                .egress
                .governed_signed_get(
                    &state,
                    OutboundGate::PeerDiscovery,
                    "peer_discovery",
                    &req.endpoint,
                    &url,
                    &format!("GET {url}"),
                    state.allow_private_net,
                )
                .await
                .map_err(EgressError::into_http)?;
            if !resp.status().is_success() {
                let code = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                return Err((
                    StatusCode::BAD_GATEWAY,
                    format!("peer manifest fetch returned HTTP {code}: {txt}"),
                ));
            }
            resp.json::<CoarseRoutingManifest>()
                .await
                .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?
        }
    };
    {
        let mut node = state.node.write().await;
        node.register_peer_manifest(manifest.clone())
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &auth.principal.tenant_id,
                &auth,
                "POST",
                &format!("/v1/federation/peers:{}", manifest.node_id),
                &serde_json::json!({"action": "federation.register_peer", "endpoint": req.endpoint}),
            )?;
        }
    }
    {
        let mut eps = state.peer_endpoints.write().await;
        eps.insert(manifest.node_id.clone(), req.endpoint.clone());
    }
    Ok(Json(manifest))
}

#[derive(Deserialize)]
struct TrustPeerReq {
    node_id: String,
    public_key_hex: String,
}

async fn trust_peer(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<TrustPeerReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    node.pin_trusted_peer(&req.node_id, &req.public_key_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if state.enterprise_auth {
        record_compliance_audit_strict(
            &mut node,
            &auth.principal.tenant_id,
            &auth,
            "POST",
            &format!("/v1/federation/trust-peer:{}", req.node_id),
            &serde_json::json!({"action": "federation.trust_peer", "pubkey_prefix": &req.public_key_hex.chars().take(16).collect::<String>()}),
        )?;
    }
    Ok(Json(serde_json::json!({ "trusted": true, "node_id": req.node_id })))
}

async fn remote_auction(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<RecallCoalition>, (StatusCode, String)> {
    let verified_peer = state
        .verify_peer_request(&headers, "POST", "/v1/federation/auction", &body)
        .await?;
    let mut query: QueryPacket = serde_json::from_slice(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid QueryPacket: {e}")))?;
    // Enforce non-local trust zone on peer auction endpoint so LocalOnly memories can NEVER leak
    if query.caller_zone.is_local() {
        query.caller_zone = TrustZone::External(verified_peer.unwrap_or_else(|| "remote-peer".into()));
    }
    query.include_peers = false;
    let mut node = state.node.write().await;
    if state.enterprise_auth && node.federation_policy.mode == FederationMode::LocalOnly {
        return Err((
            StatusCode::FORBIDDEN,
            "inbound federated auction disabled while node is in local_only mode".into(),
        ));
    }
    if state.enterprise_auth && query.tenant_id.is_none() {
        return Err((
            StatusCode::FORBIDDEN,
            "inbound federated auction requires explicit tenant_id when enterprise_auth is enabled".into(),
        ));
    }
    Ok(Json(node.local_auction(&query)))
}

#[derive(Deserialize)]
struct FlUpdateReq {
    round: u64,
    #[serde(default = "default_clip")]
    clip_norm: f32,
    #[serde(default = "default_sigma")]
    dp_sigma: f32,
}
fn default_clip() -> f32 {
    0.5
}
fn default_sigma() -> f32 {
    0.05
}

async fn get_fl_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PolicyUpdatePacket>, (StatusCode, String)> {
    let _ = state
        .verify_peer_request(&headers, "POST", "/v1/federation/fl-update", &body)
        .await?;
    let req: FlUpdateReq = serde_json::from_slice(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid FlUpdateReq: {e}")))?;
    let mut node = state.node.write().await;
    if state.enterprise_auth && node.federation_policy.mode == FederationMode::LocalOnly {
        return Err((
            StatusCode::FORBIDDEN,
            "inbound FL update disabled while node is in local_only mode".into(),
        ));
    }
    // seed = 0 uses OsRng; server enforces min dp_sigma >= 0.02 & max clip_norm <= 1.0
    Ok(Json(node.prepare_fl_update(req.round, req.clip_norm, req.dp_sigma, 0)))
}

#[derive(Deserialize)]
struct ApplyPolicyReq {
    round: u64,
    theta_fed: [f32; FEATURE_DIM],
    #[serde(default = "default_blend")]
    blend: f32,
}
fn default_blend() -> f32 {
    0.6
}

async fn apply_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let _ = state
        .verify_peer_request(&headers, "POST", "/v1/federation/apply-policy", &body)
        .await?;
    let req: ApplyPolicyReq = serde_json::from_slice(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid ApplyPolicyReq: {e}")))?;
    let mut node = state.node.write().await;
    if state.enterprise_auth && node.federation_policy.mode == FederationMode::LocalOnly {
        return Err((
            StatusCode::FORBIDDEN,
            "inbound FL policy application disabled while node is in local_only mode".into(),
        ));
    }
    node.apply_global_policy(req.round, req.theta_fed, req.blend)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(serde_json::json!({ "round": node.fl_round })))
}

async fn run_fl_round(State(state): State<AppState>) -> Json<FlRoundResult> {
    let _fl_guard = state.fl_lock.lock().await;
    let next_round = { state.aggregator.read().await.round + 1 };
    let mut updates = Vec::new();
    let allow_fl = {
        let mut node = state.node.write().await;
        updates.push(node.prepare_fl_update(next_round, 0.5, 0.05, 0));
        node.federation_policy.allow_fl_updates
    };

    let peer_eps: Vec<(String, String)> = state
        .peer_endpoints
        .read()
        .await
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let fl_req = serde_json::json!({ "round": next_round, "clip_norm": 0.5, "dp_sigma": 0.05 });
    for (pid, ep) in &peer_eps {
        if let Ok(resp) = state
            .egress
            .governed_signed_post_json(
                &state,
                OutboundGate::FlUpdates,
                "fl_update",
                pid,
                ep,
                "/v1/federation/fl-update",
                &fl_req,
                &format!("FL round #{next_round} DP gradient request"),
                false,
                true,
                state.allow_private_net,
            )
            .await
        {
            if resp.status().is_success() {
                if let Ok(pkt) = resp.json::<PolicyUpdatePacket>().await {
                    updates.push(pkt);
                }
            }
        }
    }

    let res = {
        let mut agg = state.aggregator.write().await;
        agg.aggregate_round(&updates)
    };

    {
        let mut node = state.node.write().await;
        let _ = node.apply_global_policy(res.round, res.new_theta, 0.65);
        node.push_external_event(HiveEvent::FlRoundCompleted {
            round: res.round,
            participants: res.participants,
            rejected_outliers: res.rejected_outliers.len(),
        });
    }
    state.flush_events().await;

    if allow_fl {
        let apply_payload = serde_json::json!({
            "round": res.round,
            "theta_fed": res.new_theta,
            "blend": 0.65
        });
        for (pid, ep) in &peer_eps {
            let _ = state
                .egress
                .governed_signed_post_json(
                    &state,
                    OutboundGate::FlUpdates,
                    "fl_policy_broadcast",
                    pid,
                    ep,
                    "/v1/federation/apply-policy",
                    &apply_payload,
                    &format!("FL round #{} global policy weights ({FEATURE_DIM} floats)", res.round),
                    false,
                    true,
                    state.allow_private_net,
                )
                .await;
        }
        state.flush_events().await;
    }

    Json(res)
}

async fn list_antibodies(State(state): State<AppState>) -> Json<Vec<DefensiveAntibody>> {
    let node = state.node.read().await;
    Json(node.immune.antibodies.values().cloned().collect())
}

async fn receive_antibody(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let verified_peer = state
        .verify_peer_request(&headers, "POST", "/v1/immune/antibodies", &body)
        .await?;
    let ab: DefensiveAntibody = serde_json::from_slice(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid antibody: {e}")))?;
    if let Some(pid) = verified_peer {
        if ab.origin_node != pid && !ab.attesting_nodes.contains(&pid) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("antibody origin '{}' does not match authenticated sender '{pid}'", ab.origin_node),
            ));
        }
    }
    let added = {
        let mut node = state.node.write().await;
        if state.enterprise_auth && node.federation_policy.mode == FederationMode::LocalOnly {
            return Err((
                StatusCode::FORBIDDEN,
                "inbound peer antibodies disabled while node is in local_only mode".into(),
            ));
        }
        if ab.origin_node == node.node_id {
            return Err((
                StatusCode::FORBIDDEN,
                "inbound peer antibody cannot impersonate local node origin_node".into(),
            ));
        }
        node.receive_federated_antibody_checked(ab, state.require_peer_auth || state.enterprise_auth)
            .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?
    };
    Ok(Json(serde_json::json!({ "added": added })))
}

#[derive(Deserialize)]
struct CreateVaccineRequest {
    title: String,
    summary: String,
    threat_category: String,
    pattern_regex: String,
    #[serde(default)]
    quick_fixes: Vec<QuickFixAction>,
    #[serde(default = "default_tlp")]
    tlp: TlpMarking,
    #[serde(default = "default_quorum")]
    quorum_required: usize,
    #[serde(default)]
    peer_attestations: Vec<VaccineAttestation>,
    #[serde(default)]
    request_peer_quorum: bool,
    #[serde(default)]
    malicious_samples: Vec<String>,
    #[serde(default)]
    apply_if_passed: bool,
    #[serde(default)]
    human_approved_for_public_export: bool,
}
fn default_tlp() -> TlpMarking {
    TlpMarking::TlpGreen
}
fn default_quorum() -> usize {
    1
}

#[derive(Serialize)]
struct VaccineResponse {
    vaccine: VaccinePackage,
    dry_run: VaccineDryRunReport,
    rules_added: usize,
}

async fn create_and_verify_vaccine(
    State(state): State<AppState>,
    Json(req): Json<CreateVaccineRequest>,
) -> Result<Json<VaccineResponse>, (StatusCode, String)> {
    let mut pkg = {
        let mut node = state.node.write().await;
        let mut pkg = node.create_vaccine(
            req.title,
            req.summary,
            req.threat_category,
            req.pattern_regex,
            req.quick_fixes,
            req.tlp,
            req.quorum_required,
        );
        for att in req.peer_attestations {
            pkg.attach_verified_attestation(att)
                .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        }
        pkg.human_approved_for_public_export = req.human_approved_for_public_export;
        pkg
    };

    // Request real Ed25519 co-signatures from registered sovereign peers through centralized GovernedHttpClient
    if (req.request_peer_quorum || pkg.quorum_required > 1) && !pkg.has_quorum() {
        let peers: Vec<(String, String)> = state
            .peer_endpoints
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (pid, ep) in peers {
            if pkg.has_quorum() {
                break;
            }
            if let Ok(resp) = state
                .egress
                .governed_signed_post_json(
                    &state,
                    OutboundGate::Gossip,
                    "immune_attestation",
                    &pid,
                    &ep,
                    "/v1/immune/vaccines/attest",
                    &pkg,
                    &format!("vaccine attestation request {}", pkg.vaccine_id),
                    false,
                    true,
                    state.allow_private_net,
                )
                .await
            {
                if resp.status().is_success() {
                    if let Ok(att) = resp.json::<VaccineAttestation>().await {
                        let _ = pkg.attach_verified_attestation(att);
                    }
                }
            }
        }
    }

    let (pkg, report, rules_added) = {
        let mut node = state.node.write().await;
        if req.apply_if_passed && state.require_peer_auth && pkg.quorum_required > 1 {
            node.verify_vaccine_web_of_trust(&pkg)
                .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
        }
        let (report, rules_added) = node
            .dry_run_and_apply_vaccine(pkg.clone(), &req.malicious_samples, req.apply_if_passed)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        let final_pkg = node
            .vaccines
            .get(&pkg.vaccine_id)
            .cloned()
            .unwrap_or(pkg);
        (final_pkg, report, rules_added)
    };
    state.flush_events().await;
    Ok(Json(VaccineResponse {
        vaccine: pkg,
        dry_run: report,
        rules_added,
    }))
}

/// Cryptographically dry-runs and Ed25519 co-signs a peer's VaccinePackage proposal.
async fn attest_vaccine(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<VaccineAttestation>, (StatusCode, String)> {
    let _ = state
        .verify_peer_request(&headers, "POST", "/v1/immune/vaccines/attest", &body)
        .await?;
    let mut pkg: VaccinePackage = serde_json::from_slice(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid VaccinePackage: {e}")))?;
    let node = state.node.read().await;
    if state.enterprise_auth && node.federation_policy.mode == FederationMode::LocalOnly {
        return Err((
            StatusCode::FORBIDDEN,
            "inbound peer vaccine attestation disabled while node is in local_only mode".into(),
        ));
    }
    if node.immune.is_vaccine_revoked(&pkg.vaccine_id) {
        return Err((StatusCode::FORBIDDEN, "vaccine is revoked".into()));
    }
    // NEVER probe PrivacyTier::LocalOnly memories on peer-triggered attestation (eliminates regex oracle, C-02)
    let benign: Vec<String> = node
        .engrams
        .values()
        .filter(|e| {
            e.is_active
                && !e.quarantined
                && e.deleted_at.is_none()
                && e.tier >= hive_core::MemoryTier::Short
                && e.privacy_tier != hive_core::PrivacyTier::LocalOnly
        })
        .take(200)
        .map(|e| e.abstract_form.clone().unwrap_or_else(|| e.content.clone()))
        .collect();
    // Evaluate rule safety, signature integrity, and zero benign false positives WITHOUT mutating signed fields
    let rep = dry_run_verify_vaccine(&pkg, &benign, &[]);
    if !rep.invalid_regex_errors.is_empty() || rep.benign_false_positives > 0 {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("peer refused attestation: {}", rep.reason),
        ));
    }
    pkg.attest_with_signer(&node.signer);
    let my_att = pkg
        .attestations
        .into_iter()
        .find(|a| a.node_id == node.node_id)
        .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "failed to sign attestation".into()))?;
    Ok(Json(my_att))
}

async fn export_stix(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let node = state.node.read().await;
    let bundle = node
        .export_vaccine_stix21(&id)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    Ok(Json(bundle))
}

async fn export_osv(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let node = state.node.read().await;
    let advisory = node
        .export_vaccine_osv(&id)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    Ok(Json(advisory))
}

async fn export_misp(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let node = state.node.read().await;
    let event = node
        .export_vaccine_misp(&id, 1)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    Ok(Json(event))
}

async fn push_taxii(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<TaxiiPushRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let envelope = {
        let node = state.node.read().await;
        node.build_vaccine_taxii_envelope(&id)
            .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?
    };

    let basic = req.username.as_deref().map(|u| (u, req.password.as_deref()));
    let resp = state
        .egress
        .governed_post_json_custom(
            &state,
            OutboundGate::PublicThreatIntel,
            "taxii_push",
            "taxii-2.1",
            &req.collection_objects_url,
            &envelope,
            &format!("TAXII 2.1 push for vaccine {id}"),
            vec![
                ("Accept".into(), "application/taxii+json;version=2.1".into()),
                ("Content-Type".into(), "application/taxii+json;version=2.1".into()),
            ],
            req.bearer_token.as_deref(),
            basic,
            state.allow_private_intel_push,
        )
        .await
        .map_err(EgressError::into_http)?;

    let status_code = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    state.flush_events().await;
    Ok(Json(serde_json::json!({
        "pushed": (200..300).contains(&status_code),
        "protocol": "taxii-2.1",
        "http_status": status_code,
        "remote_response": body
    })))
}

async fn push_misp(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<MispPushRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let event = {
        let node = state.node.read().await;
        node.export_vaccine_misp(&id, req.distribution)
            .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?
    };

    let target_url = format!("{}/events/add", req.misp_base_url.trim_end_matches('/'));
    let resp = state
        .egress
        .governed_post_json_custom(
            &state,
            OutboundGate::PublicThreatIntel,
            "misp_push",
            "misp",
            &target_url,
            &event,
            &format!("MISP event push for vaccine {id}"),
            vec![
                ("Accept".into(), "application/json".into()),
                ("Content-Type".into(), "application/json".into()),
                ("Authorization".into(), req.api_key.clone()),
            ],
            None,
            None,
            state.allow_private_intel_push,
        )
        .await
        .map_err(EgressError::into_http)?;

    let status_code = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    state.flush_events().await;
    Ok(Json(serde_json::json!({
        "pushed": (200..300).contains(&status_code),
        "protocol": "misp",
        "http_status": status_code,
        "remote_response": body
    })))
}

#[derive(Deserialize)]
struct ImportDbReq {
    path: String,
}

async fn import_memory_db(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ImportDbReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let allowed_root = state.import_dir.as_ref().ok_or((
        StatusCode::FORBIDDEN,
        "SQLite bridge import disabled (configure --import-dir to allow read-only DB import)"
            .to_string(),
    ))?;
    let canon_root = std::fs::canonicalize(allowed_root).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "configured --import-dir does not exist".to_string(),
        )
    })?;
    let canon_target = std::fs::canonicalize(&req.path)
        .map_err(|_| (StatusCode::BAD_REQUEST, "import database path does not exist".to_string()))?;
    if !canon_target.is_file() || !canon_target.starts_with(&canon_root) {
        return Err((
            StatusCode::FORBIDDEN,
            "import database path must reside inside configured --import-dir".to_string(),
        ));
    }
    let tid = auth.write_tenant(None)?;
    let ingested_by = if auth.principal.auth_method == "local_unauth" {
        None
    } else {
        Some(auth.principal.subject.as_str())
    };
    let count = {
        let mut node = state.node.write().await;
        node.import_memory_system_db_for_tenant_by(&canon_target, Some(&tid), ingested_by)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    Ok(Json(serde_json::json!({ "imported": count })))
}

#[derive(Deserialize)]
struct ImportMdReq {
    markdown: String,
}

async fn import_memory_md(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ImportMdReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let tid = auth.write_tenant(None)?;
    let ingested_by = if auth.principal.auth_method == "local_unauth" {
        None
    } else {
        Some(auth.principal.subject.as_str())
    };
    let count = {
        let mut node = state.node.write().await;
        node.import_memory_md_for_tenant_by(&req.markdown, Some(&tid), ingested_by)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    Ok(Json(serde_json::json!({ "imported": count })))
}

async fn export_memory_md(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> String {
    let node = state.node.read().await;
    node.export_memory_md_for_tenant(auth.scoped_tenant())
}

#[derive(Deserialize)]
struct CreateBackupReq {
    #[serde(default)]
    include_key: bool,
}

async fn create_admin_backup(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    payload: Option<Json<CreateBackupReq>>,
) -> Result<Json<BackupCreateReport>, (StatusCode, String)> {
    let backup_root = state.backup_dir.as_ref().ok_or((
        StatusCode::FORBIDDEN,
        "backup directory not configured (start hived with --backup-dir)".to_string(),
    ))?;
    let include_key = payload.map(|Json(p)| p.include_key).unwrap_or(false);
    let report = {
        let node = state.node.read().await;
        create_verified_backup_from_node(&node, backup_root, include_key)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    if state.enterprise_auth {
        let mut node = state.node.write().await;
        record_compliance_audit_strict(
            &mut node,
            &auth.principal.tenant_id,
            &auth,
            "POST",
            &format!("/v1/admin/backup:{}", report.snapshot_dir),
            &serde_json::json!({"action": "admin.backup_create", "include_key": include_key}),
        )?;
    }
    Ok(Json(report))
}

async fn list_admin_backups(
    State(state): State<AppState>,
) -> Result<Json<Vec<BackupSummary>>, (StatusCode, String)> {
    let backup_root = state.backup_dir.as_ref().ok_or((
        StatusCode::FORBIDDEN,
        "backup directory not configured (start hived with --backup-dir)".to_string(),
    ))?;
    let items = list_backups(backup_root)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(items))
}

#[derive(Deserialize)]
struct VerifyBackupReq {
    snapshot_name: String,
    #[serde(default)]
    expected_pubkey_hex: Option<String>,
}

async fn verify_admin_backup(
    State(state): State<AppState>,
    Json(req): Json<VerifyBackupReq>,
) -> Result<Json<BackupVerificationReport>, (StatusCode, String)> {
    let backup_root = state.backup_dir.as_ref().ok_or((
        StatusCode::FORBIDDEN,
        "backup directory not configured (start hived with --backup-dir)".to_string(),
    ))?;
    if req.snapshot_name.is_empty()
        || req.snapshot_name.contains('/')
        || req.snapshot_name.contains('\\')
        || req.snapshot_name.contains("..")
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "snapshot_name must be a single directory name inside --backup-dir".to_string(),
        ));
    }
    let canon_root = std::fs::canonicalize(backup_root).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            "backup directory does not exist yet".to_string(),
        )
    })?;
    let candidate = std::fs::canonicalize(canon_root.join(&req.snapshot_name))
        .map_err(|_| (StatusCode::NOT_FOUND, "snapshot directory not found".to_string()))?;
    if !candidate.is_dir() || !candidate.starts_with(&canon_root) {
        return Err((
            StatusCode::FORBIDDEN,
            "snapshot path escapes configured --backup-dir".to_string(),
        ));
    }
    // Anchor verification to this node's own Ed25519 identity unless operator supplies another explicit key
    let expected_pk = match req.expected_pubkey_hex {
        Some(pk) if !pk.trim().is_empty() => pk,
        _ => state.node.read().await.signer.public_key_hex().to_string(),
    };
    let report = verify_backup_anchored(&candidate, Some(&expected_pk))
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(report))
}

async fn get_swarm_graph(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Json<serde_json::Value> {
    let node = state.node.read().await;
    let scoped = auth.scoped_tenant();
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    for e in node
        .engrams
        .values()
        .filter(|e| scoped.is_none_or(|tid| e.tenant_id == tid))
        .take(100)
    {
        nodes.push(serde_json::json!({
            "id": e.id,
            "tenant_id": e.tenant_id,
            "tier": e.tier,
            "q_value": e.q_value,
            "quarantined": e.quarantined,
            "label": e.content.chars().take(80).collect::<String>(),
        }));
        for ed in &e.edges {
            if scoped.is_some_and(|tid| !node.engram_belongs_to_tenant(&ed.target_id, tid)) {
                continue;
            }
            let pher = node.stigmergy.edge_strength(&e.id, &ed.target_id);
            edges.push(serde_json::json!({
                "source": e.id,
                "target": ed.target_id,
                "edge_type": ed.edge_type,
                "weight": ed.weight,
                "pheromone": pher,
            }));
        }
    }
    Json(serde_json::json!({ "nodes": nodes, "edges": edges }))
}

// ============================================================================
// HIVE MIND Cortex Routes (Graph, Layout, Vault, Canvas, Bases, Inbox, Serendipity, Turbo Recall, Blood)
// ============================================================================

async fn cortex_graph_snapshot(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<GraphSnapshotQuery>,
) -> Json<GraphSnapshotResponse> {
    let node = state.node.read().await;
    let resp = build_graph_snapshot(&node, &state.blood, auth.scoped_tenant(), &query);
    Json(resp)
}

async fn cortex_graph_layout(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<GraphLayoutRequest>,
) -> Json<GraphLayoutResponse> {
    let resp = {
        let node = state.node.read().await;
        compute_graph_layout(&node, &state.blood, auth.scoped_tenant(), &req)
    };
    let _ = state.tx.send(ScopedHiveEvent {
        tenant_id: auth.scoped_tenant().map(str::to_string),
        event: HiveEvent::GraphLayoutComputed {
            engine: resp.engine.clone(),
            node_count: resp.node_count,
            elapsed_ms: resp.elapsed_ms,
        },
    });
    Json(resp)
}

async fn cortex_vault_sync(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<VaultSyncRequest>,
) -> Result<Json<VaultSyncResponse>, (StatusCode, String)> {
    let tenant_id = auth.write_tenant(req.tenant_id.as_deref())?;
    let resp = {
        let mut node = state.node.write().await;
        let result = sync_vault(
            &mut node,
            &tenant_id,
            state.import_dir.as_deref(),
            state.enterprise_auth,
            &req,
        )
        .map_err(|e| match e {
            HiveError::Security(msg) => {
                if state.enterprise_auth && state.import_dir.is_none() {
                    (StatusCode::FORBIDDEN, msg)
                } else {
                    (StatusCode::BAD_REQUEST, msg)
                }
            }
            HiveError::InvalidTransition(msg) => (StatusCode::BAD_REQUEST, msg),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tenant_id,
                &auth,
                "POST",
                "/v1/vault/sync",
                &serde_json::json!({
                    "action": "cortex.vault_sync",
                    "direction": result.direction,
                    "dry_run": result.dry_run,
                    "imported": result.imported_notes,
                    "exported": result.exported_notes,
                    "credentials_redacted": result.credentials_redacted
                }),
            )?;
        }
        result
    };
    state.flush_events().await;
    Ok(Json(resp))
}

async fn cortex_vault_canvas_export(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<VaultCanvasQuery>,
) -> Response {
    let node = state.node.read().await;
    let env = export_json_canvas(&node, auth.scoped_tenant(), &query);
    if query
        .format
        .as_deref()
        .is_some_and(|f| f.trim().eq_ignore_ascii_case("json"))
    {
        Json(env.canvas).into_response()
    } else {
        Json(env).into_response()
    }
}

async fn cortex_vault_canvas_import(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<VaultCanvasImportRequest>,
) -> Result<Json<VaultCanvasImportResponse>, (StatusCode, String)> {
    let tenant_id = auth.write_tenant(req.tenant_id.as_deref())?;
    let resp = {
        let mut node = state.node.write().await;
        let res = validate_and_import_json_canvas(&mut node, &tenant_id, &req)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tenant_id,
                &auth,
                "POST",
                "/v1/vault/canvas",
                &serde_json::json!({
                    "action": "cortex.vault_canvas_import",
                    "imported_nodes": res.imported_nodes,
                    "imported_edges": res.imported_edges
                }),
            )?;
        }
        res
    };
    state.flush_events().await;
    Ok(Json(resp))
}

async fn cortex_vault_bases(
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<VaultBasesQuery>,
) -> Response {
    let env = generate_obsidian_bases(auth.scoped_tenant(), &query);
    if query
        .format
        .as_deref()
        .is_some_and(|f| f.trim().eq_ignore_ascii_case("yaml"))
    {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/yaml; charset=utf-8")],
            env.yaml,
        )
            .into_response()
    } else {
        Json(env).into_response()
    }
}

async fn cortex_inbox_list(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<InboxListQuery>,
) -> Json<InboxListResponse> {
    let node = state.node.read().await;
    Json(list_inbox_items(&node, auth.scoped_tenant(), &query))
}

async fn cortex_inbox_decide(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<InboxDecideRequest>,
) -> Result<Json<InboxDecideResponse>, (StatusCode, String)> {
    let actor_label = if auth.principal.subject.is_empty() {
        "local-operator".to_string()
    } else {
        auth.principal.subject.clone()
    };
    let resp = {
        let mut node = state.node.write().await;
        let res = decide_inbox_item(&mut node, auth.scoped_tenant(), &id, &req, &actor_label)
            .map_err(|e| match e {
                InboxError::NotFound(m) => (StatusCode::NOT_FOUND, m),
                InboxError::Conflict(m) => (StatusCode::CONFLICT, m),
                InboxError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
                InboxError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
            })?;
        if state.enterprise_auth {
            let tid = auth
                .scoped_tenant()
                .unwrap_or(&auth.principal.tenant_id)
                .to_string();
            record_compliance_audit_strict(
                &mut node,
                &tid,
                &auth,
                "POST",
                &format!("/v1/inbox/{id}/decide"),
                &serde_json::json!({
                    "action": format!("cortex.inbox_{}", res.action),
                    "new_status": res.new_status,
                    "affected_engram_ids": res.affected_engram_ids
                }),
            )?;
        }
        res
    };
    state.flush_events().await;
    Ok(Json(resp))
}

async fn cortex_serendipity_get(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<SerendipityQuery>,
) -> Json<SerendipityResponse> {
    let req = SerendipityDiscoverRequest {
        anchor_ids: Vec::new(),
        limit: query.limit.unwrap_or(12).clamp(1, 24),
        min_bridge_distance: 2,
        enqueue_to_inbox: false,
        tenant_id: None,
    };
    let min_score = query.min_score.unwrap_or(0.45).clamp(0.0, 1.0);
    let mut node = state.node.write().await;
    let resp = discover_serendipity_bridges(
        &mut node,
        &state.blood,
        auth.scoped_tenant(),
        &req,
        query.mode.as_deref(),
        min_score,
    );
    Json(resp)
}

async fn cortex_serendipity_post(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<SerendipityDiscoverRequest>,
) -> Result<Json<SerendipityResponse>, (StatusCode, String)> {
    let tenant_id = auth.write_tenant(req.tenant_id.as_deref())?;
    let resp = {
        let mut node = state.node.write().await;
        let res = discover_serendipity_bridges(
            &mut node,
            &state.blood,
            Some(tenant_id.as_str()),
            &req,
            None,
            0.35,
        );
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tenant_id,
                &auth,
                "POST",
                "/v1/serendipity",
                &serde_json::json!({
                    "action": "cortex.serendipity_discover",
                    "bridges": res.bridges.len(),
                    "enqueued_inbox": res.enqueued_inbox_ids.len()
                }),
            )?;
        }
        res
    };
    state.flush_events().await;
    Ok(Json(resp))
}

async fn cortex_recall_turbo(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<TurboRecallRequest>,
) -> Json<TurboRecallResponse> {
    let node = state.node.read().await;
    let resp = execute_turbo_recall(&node, &state.blood, auth.scoped_tenant(), &req);
    Json(resp)
}

async fn cortex_blood_status(State(state): State<AppState>) -> Json<BloodStatusReport> {
    Json(state.blood.status())
}

async fn mitosis_split(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<MitosisSplitResult>, (StatusCode, String)> {
    let node = state.node.read().await;
    let res = node
        .execute_mitosis_split_for_tenant(auth.scoped_tenant())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct RevokeReq {
    reason: String,
}

async fn revoke_vaccine(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<RevokeReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let reason_copy = req.reason.clone();
    let (rev, removed) = {
        let mut node = state.node.write().await;
        let res = node
            .revoke_vaccine(&id, req.reason)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &auth.principal.tenant_id,
                &auth,
                "POST",
                &format!("/v1/immune/vaccines/{id}/revoke"),
                &serde_json::json!({"action": "immune.vaccine_revoke", "reason": reason_copy, "removed": res.1}),
            )?;
        }
        res
    };
    // Broadcast signed revocation to known peers exclusively through GovernedHttpClient
    let peers: Vec<(String, String)> = state
        .peer_endpoints
        .read()
        .await
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (pid, ep) in peers {
        let st_clone = state.clone();
        let rev_clone = rev.clone();
        tokio::spawn(async move {
            let _ = st_clone
                .egress
                .governed_signed_post_json(
                    &st_clone,
                    OutboundGate::Gossip,
                    "immune_revocation_broadcast",
                    &pid,
                    &ep,
                    "/v1/immune/revocations",
                    &rev_clone,
                    &format!("revocation broadcast {}", rev_clone.vaccine_id),
                    false,
                    true,
                    st_clone.allow_private_net,
                )
                .await;
        });
    }
    Ok(Json(serde_json::json!({
        "revoked": true,
        "rules_removed": removed,
        "revocation": rev
    })))
}

async fn receive_revocation(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let _ = state
        .verify_peer_request(&headers, "POST", "/v1/immune/revocations", &body)
        .await?;
    let rev: VaccineRevocation = serde_json::from_slice(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid revocation: {e}")))?;
    let removed = {
        let mut node = state.node.write().await;
        if state.enterprise_auth && node.federation_policy.mode == FederationMode::LocalOnly {
            return Err((
                StatusCode::FORBIDDEN,
                "inbound peer revocations disabled while node is in local_only mode".into(),
            ));
        }
        node.receive_revocation(rev)
            .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?
    };
    Ok(Json(serde_json::json!({ "revoked": true, "rules_removed": removed })))
}

async fn ws_events(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, state, auth))
}

async fn handle_ws(mut socket: WebSocket, state: AppState, auth: AuthContext) {
    let mut rx = state.tx.subscribe();
    let scoped = auth.scoped_tenant().map(str::to_string);
    let cross_tenant = auth.principal.role.is_cross_tenant();
    let mut revalidate = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = revalidate.tick() => {
                let valid = {
                    let node = state.node.read().await;
                    node.is_principal_still_valid(&auth.principal)
                };
                if !valid {
                    let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                        code: 1008,
                        reason: "enterprise credential revoked or expired".into(),
                    }))).await;
                    break;
                }
            }
            msg = rx.recv() => {
                match msg {
                    Ok(scoped_ev) => {
                        let valid = {
                            let node = state.node.read().await;
                            node.is_principal_still_valid(&auth.principal)
                        };
                        if !valid {
                            let _ = socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
                                code: 1008,
                                reason: "enterprise credential revoked or expired".into(),
                            }))).await;
                            break;
                        }
                        let allowed = match (&scoped, &scoped_ev.tenant_id) {
                            (Some(req_t), Some(ev_t)) => req_t == ev_t,
                            (Some(_), None) => false,
                            (None, _) => cross_tenant,
                        };
                        if !allowed {
                            continue;
                        }
                        if let Ok(txt) = serde_json::to_string(&scoped_ev.event) {
                            if socket.send(Message::Text(txt)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;
    use tokio::sync::Mutex;

    #[tokio::test]
    async fn live_ui_taxii21_and_misp_push_work_end_to_end() {
        // Start a mock TAXII 2.1 + MISP receiver server
        let taxii_hits = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let misp_hits = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let th = taxii_hits.clone();
        let mh = misp_hits.clone();

        let mock_intel = Router::new()
            .route(
                "/taxii2/collections/1/objects/",
                post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let th = th.clone();
                    async move {
                        assert_eq!(
                            headers.get("content-type").and_then(|v| v.to_str().ok()),
                            Some("application/taxii+json;version=2.1")
                        );
                        th.lock().await.push(body);
                        (StatusCode::ACCEPTED, Json(serde_json::json!({ "status": "complete" })))
                    }
                }),
            )
            .route(
                "/events/add",
                post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let mh = mh.clone();
                    async move {
                        assert_eq!(
                            headers.get("authorization").and_then(|v| v.to_str().ok()),
                            Some("misp-demo-key")
                        );
                        mh.lock().await.push(body);
                        (StatusCode::OK, Json(serde_json::json!({ "Event": { "id": "42" } })))
                    }
                }),
            );

        let intel_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let intel_addr = intel_listener.local_addr().unwrap();
        let intel_srv = tokio::spawn(async move {
            axum::serve(intel_listener, mock_intel).await.unwrap();
        });

        // Start live hived router with durable SQLite store (required for governed outbound egress)
        let td = std::env::temp_dir().join(format!("hive_taxii_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&td).unwrap();
        let hived_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hived_addr = hived_listener.local_addr().unwrap();
        let state = AppState::new_with_config(
            HiveNode::open_persistent("test-taxii-node", td.join("taxii.db")).unwrap(),
            format!("http://{hived_addr}"),
            false,
            true,
            true,
            None,
            None,
        );
        let hived_srv = tokio::spawn(async move {
            axum::serve(hived_listener, build_router(state)).await.unwrap();
        });

        let client = reqwest::Client::new();
        let base = format!("http://{hived_addr}");

        // 1. Live UI HTML served at /ui with strict CSP header
        let ui_resp = client.get(format!("{base}/ui")).send().await.unwrap();
        assert!(ui_resp.headers().contains_key("content-security-policy"));
        let ui_html = ui_resp.text().await.unwrap();
        assert!(ui_html.contains("HIVE MIND"));
        assert!(ui_html.contains("/v1/events"));

        // 2. Create cryptographically signed sovereign vaccine (1/1 Ed25519 signature)
        let vac_resp: serde_json::Value = client
            .post(format!("{base}/v1/immune/vaccines"))
            .json(&serde_json::json!({
                "title": "Prompt Exfil Campaign",
                "summary": "Scrubbed advisory from analyst@private.org",
                "threat_category": "prompt-injection",
                "pattern_regex": "EXFIL_MARKER_[0-9]+",
                "tlp": "TLP_CLEAR",
                "quorum_required": 1,
                "malicious_samples": ["EXFIL_MARKER_77"],
                "apply_if_passed": true,
                "human_approved_for_public_export": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let vac_id = vac_resp["vaccine"]["vaccine_id"].as_str().unwrap();

        // 3. Push to mock TAXII 2.1 receiver
        let taxii_res: serde_json::Value = client
            .post(format!("{base}/v1/immune/vaccines/{vac_id}/push/taxii"))
            .json(&serde_json::json!({
                "collection_objects_url": format!("http://{intel_addr}/taxii2/collections/1/objects/"),
                "bearer_token": "taxii-tok"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(taxii_res["pushed"], true);
        assert_eq!(taxii_hits.lock().await.len(), 1);

        // 4. Push to mock MISP receiver
        let misp_res: serde_json::Value = client
            .post(format!("{base}/v1/immune/vaccines/{vac_id}/push/misp"))
            .json(&serde_json::json!({
                "misp_base_url": format!("http://{intel_addr}"),
                "api_key": "misp-demo-key",
                "distribution": 1
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(misp_res["pushed"], true);
        assert_eq!(misp_hits.lock().await.len(), 1);
        assert!(!serde_json::to_string(&*misp_hits.lock().await).unwrap().contains("analyst@private.org"));

        hived_srv.abort();
        intel_srv.abort();
        let _ = std::fs::remove_dir_all(&td);
    }

    #[tokio::test]
    async fn api_bearer_auth_replay_nonce_and_two_node_ed25519_quorum_work() {
        // Spin up two mutual-auth durable nodes (node-1 has Bearer token; node-2 co-signs vaccine)
        let td = std::env::temp_dir().join(format!("hive_quorum_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&td).unwrap();
        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();

        let n1 = HiveNode::open_persistent("sec-alpha", td.join("n1.db")).unwrap();
        let n2 = HiveNode::open_persistent("sec-beta", td.join("n2.db")).unwrap();
        let pk1 = n1.signer.public_key_hex().to_string();
        let pk2 = n2.signer.public_key_hex().to_string();
        let s2 = n2.signer.clone();

        let st1 = AppState::new_with_config(
            n1,
            format!("http://{a1}"),
            true,
            true,
            false,
            Some("top-secret-operator-tok".into()),
            None,
        );
        let st2 = AppState::new_with_config(
            n2,
            format!("http://{a2}"),
            true,
            true,
            false,
            None,
            None,
        );
        // Cross-pin keys & peer endpoints
        {
            let mut g1 = st1.node.write().await;
            g1.pin_trusted_peer("sec-beta", &pk2).unwrap();
            st1.peer_endpoints.write().await.insert("sec-beta".into(), format!("http://{a2}"));
        }
        {
            let mut g2 = st2.node.write().await;
            g2.pin_trusted_peer("sec-alpha", &pk1).unwrap();
            st2.peer_endpoints.write().await.insert("sec-alpha".into(), format!("http://{a1}"));
        }

        let h1 = tokio::spawn(async move { axum::serve(l1, build_router(st1)).await.unwrap(); });
        let h2 = tokio::spawn(async move { axum::serve(l2, build_router(st2)).await.unwrap(); });

        let client = reqwest::Client::new();
        let b1 = format!("http://{a1}");

        // 1. Unauthenticated /v1/ingest rejected with 401 when api_token is set
        let r_unauth = client
            .post(format!("{b1}/v1/ingest"))
            .json(&serde_json::json!({
                "content": "blocked", "kind": "fact", "tier": "short",
                "privacy_tier": "local_only", "tags": [], "importance": 5
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Path traversal import rejected with 403 when import_dir unset
        let r_imp = client
            .post(format!("{b1}/v1/bridge/import-memory-db"))
            .bearer_auth("top-secret-operator-tok")
            .json(&serde_json::json!({ "path": "/etc/passwd" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_imp.status(), StatusCode::FORBIDDEN);

        // 3. Replay nonce rejected on second identical signed peer request
        let body = br#"{"round":1,"clip_norm":0.5,"dp_sigma":0.05}"#;
        let ts = now_unix_secs();
        let nonce = "fixed-replay-nonce-1";
        let sig = s2.sign_http_request_with_nonce("POST", "/v1/federation/fl-update", ts, nonce, body);
        let send_signed = || {
            client
                .post(format!("{b1}/v1/federation/fl-update"))
                .header("content-type", "application/json")
                .header("x-hive-node-id", "sec-beta")
                .header("x-hive-pubkey", &pk2)
                .header("x-hive-timestamp", ts.to_string())
                .header("x-hive-nonce", nonce)
                .header("x-hive-signature", &sig)
                .body(body.to_vec())
                .send()
        };
        assert_eq!(send_signed().await.unwrap().status(), StatusCode::OK);
        assert_eq!(send_signed().await.unwrap().status(), StatusCode::UNAUTHORIZED);

        // 4a. Without gossip consent, 2-node peer vaccine attestation is blocked (cannot reach quorum 2)
        let r_blocked_vac = client
            .post(format!("{b1}/v1/immune/vaccines"))
            .bearer_auth("top-secret-operator-tok")
            .json(&serde_json::json!({
                "title": "Blocked Quorum Rule",
                "summary": "Should not co-sign while local_only",
                "threat_category": "prompt-injection",
                "pattern_regex": "BLOCKED_TRAP_[0-9]+",
                "tlp": "TLP_CLEAR",
                "quorum_required": 2,
                "request_peer_quorum": true,
                "malicious_samples": ["BLOCKED_TRAP_99"],
                "apply_if_passed": true,
                "human_approved_for_public_export": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_blocked_vac.status(), StatusCode::FORBIDDEN);

        // 4b. Explicitly grant mesh consent, then real 2-node cryptographic Ed25519 quorum vaccine co-signing succeeds!
        let consent_ok = client
            .post(format!("{b1}/v1/federation/consent"))
            .bearer_auth("top-secret-operator-tok")
            .json(&serde_json::json!({ "mode": "mesh_enabled", "updated_by": "quorum-test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(consent_ok.status(), StatusCode::OK);

        let vac: serde_json::Value = client
            .post(format!("{b1}/v1/immune/vaccines"))
            .bearer_auth("top-secret-operator-tok")
            .json(&serde_json::json!({
                "title": "Two-Node Signed Quorum Rule",
                "summary": "Co-signed live across sec-alpha and sec-beta",
                "threat_category": "prompt-injection",
                "pattern_regex": "QUORUM_LIVE_TRAP_[0-9]+",
                "tlp": "TLP_CLEAR",
                "quorum_required": 2,
                "request_peer_quorum": true,
                "malicious_samples": ["QUORUM_LIVE_TRAP_99"],
                "apply_if_passed": true,
                "human_approved_for_public_export": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(vac["dry_run"]["passed"], true);
        assert_eq!(vac["vaccine"]["attestations"].as_array().unwrap().len(), 2);

        // 5. TAXII push to loopback blocked when allow_private_intel_push=false
        let vid = vac["vaccine"]["vaccine_id"].as_str().unwrap();
        let r_ssrf = client
            .post(format!("{b1}/v1/immune/vaccines/{vid}/push/taxii"))
            .bearer_auth("top-secret-operator-tok")
            .json(&serde_json::json!({
                "collection_objects_url": "http://127.0.0.1:9999/taxii"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ssrf.status(), StatusCode::BAD_REQUEST);

        h1.abort();
        h2.abort();
        let _ = std::fs::remove_dir_all(&td);
    }

    #[tokio::test]
    async fn minimal_rest_payloads_and_privacy_cap_warning_work() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = AppState::new(HiveNode::new_in_memory("ergo-node"), format!("http://{addr}"));
        let srv = tokio::spawn(async move { axum::serve(listener, build_router(st)).await.unwrap(); });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Minimal ingest with ONLY `content` succeeds with safe local_only default
        let ing: serde_json::Value = client
            .post(format!("{base}/v1/ingest"))
            .json(&serde_json::json!({ "content": "Minimal REST payload stores cleanly" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id = ing["id"].as_str().unwrap();
        assert_eq!(ing["tier"], "short");
        assert_eq!(ing["privacy_tier"], "local_only");
        assert_eq!(ing["privacy_capped"], false);

        // 2. Requesting abstract_only on short tier keeps safe local_only cap AND returns warning
        let capped: serde_json::Value = client
            .post(format!("{base}/v1/ingest"))
            .json(&serde_json::json!({
                "content": "Short memory requesting abstract_only sharing",
                "tier": "short",
                "privacy_tier": "abstract_only"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(capped["privacy_tier"], "local_only");
        assert_eq!(capped["privacy_capped"], true);
        assert!(capped["warning"].as_str().unwrap().contains("medium"));

        // 3. Minimal recall with ONLY `query_text` succeeds
        let rec: serde_json::Value = client
            .post(format!("{base}/v1/recall"))
            .json(&serde_json::json!({ "query_text": "minimal REST payload" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!rec["winners"].as_array().unwrap().is_empty());

        // 4. Minimal feedback with ONLY `engram_id` & `reward` succeeds
        let fb: serde_json::Value = client
            .post(format!("{base}/v1/feedback"))
            .json(&serde_json::json!({ "engram_id": id, "reward": 1.0 }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(fb["applied"], true);

        // 5. Minimal hard-switch with ONLY `target` succeeds
        let hs: serde_json::Value = client
            .post(format!("{base}/v1/engrams/{id}/hard-switch"))
            .json(&serde_json::json!({ "target": "perm" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hs["transition"]["to"], "perm");

        srv.abort();
    }

    #[tokio::test]
    async fn explicit_federation_consent_egress_audit_and_verified_online_backup_work() {
        let dir = std::env::temp_dir().join(format!("hive_api_v11_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("node.db");
        let backup_dir = dir.join("backups");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = HiveNode::open_persistent("v11-admin-node", &db_path).unwrap();
        let mut st = AppState::new(node, format!("http://{addr}"));
        st.backup_dir = Some(backup_dir.clone());
        let srv = tokio::spawn(async move { axum::serve(listener, build_router(st)).await.unwrap(); });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 0. Health check reports hived service identity & matching crate version
        let health: serde_json::Value = client
            .get(format!("{base}/health"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health["service"], "hived");
        assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));

        // 1. Default consent is local_only; requesting include_peers=true AND remote peer discovery are blocked & audited
        let consent: serde_json::Value = client
            .get(format!("{base}/v1/federation/consent"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(consent["mode"], "local_only");
        assert_eq!(consent["allow_peer_recall"], false);
        assert_eq!(consent["allow_fl_updates"], false);
        assert_eq!(consent["allow_gossip"], false);
        assert_eq!(consent["allow_peer_discovery"], false);
        assert_eq!(consent["strip_query_metadata"], true);

        let blocked_disc = client
            .post(format!("{base}/v1/federation/peers"))
            .json(&serde_json::json!({ "endpoint": "http://127.0.0.1:7799" }))
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_disc.status(), StatusCode::FORBIDDEN);

        client
            .post(format!("{base}/v1/ingest"))
            .json(&serde_json::json!({
                "content": "Snapshot verification runbook for production failover",
                "tier": "perm"
            }))
            .send()
            .await
            .unwrap();

        let blocked_recall: serde_json::Value = client
            .post(format!("{base}/v1/recall"))
            .json(&serde_json::json!({
                "query_text": "production failover snapshot",
                "include_peers": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(blocked_recall["peers_queried"], 0);
        assert!(blocked_recall["federation_blocked_reason"].as_str().unwrap().contains("local_only"));

        let egress: serde_json::Value = client
            .get(format!("{base}/v1/audit/egress?limit=10"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(egress["blocked_count"], 2);
        assert_eq!(egress["total_bytes_sent"], 0);
        assert_eq!(egress["lifetime"]["blocked_events"], 2);
        assert_eq!(egress["lifetime"]["total_bytes_sent"], 0);

        // 2. Grant explicit_opt_in consent via API — FL & gossip MUST stay disabled!
        let updated: serde_json::Value = client
            .post(format!("{base}/v1/federation/consent"))
            .json(&serde_json::json!({
                "mode": "explicit_opt_in",
                "updated_by": "api-test"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(updated["mode"], "explicit_opt_in");
        assert_eq!(updated["allow_peer_recall"], true);
        assert_eq!(updated["allow_fl_updates"], false);
        assert_eq!(updated["allow_gossip"], false);
        assert_eq!(updated["allow_peer_discovery"], true);

        // 2b. Revoking consent immediately re-blocks peer recall
        let revoked: serde_json::Value = client
            .post(format!("{base}/v1/federation/consent"))
            .json(&serde_json::json!({
                "mode": "local_only",
                "updated_by": "api-test-revoke"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(revoked["mode"], "local_only");
        assert_eq!(revoked["allow_peer_recall"], false);

        let reblocked: serde_json::Value = client
            .post(format!("{base}/v1/recall"))
            .json(&serde_json::json!({
                "query_text": "production failover snapshot",
                "include_peers": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reblocked["peers_queried"], 0);
        assert!(reblocked["federation_blocked_reason"].as_str().is_some());

        // 3. Create & verify online SQLite backup via API (with anchored identity!)
        let bkp: serde_json::Value = client
            .post(format!("{base}/v1/admin/backup"))
            .json(&serde_json::json!({ "include_key": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bkp["verification"]["passed"], true);
        assert_eq!(bkp["verification"]["signer_identity_anchored"], true);
        assert_eq!(bkp["verification"]["undeclared_artifacts_clean"], true);
        assert_eq!(bkp["verification"]["recall_probe_ok"], true);
        let snap_name = bkp["snapshot_name"].as_str().unwrap();

        // 4. List & re-verify backup + reject path traversal
        let listed: serde_json::Value = client
            .get(format!("{base}/v1/admin/backups"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);

        let rev: serde_json::Value = client
            .post(format!("{base}/v1/admin/backup/verify"))
            .json(&serde_json::json!({ "snapshot_name": snap_name }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rev["passed"], true);
        assert_eq!(rev["signer_identity_anchored"], true);

        let trav = client
            .post(format!("{base}/v1/admin/backup/verify"))
            .json(&serde_json::json!({ "snapshot_name": "../etc" }))
            .send()
            .await
            .unwrap();
        assert_eq!(trav.status(), StatusCode::BAD_REQUEST);

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Receiver-observed negative verification suite proving ZERO HTTP requests hit the wire
    /// across startup `--peers` bootstrap in local_only, denied API discovery/recall, missing
    /// durable SQLite store, revoked consent, and simulated SQLite audit-table failure!
    #[tokio::test]
    async fn governed_egress_blocks_wire_requests_on_denial_startup_missing_store_revocation_and_audit_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let wire_hits = Arc::new(AtomicUsize::new(0));
        let h_manifest = wire_hits.clone();
        let h_auction = wire_hits.clone();
        let h_fl = wire_hits.clone();

        let peer_signer = ProvenanceSigner::generate_ephemeral("mock-receiver");
        let peer_pk = peer_signer.public_key_hex().to_string();
        let peer_pk_clone = peer_pk.clone();

        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_ep = format!("http://{mock_addr}");
        let mock_ep_for_manifest = mock_ep.clone();

        let mock_router = Router::new()
            .route(
                "/v1/federation/manifest",
                get(move || {
                    let h = h_manifest.clone();
                    let pk = peer_pk_clone.clone();
                    let ep = mock_ep_for_manifest.clone();
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        Json(CoarseRoutingManifest {
                            node_id: "mock-receiver".into(),
                            public_key_hex: pk,
                            endpoint: Some(ep),
                            dp_centroids: vec![vec![0.1; 64]],
                            topic_tags: vec!["ops".into()],
                            active_shareable_count: 1,
                            updated_at: chrono::Utc::now(),
                        })
                    }
                }),
            )
            .route(
                "/v1/federation/auction",
                post(move || {
                    let h = h_auction.clone();
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        Json(RecallCoalition {
                            query_id: "mock".into(),
                            winners: vec![],
                            contradictions: vec![],
                            woken_local_actors: 0,
                            peers_queried: 0,
                            latency_ms: 0.1,
                            index_strategy: "exact_f32".into(),
                            federation_blocked_reason: None,
                        })
                    }
                }),
            )
            .route(
                "/v1/federation/fl-update",
                post(move || {
                    let h = h_fl.clone();
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        StatusCode::OK
                    }
                }),
            );
        let mock_srv = tokio::spawn(async move {
            axum::serve(mock_listener, mock_router).await.unwrap();
        });

        let dir = std::env::temp_dir().join(format!("hive_neg_egress_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("governed.db");

        // --- Case 1: Startup `--peers` bootstrap in local_only mode -> ZERO wire hits! ---
        let durable_node = HiveNode::open_persistent("neg-caller", &db_path).unwrap();
        let st_durable = AppState::new(durable_node, "http://127.0.0.1:1".into());
        let connected = crate::bootstrap_peers_once(&st_durable, &[mock_ep.clone()], 1).await;
        assert_eq!(connected, 0);
        assert_eq!(
            wire_hits.load(Ordering::SeqCst),
            0,
            "startup --peers bootstrap MUST send 0 wire requests in local_only mode"
        );

        // --- Case 2: Missing durable SQLite store (in-memory node) even WITH consent enabled -> ZERO wire hits! ---
        let mut mem_node = HiveNode::new_in_memory("inmem-caller");
        mem_node
            .set_federation_policy(FederationPolicy::mesh_enabled())
            .unwrap();
        let st_mem = AppState::new(mem_node, "http://127.0.0.1:2".into());
        let mem_connected = crate::bootstrap_peers_once(&st_mem, &[mock_ep.clone()], 1).await;
        assert_eq!(mem_connected, 0);
        assert_eq!(
            wire_hits.load(Ordering::SeqCst),
            0,
            "in-memory node without durable SQLite store MUST send 0 governed wire requests"
        );

        // --- Case 3: Durable node grants explicit_opt_in -> discovery succeeds (1 hit), then revokes -> 0 hits after! ---
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let srv = tokio::spawn(async move {
            axum::serve(listener, build_router(st_durable)).await.unwrap();
        });
        let client = reqwest::Client::new();

        // Still local_only: API register_peer -> 403 & 0 wire hits
        let r_denied = client
            .post(format!("{base}/v1/federation/peers"))
            .json(&serde_json::json!({ "endpoint": mock_ep }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(wire_hits.load(Ordering::SeqCst), 0);

        // Opt in: explicit_opt_in allows peer_discovery + peer_recall, NOT fl_updates
        client
            .post(format!("{base}/v1/federation/consent"))
            .json(&serde_json::json!({ "mode": "explicit_opt_in", "updated_by": "neg-test" }))
            .send()
            .await
            .unwrap();

        let r_ok = client
            .post(format!("{base}/v1/federation/peers"))
            .json(&serde_json::json!({ "endpoint": mock_ep }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        assert_eq!(wire_hits.load(Ordering::SeqCst), 1, "expected exactly 1 authorized manifest GET");

        // FL round while allow_fl_updates=false -> still 0 FL wire hits (total remains 1)
        let _ = client.post(format!("{base}/v1/federation/fl-round")).send().await.unwrap();
        assert_eq!(wire_hits.load(Ordering::SeqCst), 1, "FL round MUST send 0 wire requests when allow_fl_updates=false");

        // Verify confirmed_bytes_sent tracked cleanly
        let egress_mid: serde_json::Value = client
            .get(format!("{base}/v1/audit/egress?limit=10"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(egress_mid["confirmed_bytes_sent"].as_u64().unwrap() > 0);

        // --- Case 4: Instant revocation -> 0 post-revocation wire hits! ---
        client
            .post(format!("{base}/v1/federation/consent"))
            .json(&serde_json::json!({ "mode": "local_only", "updated_by": "neg-test-revoke" }))
            .send()
            .await
            .unwrap();
        let _ = client
            .post(format!("{base}/v1/recall"))
            .json(&serde_json::json!({ "query_text": "ops test", "include_peers": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(wire_hits.load(Ordering::SeqCst), 1, "revoked node MUST send 0 wire requests");

        // --- Case 5: Simulated SQLite audit-table failure -> fail closed with 0 wire hits! ---
        client
            .post(format!("{base}/v1/federation/consent"))
            .json(&serde_json::json!({ "mode": "explicit_opt_in", "updated_by": "neg-test-dbfail" }))
            .send()
            .await
            .unwrap();
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch("DROP TABLE egress_audit;").unwrap();
        }
        let r_audit_fail = client
            .post(format!("{base}/v1/federation/peers"))
            .json(&serde_json::json!({ "endpoint": mock_ep }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_audit_fail.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            wire_hits.load(Ordering::SeqCst),
            1,
            "SQLite audit failure MUST abort BEFORE sending any HTTP wire request"
        );

        srv.abort();
        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v113_transient_store_concurrent_revocation_degraded_audit_and_restart_persistence() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::sync::Notify;

        let dir = std::env::temp_dir().join(format!("hive_v113_p03_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let wire_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = wire_hits.clone();
        let mock_app = axum::Router::new().route(
            "/v1/federation/manifest",
            axum::routing::get(move || {
                let h = hits_clone.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({
                        "node_id": "v113-receiver",
                        "public_key_hex": "bb".repeat(32),
                        "endpoint": "http://127.0.0.1:1",
                        "dp_centroids": [[0.1, 0.2]],
                        "topic_tags": ["trust"],
                        "active_shareable_count": 1,
                        "updated_at": chrono::Utc::now()
                    }))
                }
            }),
        );
        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_ep = format!("http://{mock_addr}");
        let mock_srv = tokio::spawn(async move {
            axum::serve(mock_listener, mock_app).await.unwrap();
        });

        // --- 1. Transient SQLite stores (:memory:, empty path "", open_in_memory) MUST send 0 wire hits ---
        let transient_stores = vec![
            ("colon_memory", hive_core::HiveStore::open(":memory:").unwrap()),
            ("empty_path", hive_core::HiveStore::open("").unwrap()),
            ("open_in_memory", hive_core::HiveStore::open_in_memory().unwrap()),
        ];
        for (label, tstore) in transient_stores {
            let mut n = HiveNode::new_in_memory(format!("transient-{label}"));
            n.attach_store(tstore);
            assert!(
                !n.has_durable_store(),
                "transient SQLite store ({label}) MUST NOT satisfy has_durable_store()"
            );
            n.set_federation_policy(FederationPolicy::mesh_enabled()).unwrap();
            let st = AppState::new(n, "http://127.0.0.1:2".into());
            let lst = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let b = format!("http://{}", lst.local_addr().unwrap());
            let s = tokio::spawn(async move { axum::serve(lst, build_router(st)).await.unwrap() });
            let c = reqwest::Client::new();
            let resp = c
                .post(format!("{b}/v1/federation/peers"))
                .json(&serde_json::json!({ "endpoint": mock_ep }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "transient store ({label}) MUST fail closed with 503"
            );
            assert_eq!(
                wire_hits.load(Ordering::SeqCst),
                0,
                "transient store ({label}) MUST emit 0 wire requests"
            );
            s.abort();
        }

        // --- 2. Deterministic concurrent revocation race -> 0 wire hits + revoked_before_dispatch ---
        let db_path = dir.join("atomic-revocation.db");
        let mut node = HiveNode::open_persistent("atomic-node", &db_path).unwrap();
        assert!(node.has_durable_store());
        node.set_federation_policy(FederationPolicy::explicit_opt_in())
            .unwrap();
        let st = AppState::new(node, "http://127.0.0.1:3".into());

        let entered_hook = Arc::new(Notify::new());
        let release_hook = Arc::new(Notify::new());
        {
            let e_notify = entered_hook.clone();
            let r_notify = release_hook.clone();
            st.egress.set_pre_send_hook(Some(Arc::new(move || {
                let e = e_notify.clone();
                let r = r_notify.clone();
                Box::pin(async move {
                    e.notify_one();
                    r.notified().await;
                })
            })));
        }

        let lst = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", lst.local_addr().unwrap());
        let weak_node = Arc::downgrade(&st.node);
        let mut epoch_rx = st.egress.subscribe_consent_epoch();
        let epoch_before = *epoch_rx.borrow_and_update();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let st_for_srv = st.clone();
        let srv = tokio::spawn(async move {
            axum::serve(lst, build_router(st_for_srv))
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });

        let c_out = reqwest::Client::new();
        let base_out = base.clone();
        let ep_out = mock_ep.clone();
        let outbound_task = tokio::spawn(async move {
            c_out
                .post(format!("{base_out}/v1/federation/peers"))
                .json(&serde_json::json!({ "endpoint": ep_out }))
                .send()
                .await
                .unwrap()
        });

        // Wait deterministically until outbound_task passed consent check + pre-send audit and is right before socket send
        entered_hook.notified().await;

        // Concurrently revoke consent to local_only
        let c_rev = reqwest::Client::new();
        let base_rev = base.clone();
        let revoke_task = tokio::spawn(async move {
            c_rev
                .post(format!("{base_rev}/v1/federation/consent"))
                .json(&serde_json::json!({ "mode": "local_only", "updated_by": "concurrent-revoke-test" }))
                .send()
                .await
                .unwrap()
        });

        // Zero-sleep deterministic synchronization: await exact consent_epoch watch transition before releasing hook
        epoch_rx.changed().await.unwrap();
        assert!(
            *epoch_rx.borrow() > epoch_before,
            "consent_epoch must deterministically advance on revocation before releasing hook"
        );
        release_hook.notify_one();

        let out_resp = outbound_task.await.unwrap();
        let rev_resp = revoke_task.await.unwrap();
        assert_eq!(rev_resp.status(), StatusCode::OK);
        assert_eq!(
            out_resp.status(),
            StatusCode::FORBIDDEN,
            "concurrently revoked outbound request MUST abort with 403 before socket send"
        );
        assert_eq!(
            wire_hits.load(Ordering::SeqCst),
            0,
            "concurrently revoked outbound request MUST transmit 0 packets on the wire"
        );

        // Clear hook, verify audit entry recorded revoked_before_dispatch
        st.egress.set_pre_send_hook(None);
        let client = reqwest::Client::new();
        let egress_after_rev: serde_json::Value = client
            .get(format!("{base}/v1/audit/egress?limit=10"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(egress_after_rev["durable_audit_store"], true);
        assert_eq!(egress_after_rev["audit_degraded"], false);
        assert_eq!(
            egress_after_rev["entries"][0]["outcome"],
            "revoked_before_dispatch"
        );

        // --- 3. Perform 1 real authorized request, then SHUT DOWN & DROP ALL HANDLES before cold restart ---
        client
            .post(format!("{base}/v1/federation/consent"))
            .json(&serde_json::json!({ "mode": "explicit_opt_in", "updated_by": "restart-test" }))
            .send()
            .await
            .unwrap();
        let ok_resp = client
            .post(format!("{base}/v1/federation/peers"))
            .json(&serde_json::json!({ "endpoint": mock_ep }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(wire_hits.load(Ordering::SeqCst), 1);

        let before_restart: serde_json::Value = client
            .get(format!("{base}/v1/audit/egress?limit=20"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let expected_total = before_restart["lifetime"]["total_events"].as_u64().unwrap();
        let expected_allowed = before_restart["lifetime"]["allowed_events"].as_u64().unwrap();
        let expected_confirmed = before_restart["confirmed_bytes_sent"].as_u64().unwrap();
        let expected_entry_ids: Vec<String> = before_restart["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_str().unwrap().to_string())
            .collect();
        assert!(expected_total >= 2);
        assert!(expected_confirmed > 0);

        // TRUE COLD SHUTDOWN: drop client connections, gracefully shut down Axum server & drain every
        // connection task, drop AppState, and prove weak_node.strong_count() == 0 (zero live SQLite handles!)
        drop(epoch_rx);
        drop(st);
        drop(client);
        let _ = shutdown_tx.send(());
        srv.await.unwrap();
        assert_eq!(
            weak_node.strong_count(),
            0,
            "ALL original HiveNode/SQLite handles MUST be closed before cold restart verification"
        );

        // Cold-boot a brand-new HiveNode + HTTP server from the exact same on-disk SQLite DB
        let restarted_node = HiveNode::open_persistent("atomic-node", &db_path).unwrap();
        let st_cold = AppState::new(restarted_node, "http://127.0.0.1:4".into());
        let lst_cold = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_cold = format!("http://{}", lst_cold.local_addr().unwrap());
        let st_cold_srv = st_cold.clone();
        let srv_cold = tokio::spawn(async move {
            axum::serve(lst_cold, build_router(st_cold_srv)).await.unwrap();
        });
        let client_cold = reqwest::Client::new();

        let after_restart: serde_json::Value = client_cold
            .get(format!("{base_cold}/v1/audit/egress?limit=20"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(after_restart["lifetime"]["total_events"].as_u64().unwrap(), expected_total);
        assert_eq!(after_restart["lifetime"]["allowed_events"].as_u64().unwrap(), expected_allowed);
        assert_eq!(after_restart["confirmed_bytes_sent"].as_u64().unwrap(), expected_confirmed);
        let restarted_entry_ids: Vec<String> = after_restart["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(restarted_entry_ids, expected_entry_ids);

        // --- 4. Post-send audit failure + blocked audit failure + ledger read failure MUST NOT be silent ---
        let db_for_drop = db_path.clone();
        st_cold.egress.set_pre_send_hook(Some(Arc::new(move || {
            let p = db_for_drop.clone();
            Box::pin(async move {
                let conn = rusqlite::Connection::open(&p).unwrap();
                conn.execute_batch("DROP TABLE egress_audit;").unwrap();
            })
        })));
        let r_post_fail = client_cold
            .post(format!("{base_cold}/v1/federation/peers"))
            .json(&serde_json::json!({ "endpoint": mock_ep }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_post_fail.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "post-send audit outcome persistence failure MUST surface explicitly as 503"
        );
        st_cold.egress.set_pre_send_hook(None);

        // GET /v1/audit/egress MUST fail with 503 (never silently serve RAM fallback!)
        let r_ledger_fail = client_cold
            .get(format!("{base_cold}/v1/audit/egress?limit=10"))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ledger_fail.status(), StatusCode::SERVICE_UNAVAILABLE);
        let ledger_body: serde_json::Value = r_ledger_fail.json().await.unwrap();
        assert_eq!(ledger_body["audit_degraded"], true);
        assert_eq!(ledger_body["error"], "egress_audit_ledger_unavailable");

        // GET /v1/status MUST report audit_degraded=true and audit_write_failures>=1
        let status_body: serde_json::Value = client_cold
            .get(format!("{base_cold}/v1/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status_body["audit_degraded"], true);
        assert!(status_body["audit_write_failures"].as_u64().unwrap() >= 1);

        // Revoke to local_only, then attempt blocked peer recall while egress_audit is missing -> MUST return 503!
        client_cold
            .post(format!("{base_cold}/v1/federation/consent"))
            .json(&serde_json::json!({ "mode": "local_only", "updated_by": "blocked-audit-fail-test" }))
            .send()
            .await
            .unwrap();
        let r_blocked_audit_fail = client_cold
            .post(format!("{base_cold}/v1/recall"))
            .json(&serde_json::json!({ "query_text": "blocked test", "include_peers": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_blocked_audit_fail.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "blocked egress audit write failure MUST NOT be silently swallowed"
        );

        srv_cold.abort();
        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v120_commercial_http_endpoints_enforce_auth_and_end_to_end_p1_workflows() {
        let dir = std::env::temp_dir().join(format!("hive-v120-api-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("v120.db");

        let node = HiveNode::open_persistent("v120-api-node", &db_path).unwrap();
        let state = AppState::new_with_config(
            node,
            "http://127.0.0.1:0".into(),
            false,
            true,
            false,
            Some("commercial-secret-token".into()),
            None,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let srv = tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        let client = reqwest::Client::new();
        let auth = "Bearer commercial-secret-token";

        // 0. Unauthenticated requests to commercial operator routes MUST return 401
        for unauth_url in [
            format!("{base}/v1/engrams"),
            format!("{base}/v1/contradictions"),
            format!("{base}/v1/provenance/revocations"),
            format!("{base}/v1/analytics/roi"),
            format!("{base}/v1/migrate/jobs"),
        ] {
            let resp = client.get(&unauth_url).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "route {unauth_url} must require auth");
        }

        // 1. Ingest two conflicting memories with structured provenance
        let r1: serde_json::Value = client
            .post(format!("{base}/v1/ingest"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({
                "content": "Production queue broker must use RabbitMQ on port 5672",
                "tier": "long",
                "privacy_tier": "abstract_only",
                "tags": ["queue", "production"],
                "importance": 8,
                "provenance": {
                    "source_id": "adr:queue-2025",
                    "source_type": "file",
                    "location": "docs/adr/0012-queue.md#L10",
                    "author_agent": "ops-bot"
                }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id_a = r1["id"].as_str().unwrap().to_string();

        let r2: serde_json::Value = client
            .post(format!("{base}/v1/ingest"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({
                "content": "Production queue broker must never use RabbitMQ; use Kafka on port 9092",
                "tier": "long",
                "privacy_tier": "abstract_only",
                "tags": ["queue", "production"],
                "importance": 8,
                "provenance": {
                    "source_id": "adr:queue-2026",
                    "source_type": "file",
                    "location": "docs/adr/0041-kafka.md#L15",
                    "author_agent": "arch-bot"
                }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id_b = r2["id"].as_str().unwrap().to_string();

        // 2. P1.1 Server-side paginated FTS5 search + deep inspection + correction + soft-delete/restore
        let page: serde_json::Value = client
            .get(format!("{base}/v1/engrams?q=RabbitMQ&limit=10&offset=0"))
            .header(header::AUTHORIZATION, auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page["total_matching"].as_u64().unwrap(), 2);

        let detail: serde_json::Value = client
            .get(format!("{base}/v1/engrams/{id_a}"))
            .header(header::AUTHORIZATION, auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(detail["summary"]["provenance"]["source_id"], "adr:queue-2025");
        assert_eq!(detail["score_breakdown"]["contributions"].as_array().unwrap().len(), FEATURE_DIM);

        let patched = client
            .patch(format!("{base}/v1/engrams/{id_a}"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({
                "importance": 9,
                "reason": "verified_by_sre",
                "actor": "sre-alice"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(patched.status(), StatusCode::OK);

        // Soft-delete -> disappears from search -> restore -> reappears!
        let del = client
            .delete(format!("{base}/v1/engrams/{id_a}?actor=sre-alice&reason=temp_remove"))
            .header(header::AUTHORIZATION, auth)
            .send()
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::OK);
        let page_after_del: serde_json::Value = client
            .get(format!("{base}/v1/engrams?q=5672"))
            .header(header::AUTHORIZATION, auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page_after_del["total_matching"].as_u64().unwrap(), 0);

        let restored = client
            .post(format!("{base}/v1/engrams/{id_a}/restore"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({ "actor": "sre-alice", "reason": "restored" }))
            .send()
            .await
            .unwrap();
        assert_eq!(restored.status(), StatusCode::OK);

        // 3. P1.2 Contradictions scan + side-by-side list + supersede
        let scan: serde_json::Value = client
            .post(format!("{base}/v1/contradictions/scan"))
            .header(header::AUTHORIZATION, auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!scan.as_array().unwrap().is_empty());
        let cid = scan[0]["id"].as_str().unwrap().to_string();

        let resolved: serde_json::Value = client
            .post(format!("{base}/v1/contradictions/{cid}/resolve"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({
                "action": "supersede",
                "winning_engram_id": id_b,
                "note": "Kafka won ADR-41",
                "actor": "sre-alice"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resolved["status"], "superseded");

        // 4. P1.3 Provenance revocation
        let rev: serde_json::Value = client
            .post(format!("{base}/v1/provenance/sources/revoke"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({
                "source_id": "adr:queue-2025",
                "reason": "deprecated_doc",
                "actor": "compliance"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rev["affected_engram_ids"].as_array().unwrap().len(), 1);

        // 5. P1.4 ROI record + JSON & CSV export
        let rec_resp = client
            .post(format!("{base}/v1/analytics/roi/record"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({
                "id": "r-1",
                "timestamp": 1765000000,
                "workflow": "incident_remediation",
                "task_id": "task-1",
                "arm": "no_memory",
                "input_tokens": 16000,
                "cached_input_tokens": 0,
                "output_tokens": 1000,
                "embedding_tokens": 0,
                "hive_ops": 0,
                "retries": 1,
                "latency_ms": 3200.0,
                "task_succeeded": true,
                "llm_cost_usd": 0.0,
                "hive_operating_cost_usd": 0.0,
                "total_cost_usd": 0.0
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(rec_resp.status(), StatusCode::OK);
        let csv_resp = client
            .get(format!("{base}/v1/analytics/roi?format=csv"))
            .header(header::AUTHORIZATION, auth)
            .send()
            .await
            .unwrap();
        assert_eq!(csv_resp.status(), StatusCode::OK);
        assert!(csv_resp.text().await.unwrap().contains("incident_remediation"));

        // 6. P1.5 Migration export + dry-run import
        let exp: serde_json::Value = client
            .post(format!("{base}/v1/migrate/export"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({ "format": "hive_portable_v1" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        // Revoked id_a MUST be excluded from export!
        assert_eq!(exp["exported_count"].as_u64().unwrap(), 1);
        assert_eq!(exp["excluded_revoked_or_deleted"].as_u64().unwrap(), 1);

        let imp: serde_json::Value = client
            .post(format!("{base}/v1/migrate/import"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({
                "format": "claude_code",
                "payload": "## Coding Standards\n- Always verify backup SHA-256 digests",
                "dry_run": false,
                "max_privacy_tier": "local_only",
                "actor": "migrator"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(imp["imported_count"].as_u64().unwrap(), 1);
        let job_id = imp["job_id"].as_str().unwrap().to_string();

        let rb: serde_json::Value = client
            .post(format!("{base}/v1/migrate/jobs/{job_id}/rollback"))
            .header(header::AUTHORIZATION, auth)
            .json(&serde_json::json!({ "actor": "migrator" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rb["status"], "rolled_back");

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v123_authenticated_http_interleaved_migration_ownership_and_rollback() {
        let dir = std::env::temp_dir().join(format!("hive-v123-http-b10-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("http_b10.db");
        let token = "b10-http-secret-token";
        let auth = format!("Bearer {token}");
        let client = reqwest::Client::new();

        let payload_a = concat!(
            "{\"id\":\"probe-first\",\"memory\":\"First record about planting trees\",\"categories\":[\"botany\"],\"created_at\":1700000100}\n",
            "{\"id\":\"probe-next\",\"memory\":\"Second record about transport routes\",\"categories\":[\"transit\"],\"created_at\":1700000200}"
        );
        let payload_b = "{\"id\":\"probe-next\",\"memory\":\"Independent entry about ocean surveys\",\"categories\":[\"ocean\"],\"created_at\":1700000300}";

        // Boot #1: start Migration A (1/2) -> in_progress with durable reservation on `probe-next`
        let (base1, srv1) = {
            let node = HiveNode::open_persistent("http-b10", &db).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let base = format!("http://{addr}");
            let state = AppState::new_with_config(
                node,
                base.clone(),
                false,
                true,
                false,
                Some(token.to_string()),
                None,
            );
            let app = build_router(state);
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (base, srv)
        };

        let ja1: serde_json::Value = client
            .post(format!("{base1}/v1/migrate/import"))
            .header(header::AUTHORIZATION, &auth)
            .json(&serde_json::json!({
                "format": "mem0_jsonl",
                "payload": payload_a,
                "dry_run": false,
                "resume_job_id": "job-a",
                "resume_offset": 0,
                "max_items_per_batch": 1,
                "actor": "tester"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ja1["status"], "in_progress");
        assert_eq!(ja1["processed_records"].as_u64(), Some(1));
        srv1.abort();
        let _ = srv1.await;

        // Boot #2 (cold restart): Migration B imports `probe-next` ("ocean surveys"), then A resumes, then A rolls back!
        let (base2, srv2) = {
            let node = HiveNode::open_persistent("http-b10", &db).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let base = format!("http://{addr}");
            let state = AppState::new_with_config(
                node,
                base.clone(),
                false,
                true,
                false,
                Some(token.to_string()),
                None,
            );
            let app = build_router(state);
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (base, srv)
        };

        let jb: serde_json::Value = client
            .post(format!("{base2}/v1/migrate/import"))
            .header(header::AUTHORIZATION, &auth)
            .json(&serde_json::json!({
                "format": "mem0_jsonl",
                "payload": payload_b,
                "dry_run": false,
                "resume_job_id": "job-b",
                "resume_offset": 0,
                "max_items_per_batch": 1,
                "actor": "tester"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(jb["status"], "completed");
        let b_id = jb["id_mappings"]["probe-next"].as_str().unwrap().to_string();
        assert_ne!(b_id, "probe-next");

        let ja2: serde_json::Value = client
            .post(format!("{base2}/v1/migrate/import"))
            .header(header::AUTHORIZATION, &auth)
            .json(&serde_json::json!({
                "format": "mem0_jsonl",
                "payload": payload_a,
                "dry_run": false,
                "resume_job_id": "job-a",
                "resume_offset": 1,
                "max_items_per_batch": 1,
                "actor": "tester"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ja2["status"], "completed");

        // Verify BOTH records coexist with their exact actual content before rollback!
        let get_a: serde_json::Value = client
            .get(format!("{base2}/v1/engrams/probe-next"))
            .header(header::AUTHORIZATION, &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            get_a["summary"]["content"],
            "Second record about transport routes"
        );
        let get_b: serde_json::Value = client
            .get(format!("{base2}/v1/engrams/{b_id}"))
            .header(header::AUTHORIZATION, &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            get_b["summary"]["content"],
            "Independent entry about ocean surveys"
        );

        // Roll back Migration A
        let rba: serde_json::Value = client
            .post(format!("{base2}/v1/migrate/jobs/job-a/rollback"))
            .header(header::AUTHORIZATION, &auth)
            .json(&serde_json::json!({ "actor": "tester" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rba["status"], "rolled_back");
        srv2.abort();
        let _ = srv2.await;

        // Boot #3 (cold restart after rollback): A is 404, B's ACTUAL content is HTTP 200 & FTS searchable!
        let (base3, srv3) = {
            let node = HiveNode::open_persistent("http-b10", &db).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let base = format!("http://{addr}");
            let state = AppState::new_with_config(
                node,
                base.clone(),
                false,
                true,
                false,
                Some(token.to_string()),
                None,
            );
            let app = build_router(state);
            let srv = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (base, srv)
        };

        let a_after = client
            .get(format!("{base3}/v1/engrams/probe-next"))
            .header(header::AUTHORIZATION, &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(a_after.status(), StatusCode::NOT_FOUND);

        let b_after: serde_json::Value = client
            .get(format!("{base3}/v1/engrams/{b_id}"))
            .header(header::AUTHORIZATION, &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            b_after["summary"]["content"],
            "Independent entry about ocean surveys"
        );
        let fts_after: serde_json::Value = client
            .get(format!("{base3}/v1/engrams?q=ocean%20surveys"))
            .header(header::AUTHORIZATION, &auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(fts_after["total_matching"].as_u64(), Some(1));
        assert_eq!(fts_after["items"][0]["id"].as_str(), Some(b_id.as_str()));

        // Verify v1.2.4 HTTP export privacy_ceiling alias & max_privacy_tier clamp downward!
        let exp_clamped: serde_json::Value = client
            .post(format!("{base3}/v1/migrate/export"))
            .header(header::AUTHORIZATION, &auth)
            .json(&serde_json::json!({
                "format": "hive_portable_v1",
                "privacy_ceiling": "local_only"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let exp_bundle: hive_core::PortableBundleV1 =
            serde_json::from_str(exp_clamped["payload"].as_str().unwrap()).unwrap();
        assert!(!exp_bundle.engrams.is_empty());
        assert!(exp_bundle
            .engrams
            .iter()
            .all(|e| e.privacy_tier == hive_core::PrivacyTier::LocalOnly));

        srv3.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
