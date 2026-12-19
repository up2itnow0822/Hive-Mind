use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{header, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;

use hive_core::{
    ct_eq, validate_tenant_id, AuditChainVerificationReport, CreatedApiKeyResponse,
    EnterpriseApiKeyRecord, EnterpriseAuditCheckpoint, EnterpriseAuditEntry, EnterprisePermission,
    EnterprisePrincipal, EnterpriseRole, FederationMode, FleetDriftReport, FleetEnrollRequest,
    FleetHeartbeatRequest, FleetNodeRecord, FleetPolicyBundle, FleetRolloutPlan,
    FleetRolloutStage, HiveError, HiveNode, InstalledIntegrationRecord, LearningAnalyticsReport,
    MarketplaceIntegrationManifest, MarketplaceRevocationRecord, PrivacyTier, RevokedTokenRecord,
    TenantRecord, DEFAULT_TENANT_ID,
};

use crate::api::AppState;

/// Authenticated principal and effective tenant scope injected into every request by `enterprise_auth_middleware`.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub principal: EnterprisePrincipal,
    pub effective_tenant: Option<String>,
}

impl AuthContext {
    pub fn local_unauthenticated(effective_tenant: Option<String>) -> Self {
        Self {
            principal: EnterprisePrincipal::local_unauthenticated(),
            effective_tenant,
        }
    }

    /// Returns `Some(tenant_id)` whenever reads must be filtered to a single tenant,
    /// or `None` only for cross-tenant `FleetAdmin` without an explicit `X-Hive-Tenant-Id` header.
    pub fn scoped_tenant(&self) -> Option<&str> {
        if self.principal.role.is_cross_tenant() {
            self.effective_tenant.as_deref()
        } else {
            Some(self.principal.tenant_id.as_str())
        }
    }

    /// Resolves the target tenant for a write operation, rejecting any cross-tenant spoofing fail-closed.
    pub fn write_tenant(&self, requested: Option<&str>) -> Result<String, (StatusCode, String)> {
        if let Some(raw) = requested {
            let clean = validate_tenant_id(raw)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            if !self.principal.role.is_cross_tenant() && clean != self.principal.tenant_id {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "cross-tenant write denied: principal '{}' is bound to tenant '{}'",
                        self.principal.subject, self.principal.tenant_id
                    ),
                ));
            }
            Ok(clean)
        } else if let Some(eff) = &self.effective_tenant {
            Ok(eff.clone())
        } else if !self.principal.role.is_cross_tenant() {
            Ok(self.principal.tenant_id.clone())
        } else {
            Ok(DEFAULT_TENANT_ID.to_string())
        }
    }

    /// Ensures a single engram belongs to the caller's tenant scope (returns 404 to prevent ID probing).
    pub fn ensure_engram_tenant(
        &self,
        node: &HiveNode,
        engram_id: &str,
    ) -> Result<(), (StatusCode, String)> {
        if let Some(tid) = self.scoped_tenant() {
            if !node.engram_belongs_to_tenant(engram_id, tid) {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("engram '{engram_id}' not found"),
                ));
            }
        }
        Ok(())
    }

    pub fn ensure_contradiction_tenant(
        &self,
        node: &HiveNode,
        conflict_id: &str,
    ) -> Result<(), (StatusCode, String)> {
        if let Some(tid) = self.scoped_tenant() {
            let allowed = node
                .contradictions
                .get(conflict_id)
                .is_some_and(|c| c.tenant_id == tid);
            if !allowed {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("contradiction '{conflict_id}' not found"),
                ));
            }
        }
        Ok(())
    }

    pub fn ensure_migration_job_tenant(
        &self,
        node: &HiveNode,
        job_id: &str,
    ) -> Result<(), (StatusCode, String)> {
        if let Some(tid) = self.scoped_tenant() {
            let allowed = node
                .migration_jobs
                .get(job_id)
                .is_some_and(|j| j.tenant_id == tid);
            if !allowed {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("migration job '{job_id}' not found"),
                ));
            }
        }
        Ok(())
    }
}

/// Returns true if the URL query string carries any forbidden credential parameter.
/// Query-string credentials leak into HTTP logs, proxies, and browser history and are strictly rejected (E1).
pub fn has_forbidden_query_credential(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    q.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        matches!(
            key.as_str(),
            "token" | "api_key" | "apikey" | "access_token" | "bearer" | "jwt" | "auth"
        )
    })
}

/// Strict deny-by-default route-to-permission table covering EVERY protected endpoint.
/// Any route not explicitly mapped here returns `None` and is denied with HTTP 403.
pub fn route_required_permission(method: &Method, path: &str) -> Option<EnterprisePermission> {
    use EnterprisePermission::*;

    if path == "/metrics" && *method == Method::GET {
        return Some(MetricsRead);
    }

    // Enterprise control-plane routes (`/v1/enterprise/*`)
    if let Some(rest) = path.strip_prefix("/v1/enterprise/") {
        return match (method.clone(), rest) {
            (Method::GET, "whoami") => Some(StatusRead),
            (Method::GET, "tenants") => Some(StatusRead),
            (Method::POST, "tenants") => Some(TenantManage),
            (Method::GET, "keys") | (Method::POST, "keys") => Some(KeyManage),
            (Method::POST, "tokens/revoke") => Some(KeyManage),
            (Method::POST, s) if s.starts_with("keys/") && s.ends_with("/revoke") => {
                Some(KeyManage)
            }
            (Method::GET, "audit") => Some(AuditRead),
            (Method::GET, "audit/verify") | (Method::POST, "audit/checkpoint") => {
                Some(AuditVerify)
            }
            (Method::GET, "fleet/nodes") | (Method::GET, "fleet/drift") => Some(FleetRead),
            (Method::POST, "fleet/enroll")
            | (Method::POST, "fleet/heartbeat")
            | (Method::POST, "fleet/policies")
            | (Method::POST, "fleet/rollouts") => Some(FleetWrite),
            (Method::POST, s) if s.starts_with("fleet/nodes/") && s.ends_with("/revoke") => {
                Some(FleetWrite)
            }
            (Method::GET, "analytics/learning") => Some(AnalyticsRead),
            (Method::GET, "marketplace") => Some(MarketplaceRead),
            (Method::POST, "marketplace/install") => Some(MarketplaceManage),
            (Method::DELETE, s)
                if s.strip_prefix("marketplace/")
                    .is_some_and(|id| !id.is_empty() && !id.contains('/')) =>
            {
                Some(MarketplaceManage)
            }
            (Method::POST, s) if s.starts_with("marketplace/") && s.ends_with("/revoke") => {
                Some(MarketplaceManage)
            }
            _ => None,
        };
    }

    // Core memory, P1 commercial, federation, immune, bridge, backup, and WS routes
    match (method.clone(), path) {
        (Method::GET, "/v1/status") => Some(StatusRead),
        (Method::GET, "/v1/federation/manifest") => Some(FederationManage),
        (Method::GET, "/v1/engrams") | (Method::GET, "/v1/graph") | (Method::GET, "/v1/events") => {
            Some(EngramRead)
        }
        (Method::POST, "/v1/ingest")
        | (Method::POST, "/v1/link")
        | (Method::POST, "/v1/feedback")
        | (Method::POST, "/v1/forage/admit") => Some(EngramWrite),
        (Method::POST, "/v1/recall") => Some(RecallRead),
        (Method::POST, "/v1/sleep") | (Method::POST, "/v1/mitosis/split") => Some(SleepRun),
        (Method::GET, "/v1/audit/mutations") => Some(AuditRead),
        (Method::GET, "/v1/audit/egress") | (Method::GET, "/v1/federation/consent") => {
            Some(EgressRead)
        }
        (Method::POST, "/v1/federation/consent")
        | (Method::POST, "/v1/federation/peers")
        | (Method::POST, "/v1/federation/trust-peer")
        | (Method::POST, "/v1/federation/fl-round") => Some(FederationManage),
        (Method::GET, "/v1/contradictions") => Some(ContradictionRead),
        (Method::POST, "/v1/contradictions/scan") => Some(ContradictionWrite),
        (Method::GET, "/v1/provenance/revocations") => Some(ProvenanceRead),
        (Method::POST, "/v1/provenance/sources/revoke") => Some(ProvenanceRevoke),
        (Method::GET, "/v1/analytics/roi") => Some(RoiRead),
        (Method::POST, "/v1/analytics/roi/record") => Some(RoiWrite),
        (Method::POST, "/v1/migrate/export")
        | (Method::POST, "/v1/migrate/import")
        | (Method::GET, "/v1/migrate/jobs")
        | (Method::POST, "/v1/bridge/import-memory-md")
        | (Method::GET, "/v1/bridge/export-memory-md") => Some(MigrateExecute),
        (Method::POST, "/v1/bridge/import-memory-db") => Some(BackupManage),
        (Method::GET, "/v1/immune/antibodies") => Some(AuditRead),
        (Method::POST, "/v1/immune/vaccines") => Some(FederationManage),
        (Method::GET, "/v1/admin/backups")
        | (Method::POST, "/v1/admin/backup")
        | (Method::POST, "/v1/admin/backup/verify") => Some(BackupManage),
        _ => {
            if let Some(sub) = path.strip_prefix("/v1/engrams/") {
                if !sub.contains('/') {
                    return match *method {
                        Method::GET => Some(EngramRead),
                        Method::PATCH => Some(EngramWrite),
                        Method::DELETE => Some(EngramDelete),
                        _ => None,
                    };
                }
                if sub.ends_with("/provenance") && *method == Method::GET {
                    return Some(ProvenanceRead);
                }
                if *method == Method::POST
                    && (sub.ends_with("/pin")
                        || sub.ends_with("/quarantine")
                        || sub.ends_with("/forget")
                        || sub.ends_with("/restore")
                        || sub.ends_with("/hard-switch"))
                {
                    return Some(EngramWrite);
                }
            }
            if *method == Method::POST
                && path.starts_with("/v1/contradictions/")
                && path.ends_with("/resolve")
            {
                return Some(ContradictionWrite);
            }
            if *method == Method::POST
                && path.starts_with("/v1/provenance/sources/")
                && path.ends_with("/revoke")
            {
                return Some(ProvenanceRevoke);
            }
            if *method == Method::POST
                && path.starts_with("/v1/migrate/jobs/")
                && path.ends_with("/rollback")
            {
                return Some(MigrateExecute);
            }
            if path.starts_with("/v1/immune/vaccines/") {
                if *method == Method::GET
                    && (path.ends_with("/stix")
                        || path.ends_with("/osv")
                        || path.ends_with("/misp"))
                {
                    return Some(AuditRead);
                }
                if *method == Method::POST
                    && (path.ends_with("/revoke")
                        || path.ends_with("/push/taxii")
                        || path.ends_with("/push/misp"))
                {
                    return Some(FederationManage);
                }
            }
            None
        }
    }
}

/// Unified Enterprise + legacy bearer authentication & deny-by-default RBAC middleware.
pub async fn enterprise_auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let auth_enforced = state.enterprise_auth || state.api_token.is_some();

    // Reject query-string tokens strictly whenever auth is enabled (or on enterprise endpoints)
    if has_forbidden_query_credential(req.uri().query())
        && (auth_enforced || path.starts_with("/v1/enterprise/") || path == "/metrics")
    {
        return (
            StatusCode::UNAUTHORIZED,
            "credentials in URL query strings are forbidden; use Authorization: Bearer header",
        )
            .into_response();
    }

    // Parse optional X-Hive-Tenant-Id header
    let header_tenant: Option<String> = match req
        .headers()
        .get("x-hive-tenant-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match validate_tenant_id(raw) {
            Ok(clean) => Some(clean),
            Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        },
        None => None,
    };

    // Public/UI/health routes and Ed25519 peer-authenticated federation routes bypass operator Bearer auth.
    // Under --enterprise-auth, /v1/status and /v1/federation/manifest are NOT exempt (require StatusRead / FederationManage) (C1/C-02/L3).
    // Peer-to-peer routes still fail closed in their handlers via require_peer_auth + LocalOnly consent guard.
    let is_peer_p2p_route = matches!(
        path.as_str(),
        "/v1/federation/auction"
            | "/v1/federation/fl-update"
            | "/v1/federation/apply-policy"
            | "/v1/immune/revocations"
            | "/v1/immune/vaccines/attest"
    ) || (path == "/v1/immune/antibodies" && method == Method::POST);

    let is_exempt = matches!(path.as_str(), "/" | "/ui" | "/health")
        || is_peer_p2p_route
        || (!state.enterprise_auth
            && matches!(path.as_str(), "/v1/status" | "/v1/federation/manifest"));

    if is_exempt {
        req.extensions_mut()
            .insert(AuthContext::local_unauthenticated(header_tenant));
        return next.run(req).await;
    }

    let bearer_token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Local unauthenticated dev mode when neither --enterprise-auth nor --api-token is set
    // AND caller did not send a Bearer token.
    if !auth_enforced && bearer_token.is_none() {
        req.extensions_mut()
            .insert(AuthContext::local_unauthenticated(header_tenant));
        return next.run(req).await;
    }

    let Some(raw_token) = bearer_token else {
        return (
            StatusCode::UNAUTHORIZED,
            "missing Authorization: Bearer token",
        )
            .into_response();
    };

    // Resolve principal: static --api-token (constant-time) OR enterprise API key / OIDC EdDSA JWT
    let principal = if let Some(static_tok) = state.api_token.as_deref() {
        if ct_eq(static_tok.as_bytes(), raw_token.as_bytes()) {
            EnterprisePrincipal {
                subject: "api-token-admin".into(),
                key_id: None,
                tenant_id: DEFAULT_TENANT_ID.into(),
                role: EnterpriseRole::FleetAdmin,
                auth_method: "static_api_token".into(),
                token_jti: None,
                expires_at: None,
            }
        } else {
            let node = state.node.read().await;
            match node.authenticate_enterprise_token(&raw_token) {
                Ok(p) => p,
                Err(e) => return (StatusCode::UNAUTHORIZED, e.to_string()).into_response(),
            }
        }
    } else {
        let node = state.node.read().await;
        match node.authenticate_enterprise_token(&raw_token) {
            Ok(p) => p,
            Err(e) => return (StatusCode::UNAUTHORIZED, e.to_string()).into_response(),
        }
    };

    // Deny-by-default RBAC capability check
    let Some(required_perm) = route_required_permission(&method, &path) else {
        let mut node = state.node.write().await;
        let _ = node.record_enterprise_audit(
            &principal.tenant_id,
            &principal.subject,
            principal.role.as_str(),
            "rbac.unmapped_route",
            &format!("{method} {path}"),
            "denied",
            &serde_json::json!({"reason": "deny_by_default"}),
        );
        return (
            StatusCode::FORBIDDEN,
            format!("access denied (unmapped route {method} {path})"),
        )
            .into_response();
    };

    let auth_res = {
        let node = state.node.read().await;
        node.authorize_principal(&principal, required_perm, header_tenant.as_deref())
    };
    if let Err(err) = auth_res {
        let mut node = state.node.write().await;
        let _ = node.record_enterprise_audit(
            &principal.tenant_id,
            &principal.subject,
            principal.role.as_str(),
            required_perm.as_str(),
            &format!("{method} {path}"),
            "denied",
            &serde_json::json!({"error": err.to_string()}),
        );
        return (StatusCode::FORBIDDEN, err.to_string()).into_response();
    }

    let effective_tenant = if principal.role.is_cross_tenant() {
        header_tenant
    } else {
        Some(principal.tenant_id.clone())
    };
    req.extensions_mut().insert(AuthContext {
        principal,
        effective_tenant,
    });
    next.run(req).await
}

fn map_hive_err(err: HiveError) -> (StatusCode, String) {
    match err {
        HiveError::NotFound(m) => (StatusCode::NOT_FOUND, m),
        HiveError::Security(m) => (StatusCode::FORBIDDEN, m),
        HiveError::InvalidTransition(m) => (StatusCode::BAD_REQUEST, m),
        other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    }
}

pub fn enterprise_routes() -> Router<AppState> {
    Router::new()
        .route("/metrics", get(prometheus_metrics))
        .route("/v1/enterprise/whoami", get(whoami))
        .route("/v1/enterprise/tenants", get(list_tenants).post(create_tenant))
        .route("/v1/enterprise/keys", get(list_api_keys).post(create_api_key))
        .route("/v1/enterprise/keys/:key_id/revoke", post(revoke_api_key))
        .route("/v1/enterprise/tokens/revoke", post(revoke_token))
        .route("/v1/enterprise/audit", get(list_audit_chain))
        .route("/v1/enterprise/audit/verify", get(verify_audit_chain))
        .route("/v1/enterprise/audit/checkpoint", post(create_audit_checkpoint))
        .route("/v1/enterprise/fleet/nodes", get(list_fleet_nodes))
        .route("/v1/enterprise/fleet/enroll", post(enroll_fleet_node))
        .route("/v1/enterprise/fleet/heartbeat", post(fleet_heartbeat))
        .route("/v1/enterprise/fleet/policies", post(publish_fleet_policy))
        .route("/v1/enterprise/fleet/rollouts", post(apply_fleet_rollout))
        .route("/v1/enterprise/fleet/drift", get(detect_fleet_drift))
        .route(
            "/v1/enterprise/fleet/nodes/:node_id/revoke",
            post(revoke_fleet_node),
        )
        .route("/v1/enterprise/analytics/learning", get(learning_analytics))
        .route("/v1/enterprise/marketplace", get(list_marketplace))
        .route(
            "/v1/enterprise/marketplace/install",
            post(install_marketplace),
        )
        .route(
            "/v1/enterprise/marketplace/:id",
            delete(uninstall_marketplace),
        )
        .route(
            "/v1/enterprise/marketplace/:id/revoke",
            post(revoke_marketplace),
        )
}

async fn whoami(Extension(auth): Extension<AuthContext>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "subject": auth.principal.subject,
        "role": auth.principal.role,
        "tenant_id": auth.principal.tenant_id,
        "effective_tenant": auth.scoped_tenant(),
        "auth_method": auth.principal.auth_method,
        "key_id": auth.principal.key_id,
        "cross_tenant": auth.principal.role.is_cross_tenant(),
    }))
}

#[derive(Deserialize)]
struct CreateTenantReq {
    tenant_id: String,
    display_name: String,
}

async fn list_tenants(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Json<Vec<TenantRecord>> {
    let node = state.node.read().await;
    Json(node.list_tenants(&auth.principal))
}

async fn create_tenant(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CreateTenantReq>,
) -> Result<Json<TenantRecord>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    let rec = node
        .create_tenant(&req.tenant_id, &req.display_name, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(rec))
}

#[derive(Deserialize)]
struct CreateApiKeyReq {
    #[serde(default)]
    tenant_id: Option<String>,
    role: EnterpriseRole,
    label: String,
    #[serde(default)]
    ttl_secs: Option<i64>,
}

async fn list_api_keys(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<Vec<EnterpriseApiKeyRecord>>, (StatusCode, String)> {
    let node = state.node.read().await;
    let keys = node
        .list_enterprise_api_keys(&auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(keys))
}

async fn create_api_key(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CreateApiKeyReq>,
) -> Result<Json<CreatedApiKeyResponse>, (StatusCode, String)> {
    let tid = auth.write_tenant(req.tenant_id.as_deref())?;
    let mut node = state.node.write().await;
    let created = node
        .create_enterprise_api_key(&tid, req.role, &req.label, req.ttl_secs, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(created))
}

#[derive(Deserialize, Default)]
struct ReasonReq {
    #[serde(default)]
    reason: Option<String>,
}

async fn revoke_api_key(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(key_id): Path<String>,
    body: Option<Json<ReasonReq>>,
) -> Result<Json<EnterpriseApiKeyRecord>, (StatusCode, String)> {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "operator_revocation".into());
    let mut node = state.node.write().await;
    let rec = node
        .revoke_enterprise_api_key(&key_id, &reason, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(rec))
}

#[derive(Deserialize)]
struct RevokeTokenReq {
    token_id: String,
    #[serde(default)]
    reason: Option<String>,
}

async fn revoke_token(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<RevokeTokenReq>,
) -> Result<Json<RevokedTokenRecord>, (StatusCode, String)> {
    let reason = req.reason.unwrap_or_else(|| "operator_token_revocation".into());
    let mut node = state.node.write().await;
    let rec = node
        .revoke_enterprise_token(&req.token_id, &reason, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(rec))
}

#[derive(Deserialize, Default)]
struct AuditListQuery {
    tenant_id: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn list_audit_chain(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<AuditListQuery>,
) -> Result<Json<Vec<EnterpriseAuditEntry>>, (StatusCode, String)> {
    let tid = q.tenant_id.as_deref().or_else(|| auth.scoped_tenant());
    let node = state.node.read().await;
    let entries = node
        .list_enterprise_audit(
            &auth.principal,
            tid,
            q.limit.unwrap_or(100),
            q.offset.unwrap_or(0),
        )
        .map_err(map_hive_err)?;
    Ok(Json(entries))
}

async fn verify_audit_chain(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<AuditChainVerificationReport>, (StatusCode, String)> {
    let node = state.node.read().await;
    let rep = node
        .verify_enterprise_audit_chain_for_principal(&auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(rep))
}

async fn create_audit_checkpoint(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<EnterpriseAuditCheckpoint>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    let cp = node
        .create_audit_checkpoint(&auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(cp))
}

#[derive(Deserialize, Default)]
struct FleetListQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn list_fleet_nodes(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<FleetListQuery>,
) -> Result<Json<Vec<FleetNodeRecord>>, (StatusCode, String)> {
    let node = state.node.read().await;
    let list = node
        .list_fleet_nodes(&auth.principal, q.limit.unwrap_or(200), q.offset.unwrap_or(0))
        .map_err(map_hive_err)?;
    Ok(Json(list))
}

async fn enroll_fleet_node(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<FleetEnrollRequest>,
) -> Result<Json<FleetNodeRecord>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    let rec = node
        .enroll_fleet_node(req, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(rec))
}

async fn fleet_heartbeat(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<FleetHeartbeatRequest>,
) -> Result<Json<FleetNodeRecord>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    let rec = node
        .fleet_heartbeat_checked(req, &auth.principal, state.enterprise_auth)
        .map_err(map_hive_err)?;
    Ok(Json(rec))
}

#[derive(Deserialize)]
struct PublishPolicyReq {
    version: String,
    federation_mode: FederationMode,
    privacy_ceiling: PrivacyTier,
    require_peer_auth: bool,
    max_ttl_days: u32,
}

async fn publish_fleet_policy(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<PublishPolicyReq>,
) -> Result<Json<FleetPolicyBundle>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    let bundle = node
        .publish_fleet_policy(
            &req.version,
            req.federation_mode,
            req.privacy_ceiling,
            req.require_peer_auth,
            req.max_ttl_days,
            &auth.principal,
        )
        .map_err(map_hive_err)?;
    Ok(Json(bundle))
}

#[derive(Deserialize)]
struct RolloutReq {
    #[serde(default)]
    rollout_id: Option<String>,
    target_policy_version: String,
    stage: FleetRolloutStage,
}

async fn apply_fleet_rollout(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<RolloutReq>,
) -> Result<Json<FleetRolloutPlan>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    let plan = node
        .apply_fleet_rollout(
            req.rollout_id.as_deref(),
            &req.target_policy_version,
            req.stage,
            &auth.principal,
        )
        .map_err(map_hive_err)?;
    Ok(Json(plan))
}

#[derive(Deserialize, Default)]
struct DriftQuery {
    stale_after_secs: Option<i64>,
}

async fn detect_fleet_drift(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<DriftQuery>,
) -> Result<Json<FleetDriftReport>, (StatusCode, String)> {
    let node = state.node.read().await;
    let rep = node
        .detect_fleet_drift(q.stale_after_secs.unwrap_or(120), None, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(rep))
}

async fn revoke_fleet_node(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(node_id): Path<String>,
    body: Option<Json<ReasonReq>>,
) -> Result<Json<FleetNodeRecord>, (StatusCode, String)> {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "fleet_admin_revocation".into());
    let mut node = state.node.write().await;
    let rec = node
        .revoke_fleet_node(&node_id, &reason, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(rec))
}

#[derive(Deserialize, Default)]
struct LearningAnalyticsQuery {
    tenant_id: Option<String>,
    k_min: Option<usize>,
}

async fn learning_analytics(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<LearningAnalyticsQuery>,
) -> Result<Json<LearningAnalyticsReport>, (StatusCode, String)> {
    let tid = q.tenant_id.as_deref().or_else(|| auth.scoped_tenant());
    let node = state.node.read().await;
    let rep = node
        .compute_learning_analytics(&auth.principal, tid, q.k_min)
        .map_err(map_hive_err)?;
    Ok(Json(rep))
}

async fn list_marketplace(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Json<serde_json::Value> {
    let node = state.node.read().await;
    let catalog = node.builtin_marketplace_catalog();
    if auth.principal.role.is_cross_tenant() {
        let mut installed: Vec<&InstalledIntegrationRecord> =
            node.enterprise.marketplace_installs.values().collect();
        installed.sort_by(|a, b| a.id.cmp(&b.id));
        let mut revocations: Vec<&MarketplaceRevocationRecord> =
            node.enterprise.marketplace_revocations.values().collect();
        revocations.sort_by(|a, b| a.id.cmp(&b.id));
        Json(serde_json::json!({
            "catalog": catalog,
            "installed": installed,
            "revocations": revocations,
        }))
    } else {
        // Non-FleetAdmin callers see catalog + sanitized installed status (no cross-tenant admin usernames, M-06)
        let mut installed: Vec<serde_json::Value> = node
            .enterprise
            .marketplace_installs
            .values()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "version": r.version,
                    "granted_scopes": r.granted_scopes,
                    "installed_at": r.installed_at,
                    "enabled": r.enabled,
                })
            })
            .collect();
        installed.sort_by(|a, b| {
            a.get("id")
                .and_then(|v| v.as_str())
                .cmp(&b.get("id").and_then(|v| v.as_str()))
        });
        Json(serde_json::json!({
            "catalog": catalog,
            "installed": installed,
            "revocations": [],
        }))
    }
}

#[derive(Deserialize)]
struct InstallMarketplaceReq {
    #[serde(default)]
    integration_id: Option<String>,
    #[serde(default)]
    manifest: Option<MarketplaceIntegrationManifest>,
    #[serde(default)]
    granted_scopes: Vec<String>,
}

async fn install_marketplace(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<InstallMarketplaceReq>,
) -> Result<Json<InstalledIntegrationRecord>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    let manifest = match req.manifest {
        Some(m) => m,
        None => {
            let id = req.integration_id.as_deref().ok_or((
                StatusCode::BAD_REQUEST,
                "provide either manifest or integration_id".to_string(),
            ))?;
            node.builtin_marketplace_catalog()
                .into_iter()
                .find(|m| m.id == id)
                .ok_or((
                    StatusCode::NOT_FOUND,
                    format!("catalog integration '{id}' not found"),
                ))?
        }
    };
    let scopes = if req.granted_scopes.is_empty() {
        manifest.required_scopes.clone()
    } else {
        req.granted_scopes
    };
    let rec = node
        .install_marketplace_integration(manifest, scopes, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(rec))
}

async fn uninstall_marketplace(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let mut node = state.node.write().await;
    node.uninstall_marketplace_integration(&id, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(serde_json::json!({ "uninstalled": true, "id": id })))
}

async fn revoke_marketplace(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    body: Option<Json<ReasonReq>>,
) -> Result<Json<MarketplaceRevocationRecord>, (StatusCode, String)> {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "security_emergency_revocation".into());
    let mut node = state.node.write().await;
    let rec = node
        .revoke_marketplace_integration(&id, &reason, &auth.principal)
        .map_err(map_hive_err)?;
    Ok(Json(rec))
}

async fn prometheus_metrics(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let node = state.node.read().await;
    let body = node
        .render_prometheus_metrics(&auth.principal)
        .map_err(map_hive_err)?;
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    ))
}

#[cfg(test)]
mod tests {
    use hive_core::{
        fleet_enroll_signing_bytes, now_unix_secs, FederationMode, FleetEnrollRequest,
        FleetHeartbeatRequest, FleetRolloutStage, HiveNode, OidcJwtClaims, PrivacyTier,
        ProvenanceSigner, MIN_K_ANONYMITY,
    };

    use crate::api::{build_router, AppState};

    async fn spawn_enterprise_server(db_path: &std::path::Path) -> (String, String, String) {
        let node = HiveNode::open_persistent("ent-http", db_path).unwrap();
        let issuer_pk = node.signer.public_key_hex().to_string();
        let bootstrap_tok = "hive-bootstrap-fleet-admin-secret".to_string();
        let mut state = AppState::new_with_config(
            node,
            "http://127.0.0.1:0".into(),
            false,
            true,
            false,
            Some(bootstrap_tok.clone()),
            None,
        );
        state.enterprise_auth = true;
        {
            let mut n = state.node.write().await;
            n.set_oidc_issuer_pubkey(Some(issuer_pk.clone()));
        }
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), bootstrap_tok, issuer_pk)
    }

    #[tokio::test]
    async fn v200_live_http_rbac_multitenant_audit_fleet_analytics_marketplace_and_metrics() {
        let dir = std::env::temp_dir().join(format!("hive-v200-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ent.db");
        let (base, admin_tok, _issuer_pk) = spawn_enterprise_server(&db_path).await;
        let client = reqwest::Client::new();

        // 1. Unauthenticated access rejected (401) across protected routes including /metrics
        for path in [
            "/v1/engrams",
            "/v1/enterprise/tenants",
            "/v1/enterprise/audit/verify",
            "/v1/enterprise/fleet/drift",
            "/metrics",
        ] {
            let r = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED, "expected 401 on {path}");
        }

        // 2. Query-string credentials MUST ALWAYS return 401 (even with valid token!)
        for qs in [
            format!("token={admin_tok}"),
            format!("api_key={admin_tok}"),
            format!("access_token={admin_tok}"),
        ] {
            let r = client
                .get(format!("{base}/v1/engrams?{qs}"))
                .bearer_auth(&admin_tok)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "query credential must be rejected with 401: {qs}"
            );
        }

        // 3. Create 2 tenants & mint keys for all 4 non-fleet roles
        for (tid, name) in [("alpha", "Alpha Inc"), ("beta", "Beta LLC")] {
            let r = client
                .post(format!("{base}/v1/enterprise/tenants"))
                .bearer_auth(&admin_tok)
                .json(&serde_json::json!({ "tenant_id": tid, "display_name": name }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::OK);
        }

        let mint_key = |tid: &'static str, role: &'static str, label: &'static str| {
            let c = client.clone();
            let b = base.clone();
            let tok = admin_tok.clone();
            async move {
                let r = c
                    .post(format!("{b}/v1/enterprise/keys"))
                    .bearer_auth(&tok)
                    .json(&serde_json::json!({ "tenant_id": tid, "role": role, "label": label }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), reqwest::StatusCode::OK);
                let v: serde_json::Value = r.json().await.unwrap();
                (
                    v["record"]["key_id"].as_str().unwrap().to_string(),
                    v["plaintext_api_key"].as_str().unwrap().to_string(),
                )
            }
        };

        let (_v_id, alpha_viewer) = mint_key("alpha", "viewer", "alpha-v").await;
        let (_a_id, alpha_auditor) = mint_key("alpha", "auditor", "alpha-a").await;
        let (op_id, alpha_op) = mint_key("alpha", "operator", "alpha-o").await;
        let (_ta_id, alpha_ta) = mint_key("alpha", "tenant_admin", "alpha-ta").await;
        let (_bop_id, beta_op) = mint_key("beta", "operator", "beta-o").await;

        // 4. Strict RBAC matrix checks (denied requests return 403 and log into audit chain)
        // Viewer cannot write or read /metrics or audit
        assert_eq!(
            client
                .post(format!("{base}/v1/ingest"))
                .bearer_auth(&alpha_viewer)
                .json(&serde_json::json!({"content": "denied"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .get(format!("{base}/metrics"))
                .bearer_auth(&alpha_viewer)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/enterprise/audit"))
                .bearer_auth(&alpha_viewer)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        // Auditor CAN read audit & /metrics, CANNOT read/write raw engrams
        assert_eq!(
            client
                .get(format!("{base}/v1/enterprise/audit/verify"))
                .bearer_auth(&alpha_auditor)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let prom_resp = client
            .get(format!("{base}/metrics"))
            .bearer_auth(&alpha_auditor)
            .send()
            .await
            .unwrap();
        assert_eq!(prom_resp.status(), reqwest::StatusCode::OK);
        assert!(prom_resp.text().await.unwrap().contains("hive_engrams_total"));
        assert_eq!(
            client
                .get(format!("{base}/v1/engrams"))
                .bearer_auth(&alpha_auditor)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        // TenantAdmin CANNOT create tenants or escalate to fleet_admin
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/tenants"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({"tenant_id": "rogue", "display_name": "Rogue"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/keys"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({"tenant_id": "alpha", "role": "fleet_admin", "label": "esc"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // 5. Hard multi-tenant HTTP isolation between alpha and beta
        let a_ing: serde_json::Value = client
            .post(format!("{base}/v1/ingest"))
            .bearer_auth(&alpha_op)
            .json(&serde_json::json!({
                "content": "Vault credential ALPHA_HTTP_SECRET_101 for billing",
                "tier": "long",
                "tags": ["cohort:billing"],
                "provenance": { "source_id": "doc:billing-shared", "author_agent": "alice" }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let alpha_eid = a_ing["id"].as_str().unwrap().to_string();

        let b_ing: serde_json::Value = client
            .post(format!("{base}/v1/ingest"))
            .bearer_auth(&beta_op)
            .json(&serde_json::json!({
                "content": "Vault credential BETA_HTTP_SECRET_202 for billing",
                "tier": "long",
                "tags": ["cohort:billing"],
                "provenance": { "source_id": "doc:billing-shared", "author_agent": "bob" }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let beta_eid = b_ing["id"].as_str().unwrap().to_string();

        // Cross-tenant header spoofing -> 403
        assert_eq!(
            client
                .get(format!("{base}/v1/engrams"))
                .bearer_auth(&beta_op)
                .header("X-Hive-Tenant-Id", "alpha")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        // Cross-tenant direct ID inspection & pin -> 404
        assert_eq!(
            client
                .get(format!("{base}/v1/engrams/{alpha_eid}"))
                .bearer_auth(&beta_op)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/engrams/{alpha_eid}/pin"))
                .bearer_auth(&beta_op)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::NOT_FOUND
        );
        // Recall, FTS5, and MEMORY.md bridge export MUST NEVER leak across tenants
        let b_recall: serde_json::Value = client
            .post(format!("{base}/v1/recall"))
            .bearer_auth(&beta_op)
            .json(&serde_json::json!({"query_text": "Vault credential billing", "top_k": 10}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let b_recall_txt = b_recall.to_string();
        assert!(b_recall_txt.contains("BETA_HTTP_SECRET_202"));
        assert!(!b_recall_txt.contains("ALPHA_HTTP_SECRET_101"));

        let b_md = client
            .get(format!("{base}/v1/bridge/export-memory-md"))
            .bearer_auth(&beta_op)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(b_md.contains("BETA_HTTP_SECRET_202"));
        assert!(!b_md.contains("ALPHA_HTTP_SECRET_101"));

        // Revoking doc:billing-shared in alpha leaves beta intact
        assert_eq!(
            client
                .post(format!("{base}/v1/provenance/sources/revoke"))
                .bearer_auth(&alpha_op)
                .json(&serde_json::json!({"source_id": "doc:billing-shared", "reason": "alpha_only"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let beta_check: serde_json::Value = client
            .get(format!("{base}/v1/engrams/{beta_eid}"))
            .bearer_auth(&beta_op)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!beta_check["summary"]["provenance"]["revoked"].as_bool().unwrap());

        // 6. Instant API key revocation (<1s)
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/keys/{op_id}/revoke"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({"reason": "offboarded"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/engrams"))
                .bearer_auth(&alpha_op)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // 7. Audit chain verification + signed checkpoint (global checkpoint restricted to FleetAdmin, M-06)
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/audit/checkpoint"))
                .bearer_auth(&alpha_auditor)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        let cp_resp = client
            .post(format!("{base}/v1/enterprise/audit/checkpoint"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(cp_resp.status(), reqwest::StatusCode::OK);
        let ver: serde_json::Value = client
            .get(format!("{base}/v1/enterprise/audit/verify"))
            .bearer_auth(&alpha_auditor)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ver["verified"], true);
        assert!(ver["entries_checked"].as_u64().unwrap() >= 1);
        assert!(ver["checkpoints_checked"].as_u64().unwrap() >= 1);

        // 8. Fleet HTTP enroll, policy, rollout, heartbeat, drift, revoke
        let now = now_unix_secs();
        let edge_signer = ProvenanceSigner::generate_ephemeral("edge-http-1");
        let sig_bytes = fleet_enroll_signing_bytes(
            "edge-http-1",
            "alpha",
            edge_signer.public_key_hex(),
            now,
        );
        let sig_hex = edge_signer.sign_raw_bytes(&sig_bytes);
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/fleet/enroll"))
                .bearer_auth(&admin_tok)
                .json(&FleetEnrollRequest {
                    node_id: "edge-http-1".into(),
                    tenant_id: "alpha".into(),
                    pubkey_hex: edge_signer.public_key_hex().to_string(),
                    enrolled_at: now,
                    enrollment_sig_hex: sig_hex,
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let pol: serde_json::Value = client
            .post(format!("{base}/v1/enterprise/fleet/policies"))
            .bearer_auth(&admin_tok)
            .json(&serde_json::json!({
                "version": "pol-http-v1",
                "federation_mode": FederationMode::LocalOnly,
                "privacy_ceiling": PrivacyTier::LocalOnly,
                "require_peer_auth": true,
                "max_ttl_days": 60
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/fleet/rollouts"))
                .bearer_auth(&admin_tok)
                .json(&serde_json::json!({
                    "target_policy_version": "pol-http-v1",
                    "stage": FleetRolloutStage::Full
                }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        // Unsigned HTTP heartbeat under --enterprise-auth MUST fail closed (M-01)
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/fleet/heartbeat"))
                .bearer_auth(&admin_tok)
                .json(&FleetHeartbeatRequest {
                    node_id: "edge-http-1".into(),
                    applied_policy_version: Some("pol-http-v1".into()),
                    applied_policy_sha256: pol["policy_sha256"].as_str().map(str::to_string),
                    engram_count: 10,
                    timestamp: Some(now),
                    heartbeat_sig_hex: None,
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        // Properly Ed25519-signed heartbeat succeeds
        let hb_bytes = hive_core::fleet_heartbeat_signing_bytes(
            "edge-http-1",
            Some("pol-http-v1"),
            pol["policy_sha256"].as_str(),
            10,
            now,
        );
        let hb_sig = edge_signer.sign_raw_bytes(&hb_bytes);
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/fleet/heartbeat"))
                .bearer_auth(&admin_tok)
                .json(&FleetHeartbeatRequest {
                    node_id: "edge-http-1".into(),
                    applied_policy_version: Some("pol-http-v1".into()),
                    applied_policy_sha256: pol["policy_sha256"].as_str().map(str::to_string),
                    engram_count: 10,
                    timestamp: Some(now),
                    heartbeat_sig_hex: Some(hb_sig.clone()),
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let drift: serde_json::Value = client
            .get(format!("{base}/v1/enterprise/fleet/drift"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(drift["compliant_nodes"], 1);
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/fleet/nodes/edge-http-1/revoke"))
                .bearer_auth(&admin_tok)
                .json(&serde_json::json!({"reason": "retired"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/fleet/heartbeat"))
                .bearer_auth(&admin_tok)
                .json(&FleetHeartbeatRequest {
                    node_id: "edge-http-1".into(),
                    applied_policy_version: Some("pol-http-v1".into()),
                    applied_policy_sha256: pol["policy_sha256"].as_str().map(str::to_string),
                    engram_count: 10,
                    timestamp: Some(now),
                    heartbeat_sig_hex: Some(hb_sig),
                })
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // 9. Learning Analytics clamps k_min=1 -> 5
        let ana: serde_json::Value = client
            .get(format!("{base}/v1/enterprise/analytics/learning?k_min=1"))
            .bearer_auth(&alpha_auditor)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ana["k_anonymity_threshold"], MIN_K_ANONYMITY);

        // 10. Signed Marketplace install + revoke
        let mkt: serde_json::Value = client
            .get(format!("{base}/v1/enterprise/marketplace"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(mkt["catalog"].as_array().unwrap().len(), 5);
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/marketplace/install"))
                .bearer_auth(&admin_tok)
                .json(&serde_json::json!({"integration_id": "claude-code-enterprise"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/marketplace/claude-code-enterprise/revoke"))
                .bearer_auth(&admin_tok)
                .json(&serde_json::json!({"reason": "cve_test"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/marketplace/install"))
                .bearer_auth(&admin_tok)
                .json(&serde_json::json!({"integration_id": "claude-code-enterprise"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // 11. OIDC EdDSA JWT + instant token jti revocation over live HTTP
        let oidc_claims = OidcJwtClaims {
            sub: "jwt-alice".into(),
            jti: "jti-http-live-1".into(),
            tenant_id: "alpha".into(),
            role: "viewer".into(),
            exp: now + 3600,
            nbf: Some(now - 5),
            iss: Some("https://idp.alpha.example".into()),
            aud: None,
        };
        let reopened = HiveNode::open_persistent("ent-http", &db_path).unwrap();
        let jwt = reopened.issue_oidc_jwt(&oidc_claims).unwrap();
        assert_eq!(
            client
                .get(format!("{base}/v1/engrams"))
                .bearer_auth(&jwt)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/tokens/revoke"))
                .bearer_auth(&admin_tok)
                .json(&serde_json::json!({"token_id": "jti-http-live-1", "reason": "logout"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/v1/engrams"))
                .bearer_auth(&jwt)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // 12. Live /ui renders Enterprise Control Plane with zero ?token= query strings or inline onclick
        let ui_html = client
            .get(format!("{base}/ui"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(ui_html.contains("Enterprise Control Plane"));
        assert!(!ui_html.contains("?token="));

        // 13. v2.0.1 Live HTTP Hardening checks (C1/C-02/C-03/C2/M2/L3)
        // Unauthenticated /v1/status, /v1/federation/*, /v1/immune/* MUST be blocked (401/403)
        assert_eq!(
            client.get(format!("{base}/v1/status")).send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client.get(format!("{base}/v1/federation/manifest")).send().await.unwrap().status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/federation/auction"))
                .json(&serde_json::json!({"query_text": "test"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/federation/apply-policy"))
                .json(&serde_json::json!({"round": 999, "theta_fed": [0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0]}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/immune/vaccines/attest"))
                .json(&serde_json::json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        // TenantAdmin denied node-global FederationManage, BackupManage, tokens/revoke, import-memory-db
        let alpha_ta_k: serde_json::Value = client
            .post(format!("{base}/v1/enterprise/keys"))
            .bearer_auth(&admin_tok)
            .json(&serde_json::json!({"tenant_id": "alpha", "role": "tenant_admin", "label": "ta-sec"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let alpha_ta = alpha_ta_k["plaintext_api_key"].as_str().unwrap().to_string();
        assert_eq!(
            client
                .post(format!("{base}/v1/federation/consent"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({"mode": "mesh_enabled"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/admin/backup"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({"include_key": true}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/enterprise/tokens/revoke"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({"token_id": "other-tenant-jti", "reason": "dos"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/bridge/import-memory-db"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({"db_path": "/tmp/nope.db"}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        // Cross-tenant co_recalled_ids in feedback MUST return 404, forged origin_node MUST return 403
        assert_eq!(
            client
                .post(format!("{base}/v1/feedback"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({
                    "query_id": "q-sec-1",
                    "engram_id": alpha_eid,
                    "origin_node": "ent-http",
                    "reward": 1.0,
                    "session_id": "s1",
                    "co_recalled_ids": [beta_eid]
                }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .post(format!("{base}/v1/feedback"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({
                    "query_id": "q-sec-2",
                    "engram_id": alpha_eid,
                    "origin_node": "honest-peer",
                    "reward": -1.0,
                    "session_id": "s1",
                    "co_recalled_ids": []
                }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        // Tenant-scoped /metrics MUST NOT expose global egress or marketplace series
        let ta_metrics = client
            .get(format!("{base}/metrics"))
            .bearer_auth(&alpha_auditor)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(ta_metrics.contains("hive_engrams_total"));
        assert!(!ta_metrics.contains("hive_egress_confirmed_bytes_total"));
        assert!(!ta_metrics.contains("hive_marketplace_installed_total"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
