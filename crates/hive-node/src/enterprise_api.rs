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
            let key = hive_core::store::migration_job_map_key(tid, job_id);
            let allowed = node
                .migration_jobs
                .get(&key)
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
        (Method::GET, "/v1/engrams")
        | (Method::GET, "/v1/graph")
        | (Method::GET, "/v1/events")
        | (Method::GET, "/v1/graph/snapshot")
        | (Method::POST, "/v1/graph/layout")
        | (Method::GET, "/v1/vault/canvas")
        | (Method::GET, "/v1/vault/bases")
        | (Method::GET, "/v1/inbox")
        | (Method::GET, "/v1/serendipity")
        | (Method::GET, "/v1/self-improve/status")
        | (Method::GET, "/v1/self-improve/archive")
        | (Method::GET, "/v1/core-memory")
        | (Method::POST, "/v1/context/pack")
        | (Method::POST, "/v1/preflight/route")
        | (Method::POST, "/v1/preflight/check")
        | (Method::GET, "/v1/preflight/inventory") => Some(EngramRead),
        (Method::POST, "/v1/ingest")
        | (Method::POST, "/v1/ingest/conversation")
        | (Method::PUT, "/v1/core-memory")
        | (Method::POST, "/v1/preflight/record")
        | (Method::PUT, "/v1/preflight/inventory")
        | (Method::POST, "/v1/link")
        | (Method::POST, "/v1/feedback")
        | (Method::POST, "/v1/forage/admit")
        | (Method::POST, "/v1/serendipity")
        | (Method::POST, "/v1/self-improve/cycle") => Some(EngramWrite),
        (Method::POST, "/v1/recall") | (Method::POST, "/v1/recall/turbo") => Some(RecallRead),
        (Method::GET, "/v1/blood/status") => Some(StatusRead),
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
        | (Method::GET, "/v1/bridge/export-memory-md")
        | (Method::POST, "/v1/vault/sync")
        | (Method::POST, "/v1/vault/canvas") => Some(MigrateExecute),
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
            if let Some(sub) = path.strip_prefix("/v1/core-memory/") {
                if !sub.is_empty() && !sub.contains('/') {
                    return match *method {
                        Method::GET => Some(EngramRead),
                        Method::PUT => Some(EngramWrite),
                        _ => None,
                    };
                }
                if let Some(blk) = sub.strip_suffix("/history") {
                    if !blk.is_empty() && !blk.contains('/') && *method == Method::GET {
                        return Some(EngramRead);
                    }
                }
            }
            if *method == Method::POST {
                if let Some(id) = path.strip_prefix("/v1/self-improve/restore/") {
                    if !id.is_empty() && !id.contains('/') {
                        return Some(EngramWrite);
                    }
                }
            }
            if *method == Method::POST
                && path.starts_with("/v1/inbox/")
                && path.ends_with("/decide")
                && path.len() > "/v1/inbox//decide".len()
            {
                let inner = &path["/v1/inbox/".len()..path.len() - "/decide".len()];
                if !inner.is_empty() && !inner.contains('/') {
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
    // Under --enterprise-auth, /v1/status and /v1/federation/manifest are NOT exempt for unauthenticated callers
    // (require Bearer StatusRead / FederationManage), EXCEPT when a pinned peer presents signed Ed25519
    // X-Hive-Node-Id + X-Hive-Signature headers (strictly verified in the handlers + blocked under LocalOnly) (C1/N5).
    let has_peer_sig_headers = req.headers().get("x-hive-node-id").is_some()
        && req.headers().get("x-hive-signature").is_some()
        && req.headers().get(header::AUTHORIZATION).is_none();
    let is_peer_p2p_route = matches!(
        path.as_str(),
        "/v1/federation/auction"
            | "/v1/federation/fl-update"
            | "/v1/federation/apply-policy"
            | "/v1/immune/revocations"
            | "/v1/immune/vaccines/attest"
    ) || (path == "/v1/immune/antibodies" && method == Method::POST)
        || (method == Method::GET
            && has_peer_sig_headers
            && matches!(path.as_str(), "/v1/federation/manifest" | "/v1/status"));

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
        .compute_learning_analytics_checked(&auth.principal, tid, q.k_min, state.enterprise_auth)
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
        assert!(!ui_html.contains("onclick="), "embedded /ui must contain zero inline onclick handlers (N8)");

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

        // 14. v2.0.2 Live HTTP/WS/Enterprise-Federation Regression Closure (N3/N4/N5/N6/N7/L2/NEW-L2)
        // 14a. N3: Recall metrics MUST count exactly 1x (NOT 2x double-counted for FleetAdmin!)
        let parse_metric = |body: &str, name: &str| -> u64 {
            body.lines()
                .find(|l| l.starts_with(name) && !l.starts_with('#'))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(u64::MAX)
        };
        let fleet_before = client
            .get(format!("{base}/metrics"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let alpha_before = client
            .get(format!("{base}/metrics"))
            .bearer_auth(&alpha_auditor)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let f_before = parse_metric(&fleet_before, "hive_recall_requests_total");
        let a_before = parse_metric(&alpha_before, "hive_recall_requests_total");
        for i in 0..3 {
            assert_eq!(
                client
                    .post(format!("{base}/v1/recall"))
                    .bearer_auth(&alpha_ta)
                    .json(&serde_json::json!({"query_text": format!("metric check {i}"), "top_k": 3}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                reqwest::StatusCode::OK
            );
        }
        let fleet_after = client
            .get(format!("{base}/metrics"))
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let alpha_after = client
            .get(format!("{base}/metrics"))
            .bearer_auth(&alpha_auditor)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(
            parse_metric(&fleet_after, "hive_recall_requests_total") - f_before,
            3,
            "FleetAdmin /metrics must count HTTP recalls exactly 1x (not 2x)"
        );
        assert_eq!(
            parse_metric(&alpha_after, "hive_recall_requests_total") - a_before,
            3
        );

        // 14b. N4 / NEW-L1: Cross-tenant migration resume_job_id returns uniform 404 (not 400) & zero oracle
        let beta_ta_k: serde_json::Value = client
            .post(format!("{base}/v1/enterprise/keys"))
            .bearer_auth(&admin_tok)
            .json(&serde_json::json!({"tenant_id": "beta", "role": "tenant_admin", "label": "bta"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let beta_ta = beta_ta_k["plaintext_api_key"].as_str().unwrap().to_string();
        let md_payload = "## Memory One\nAlpha chunk one\n\n## Memory Two\nAlpha chunk two\n";
        let alpha_mig = client
            .post(format!("{base}/v1/migrate/import"))
            .bearer_auth(&alpha_ta)
            .json(&serde_json::json!({
                "format": "claude_code",
                "payload": md_payload,
                "resume_job_id": "shared-mig-name",
                "resume_offset": 0,
                "max_items_per_batch": 1
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(alpha_mig.status(), reqwest::StatusCode::OK);
        // Beta probing same job ID at offset=1 MUST get identical 404 status & message as a truly missing job ID
        let beta_probe_existing = client
            .post(format!("{base}/v1/migrate/import"))
            .bearer_auth(&beta_ta)
            .json(&serde_json::json!({
                "format": "claude_code",
                "payload": md_payload,
                "resume_job_id": "shared-mig-name",
                "resume_offset": 1,
                "max_items_per_batch": 1
            }))
            .send()
            .await
            .unwrap();
        let beta_probe_missing = client
            .post(format!("{base}/v1/migrate/import"))
            .bearer_auth(&beta_ta)
            .json(&serde_json::json!({
                "format": "claude_code",
                "payload": md_payload,
                "resume_job_id": "truly-missing-job",
                "resume_offset": 1,
                "max_items_per_batch": 1
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(beta_probe_existing.status(), reqwest::StatusCode::NOT_FOUND);
        assert_eq!(beta_probe_missing.status(), reqwest::StatusCode::NOT_FOUND);
        let msg_ex = beta_probe_existing.text().await.unwrap();
        let msg_ms = beta_probe_missing.text().await.unwrap();
        assert_eq!(
            msg_ex.replace("shared-mig-name", "<ID>"),
            msg_ms.replace("truly-missing-job", "<ID>"),
            "cross-tenant resume_job_id error must be indistinguishable from nonexistent ID"
        );
        // Beta starting its OWN fresh job with the same name at offset=0 succeeds cleanly (zero oracle!)
        let beta_own = client
            .post(format!("{base}/v1/migrate/import"))
            .bearer_auth(&beta_ta)
            .json(&serde_json::json!({
                "format": "claude_code",
                "payload": "## Beta Own\nBeta independent migration note\n",
                "resume_job_id": "shared-mig-name",
                "resume_offset": 0
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(beta_own.status(), reqwest::StatusCode::OK);

        // 14c. N6 / NEW-M1: Single-caller migrate/import with 6 spoofed author_agents MUST NOT bypass k >= 5!
        let spoof_lines: Vec<String> = (1..=6)
            .map(|i| {
                serde_json::json!({
                    "id": format!("spoof-mig-{i}"),
                    "memory": format!("Spoofed migration insight #{i}"),
                    "agent_id": format!("forged-agent-{i}"),
                    "categories": ["cohort:mig-spoof"]
                })
                .to_string()
            })
            .collect();
        assert_eq!(
            client
                .post(format!("{base}/v1/migrate/import"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({
                    "format": "mem0_jsonl",
                    "payload": spoof_lines.join("\n")
                }))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let ana_spoof: serde_json::Value = client
            .get(format!("{base}/v1/enterprise/analytics/learning?k_min=1"))
            .bearer_auth(&alpha_auditor)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !ana_spoof["published_cohorts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["cohort_tag"].as_str() == Some("cohort:mig-spoof")),
            "migrate/import spoofed author_agent must NOT bypass k >= 5"
        );

        // 14d. N7: Tenant-scoped /v1/audit/egress filters BEFORE applying limit
        assert_eq!(
            client
                .post(format!("{base}/v1/recall"))
                .bearer_auth(&alpha_ta)
                .json(&serde_json::json!({"query_text": "alpha egress probe", "include_peers": true}))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        for i in 0..3 {
            assert_eq!(
                client
                    .post(format!("{base}/v1/recall"))
                    .bearer_auth(&beta_ta)
                    .json(&serde_json::json!({"query_text": format!("beta egress flood {i}"), "include_peers": true}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                reqwest::StatusCode::OK
            );
        }
        let alpha_egress: serde_json::Value = client
            .get(format!("{base}/v1/audit/egress?limit=1"))
            .bearer_auth(&alpha_auditor)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            alpha_egress["count"].as_u64(),
            Some(1),
            "sibling-tenant egress traffic must NOT crowd out alpha's egress audit page"
        );

        // 14e. L2 / N9: Live WebSocket /v1/events MUST close with 1008 after API key revocation
        let ws_key_resp: serde_json::Value = client
            .post(format!("{base}/v1/enterprise/keys"))
            .bearer_auth(&admin_tok)
            .json(&serde_json::json!({"tenant_id": "alpha", "role": "viewer", "label": "ws-rev"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ws_key_id = ws_key_resp["record"]["key_id"].as_str().unwrap().to_string();
        let ws_key = ws_key_resp["plaintext_api_key"].as_str().unwrap().to_string();
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let host_port = base.trim_start_matches("http://");
            let mut stream = tokio::net::TcpStream::connect(host_port).await.unwrap();
            let ws_nonce = concat!("dGhlIHNhbXBs", "ZSBub25jZQ==");
            let req = format!(
                "GET /v1/events HTTP/1.1\r\nHost: {host_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_nonce}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {ws_key}\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut hs_buf = [0u8; 512];
            let n = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut hs_buf))
                .await
                .unwrap()
                .unwrap();
            let hs = String::from_utf8_lossy(&hs_buf[..n]);
            assert!(hs.starts_with("HTTP/1.1 101"), "expected WS 101 upgrade, got: {hs}");

            // Revoke the live WS key -> server MUST send Close frame with RFC 6455 status code 1008!
            assert_eq!(
                client
                    .post(format!("{base}/v1/enterprise/keys/{ws_key_id}/revoke"))
                    .bearer_auth(&admin_tok)
                    .json(&serde_json::json!({"reason": "ws-live-revoke"}))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                reqwest::StatusCode::OK
            );
            let mut close_buf = [0u8; 64];
            let cn = tokio::time::timeout(std::time::Duration::from_secs(4), stream.read(&mut close_buf))
                .await
                .expect("WS stream must receive close frame after revocation")
                .unwrap();
            assert!(cn >= 4, "expected RFC 6455 close frame >= 4 bytes, got {cn}");
            assert_eq!(close_buf[0] & 0x0f, 0x08, "expected WS Close opcode 0x8");
            let code = u16::from_be_bytes([close_buf[2], close_buf[3]]);
            assert_eq!(code, 1008, "expected WS Policy Violation close code 1008");
        }

        // 14f. N5: Live 2-node --enterprise-auth peer discovery (URL-only) & gossip manifest/FL status sync
        {
            let dir2 = std::env::temp_dir().join(format!("hive-v202-fed-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir2).unwrap();
            let db_a = dir2.join("peer_a.db");
            let db_b = dir2.join("peer_b.db");
            let mut node_a = HiveNode::open_persistent("ent-peer-a", &db_a).unwrap();
            let mut node_b = HiveNode::open_persistent("ent-peer-b", &db_b).unwrap();
            node_a.set_federation_policy(hive_core::FederationPolicy::for_mode(FederationMode::MeshEnabled, "test")).unwrap();
            node_b.set_federation_policy(hive_core::FederationPolicy::for_mode(FederationMode::MeshEnabled, "test")).unwrap();
            let pk_a = node_a.signer.public_key_hex().to_string();
            let pk_b = node_b.signer.public_key_hex().to_string();
            node_a.pin_trusted_peer("ent-peer-b", &pk_b).unwrap();
            node_b.pin_trusted_peer("ent-peer-a", &pk_a).unwrap();

            let lis_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr_a = lis_a.local_addr().unwrap();
            let lis_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr_b = lis_b.local_addr().unwrap();
            let ep_a = format!("http://{addr_a}");
            let ep_b = format!("http://{addr_b}");

            let mut st_a = AppState::new(node_a, ep_a.clone());
            st_a.enterprise_auth = true;
            st_a.require_peer_auth = true;
            st_a.allow_private_net = true;
            st_a.api_token = Some("fed-tok-a".into());

            let mut st_b = AppState::new(node_b, ep_b.clone());
            st_b.enterprise_auth = true;
            st_b.require_peer_auth = true;
            st_b.allow_private_net = true;
            st_b.api_token = Some("fed-tok-b".into());

            let app_a = build_router(st_a.clone());
            let app_b = build_router(st_b.clone());
            tokio::spawn(async move { axum::serve(lis_a, app_a).await.unwrap(); });
            tokio::spawn(async move { axum::serve(lis_b, app_b).await.unwrap(); });
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;

            // Unauthenticated callers on peer B STILL get 401
            assert_eq!(client.get(format!("{ep_b}/v1/federation/manifest")).send().await.unwrap().status(), reqwest::StatusCode::UNAUTHORIZED);
            assert_eq!(client.get(format!("{ep_b}/v1/status")).send().await.unwrap().status(), reqwest::StatusCode::UNAUTHORIZED);

            // URL-only POST /v1/federation/peers from peer A -> peer B uses governed_signed_get and succeeds!
            let reg = client
                .post(format!("{ep_a}/v1/federation/peers"))
                .bearer_auth("fed-tok-a")
                .json(&serde_json::json!({ "endpoint": ep_b }))
                .send()
                .await
                .unwrap();
            assert_eq!(reg.status(), reqwest::StatusCode::OK, "URL-only peer discovery between --enterprise-auth nodes must succeed");

            // Gossip loop (manifest refresh + FL status sync) succeeds cleanly between --enterprise-auth nodes!
            crate::gossip::gossip_once(&st_a).await;
            let a_egress = st_a.node.read().await.recent_egress_audit(20).unwrap();
            assert!(
                a_egress.iter().any(|e| e.kind == "gossip_manifest_fetch" && e.http_status == Some(200)),
                "gossip manifest fetch between --enterprise-auth nodes must return HTTP 200"
            );
            assert!(
                a_egress.iter().any(|e| e.kind == "gossip_fl_status_fetch" && e.http_status == Some(200)),
                "gossip FL status fetch between --enterprise-auth nodes must return HTTP 200"
            );
            let _ = std::fs::remove_dir_all(&dir2);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cortex_routes_rbac_permissions_and_live_http_endpoints() {
        use axum::http::Method;
        use hive_core::EnterprisePermission;

        // 1. Verify EVERY Cortex route is explicitly mapped in route_required_permission() (fail-closed)
        assert_eq!(
            super::route_required_permission(&Method::GET, "/v1/graph/snapshot"),
            Some(EnterprisePermission::EngramRead)
        );
        assert_eq!(
            super::route_required_permission(&Method::POST, "/v1/graph/layout"),
            Some(EnterprisePermission::EngramRead)
        );
        assert_eq!(
            super::route_required_permission(&Method::POST, "/v1/vault/sync"),
            Some(EnterprisePermission::MigrateExecute)
        );
        assert_eq!(
            super::route_required_permission(&Method::GET, "/v1/vault/canvas"),
            Some(EnterprisePermission::EngramRead)
        );
        assert_eq!(
            super::route_required_permission(&Method::POST, "/v1/vault/canvas"),
            Some(EnterprisePermission::MigrateExecute)
        );
        assert_eq!(
            super::route_required_permission(&Method::GET, "/v1/vault/bases"),
            Some(EnterprisePermission::EngramRead)
        );
        assert_eq!(
            super::route_required_permission(&Method::GET, "/v1/inbox"),
            Some(EnterprisePermission::EngramRead)
        );
        assert_eq!(
            super::route_required_permission(&Method::POST, "/v1/inbox/ibx_1234567890abcdef/decide"),
            Some(EnterprisePermission::EngramWrite)
        );
        assert_eq!(
            super::route_required_permission(&Method::POST, "/v1/inbox//decide"),
            None
        );
        assert_eq!(
            super::route_required_permission(&Method::GET, "/v1/serendipity"),
            Some(EnterprisePermission::EngramRead)
        );
        assert_eq!(
            super::route_required_permission(&Method::POST, "/v1/serendipity"),
            Some(EnterprisePermission::EngramWrite)
        );
        assert_eq!(
            super::route_required_permission(&Method::POST, "/v1/recall/turbo"),
            Some(EnterprisePermission::RecallRead)
        );
        assert_eq!(
            super::route_required_permission(&Method::GET, "/v1/blood/status"),
            Some(EnterprisePermission::StatusRead)
        );
        assert_eq!(
            super::route_required_permission(&Method::GET, "/v1/self-improve/status"),
            Some(EnterprisePermission::EngramRead)
        );
        assert_eq!(
            super::route_required_permission(&Method::POST, "/v1/self-improve/cycle"),
            Some(EnterprisePermission::EngramWrite)
        );
        // Unmapped sibling path must stay fail-closed (None)
        assert_eq!(
            super::route_required_permission(&Method::DELETE, "/v1/inbox/ibx_123"),
            None
        );

        // 2. Live HTTP end-to-end verification under --enterprise-auth
        let dir = std::env::temp_dir().join(format!("hive-cortex-http-{}", uuid::Uuid::new_v4()));
        let vault_root = dir.join("vaults");
        std::fs::create_dir_all(&vault_root).unwrap();
        let db_path = dir.join("cortex.db");

        let node = HiveNode::open_persistent("cortex-http", &db_path).unwrap();
        let bootstrap_tok = "hive-cortex-admin-secret".to_string();
        let mut state = AppState::new_with_config(
            node,
            "http://127.0.0.1:0".into(),
            false,
            true,
            false,
            Some(bootstrap_tok.clone()),
            Some(vault_root.clone()),
        );
        state.enterprise_auth = true;
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // Unauthenticated requests to all new routes must fail with 401
        for path in [
            "/v1/graph/snapshot",
            "/v1/vault/canvas",
            "/v1/vault/bases",
            "/v1/inbox",
            "/v1/serendipity",
            "/v1/blood/status",
        ] {
            let r = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED, "expected 401 on {path}");
        }

        // Ingest two cross-cluster engrams (one blocker, one capability) + one with a secret
        let e1: serde_json::Value = client
            .post(format!("{base}/v1/ingest"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "content": "Canvas rendering is blocked by slow quadtree collision checks under high latency",
                "kind": "task",
                "tier": "long",
                "tags": ["ui-graph"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let e1_id = e1["id"].as_str().unwrap().to_string();

        let e2: serde_json::Value = client
            .post(format!("{base}/v1/ingest"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "content": "Implemented native Blood Barnes-Hut quadtree solver cutting collision latency",
                "kind": "insight",
                "tier": "long",
                "tags": ["blood-engine"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let e2_id = e2["id"].as_str().unwrap().to_string();

        // Blood status
        let bstat: serde_json::Value = client
            .get(format!("{base}/v1/blood/status"))
            .bearer_auth(&bootstrap_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            bstat["protocol"] == "c-abi-staticlib-v1" || bstat["protocol"] == "ndjson-v1",
            "unexpected blood protocol: {bstat}"
        );

        // Graph snapshot & Barnes-Hut layout
        let gsnap: serde_json::Value = client
            .get(format!("{base}/v1/graph/snapshot"))
            .bearer_auth(&bootstrap_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(gsnap["total_nodes"], 2);

        let glayout: serde_json::Value = client
            .post(format!("{base}/v1/graph/layout"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "iterations": 30,
                "pinned": { &e1_id: { "x": 0.0, "y": 0.0 } }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(glayout["node_count"], 2);
        assert_eq!(glayout["positions"][&e1_id]["pinned"], true);

        // Turbo Recall
        let turbo: serde_json::Value = client
            .post(format!("{base}/v1/recall/turbo"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "query_text": "Barnes-Hut quadtree collision latency",
                "top_k": 5,
                "fusion": "rrf",
                "prefer_blood": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!turbo["hits"].as_array().unwrap().is_empty());
        assert_eq!(turbo["hits"][0]["engram_id"], e2_id);

        // Serendipity discover + enqueue to Review Inbox
        let ser: serde_json::Value = client
            .post(format!("{base}/v1/serendipity"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "anchor_ids": [e1_id],
                "enqueue_to_inbox": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!ser["bridges"].as_array().unwrap().is_empty());
        let ibx_id = ser["enqueued_inbox_ids"][0].as_str().unwrap().to_string();

        // Inbox list + approve decision
        let inbox_list: serde_json::Value = client
            .get(format!("{base}/v1/inbox"))
            .bearer_auth(&bootstrap_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(inbox_list["total"].as_u64().unwrap() >= 1);

        let decided: serde_json::Value = client
            .post(format!("{base}/v1/inbox/{ibx_id}/decide"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "action": "approve",
                "reason": "verified bridge"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(decided["new_status"], "accepted");
        assert!(decided["created_engram_id"].as_str().is_some());

        // Vault sync + JSON Canvas + Bases
        let my_vault = vault_root.join("my-cortex");
        let sync_res: serde_json::Value = client
            .post(format!("{base}/v1/vault/sync"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "vault_path": my_vault.to_string_lossy(),
                "direction": "export"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(sync_res["exported_notes"].as_u64().unwrap() >= 2);
        assert_eq!(sync_res["canvas_written"], "HiveCortex.canvas");
        assert_eq!(sync_res["bases_written"], "HiveCortex.base");

        // Escaping --import-dir must be rejected
        let escape_res = client
            .post(format!("{base}/v1/vault/sync"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "vault_path": "/tmp/outside-import-dir",
                "direction": "export"
            }))
            .send()
            .await
            .unwrap();
        assert!(escape_res.status().is_client_error());

        let canvas_env: serde_json::Value = client
            .get(format!("{base}/v1/vault/canvas"))
            .bearer_auth(&bootstrap_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(canvas_env["spec"], "jsoncanvas-1.0");

        let bases_env: serde_json::Value = client
            .get(format!("{base}/v1/vault/bases"))
            .bearer_auth(&bootstrap_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bases_env["spec"], "obsidian-bases-1.0");
        assert!(!bases_env["yaml"].as_str().unwrap().to_ascii_lowercase().contains("mapme"));

        // Self-Improve (PSI-first + L1-L2 RSI) status + cycle + fail-closed 403 GO gate
        let si_status: serde_json::Value = client
            .get(format!("{base}/v1/self-improve/status"))
            .bearer_auth(&bootstrap_tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(si_status["mode"], "psi_first_rsi_l1_l2");
        assert_eq!(si_status["rsi_max_level"], 2);

        let si_ok: serde_json::Value = client
            .post(format!("{base}/v1/self-improve/cycle"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "run_psi": true,
                "run_rsi": true,
                "rsi_level": 1,
                "observed_tasks": ["run security audit", "run security audit", "run security audit"]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(si_ok["ok"], true);
        assert_eq!(si_ok["psi_phases"].as_array().unwrap().len(), 4);

        let si_blocked = client
            .post(format!("{base}/v1/self-improve/cycle"))
            .bearer_auth(&bootstrap_tok)
            .json(&serde_json::json!({
                "rsi_level": 3,
                "action_kind": "weight_rewrite"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(si_blocked.status(), reqwest::StatusCode::FORBIDDEN);
        let si_blocked_body: serde_json::Value = si_blocked.json().await.unwrap();
        assert_eq!(si_blocked_body["ok"], false);
        assert!(si_blocked_body["blocked_reason"].as_str().is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
