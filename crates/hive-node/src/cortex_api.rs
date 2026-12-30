use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use hive_core::{
    build_graph_snapshot, compute_graph_layout, decide_inbox_item, discover_serendipity_bridges,
    execute_turbo_recall, export_json_canvas, generate_obsidian_bases, get_self_improve_status,
    list_inbox_items, run_self_improve_cycle, sync_vault, validate_and_import_json_canvas,
    BloodStatusReport, GraphLayoutRequest, GraphLayoutResponse, GraphSnapshotQuery,
    GraphSnapshotResponse, HiveError, HiveEvent, InboxDecideRequest, InboxDecideResponse,
    InboxError, InboxListQuery, InboxListResponse, SelfImproveCycleRequest,
    SelfImproveStatusResponse, SerendipityDiscoverRequest, SerendipityQuery, SerendipityResponse,
    TurboRecallRequest, TurboRecallResponse, VaultBasesQuery, VaultCanvasImportRequest,
    VaultCanvasImportResponse, VaultCanvasQuery, VaultSyncRequest, VaultSyncResponse,
};

use crate::api::{record_compliance_audit_strict, AppState, ScopedHiveEvent};
use crate::enterprise_api::AuthContext;

/// Mounts all HIVE MIND Cortex + Self-Improve HTTP routes.
pub fn cortex_routes() -> Router<AppState> {
    Router::new()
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
        .route("/v1/self-improve/status", get(cortex_self_improve_status))
        .route("/v1/self-improve/cycle", post(cortex_self_improve_cycle))
}

async fn cortex_graph_snapshot(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<GraphSnapshotQuery>,
) -> Json<GraphSnapshotResponse> {
    let node = state.node.read().await;
    Json(build_graph_snapshot(&node, &state.blood, auth.scoped_tenant(), &query))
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
            HiveError::Security(msg) if state.enterprise_auth && state.import_dir.is_none() => {
                (StatusCode::FORBIDDEN, msg)
            }
            HiveError::Security(msg) | HiveError::InvalidTransition(msg) => {
                (StatusCode::BAD_REQUEST, msg)
            }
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
    Json(discover_serendipity_bridges(
        &mut node,
        &state.blood,
        auth.scoped_tenant(),
        &req,
        query.mode.as_deref(),
        min_score,
    ))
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
    Json(execute_turbo_recall(&node, &state.blood, auth.scoped_tenant(), &req))
}

async fn cortex_blood_status(State(state): State<AppState>) -> Json<BloodStatusReport> {
    Json(state.blood.status())
}

async fn cortex_self_improve_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Json<SelfImproveStatusResponse> {
    let node = state.node.read().await;
    Json(get_self_improve_status(&node, auth.scoped_tenant()))
}

async fn cortex_self_improve_cycle(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    body: Option<Json<SelfImproveCycleRequest>>,
) -> Result<Response, (StatusCode, String)> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let tenant_id = auth.write_tenant(None)?;
    let (resp, blocked) = {
        let mut node = state.node.write().await;
        let out = run_self_improve_cycle(&mut node, &state.blood, &tenant_id, &req)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tenant_id,
                &auth,
                "POST",
                "/v1/self-improve/cycle",
                &serde_json::json!({
                    "action": "cortex.self_improve_cycle",
                    "rsi_level": req.rsi_level,
                    "blocked": out.1,
                    "blocked_reason": out.0.blocked_reason
                }),
            )?;
        }
        out
    };
    state.flush_events().await;
    if blocked {
        Ok((StatusCode::FORBIDDEN, Json(resp)).into_response())
    } else {
        Ok((StatusCode::OK, Json(resp)).into_response())
    }
}
