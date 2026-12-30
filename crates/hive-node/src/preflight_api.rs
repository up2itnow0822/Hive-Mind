use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};

use hive_core::preflight::{
    preflight_check, preflight_get_inventory, preflight_put_inventory, preflight_record,
    preflight_route, PreflightCheckRequest, PreflightCheckResponse, PreflightInventoryPutRequest,
    PreflightInventoryPutResponse, PreflightInventoryQuery, PreflightInventoryResponse,
    PreflightRecordRequest, PreflightRecordResponse, PreflightRouteRequest, PreflightRouteResponse,
};
use hive_core::{HiveError, DEFAULT_TENANT_ID};

use crate::api::{record_compliance_audit_strict, AppState};
use crate::enterprise_api::AuthContext;

pub fn preflight_router() -> Router<AppState> {
    Router::new()
        .route("/v1/preflight/route", post(preflight_route_handler))
        .route("/v1/preflight/check", post(preflight_check_handler))
        .route("/v1/preflight/record", post(preflight_record_handler))
        .route(
            "/v1/preflight/inventory",
            get(preflight_inventory_get_handler).put(preflight_inventory_put_handler),
        )
}

pub fn preflight_routes() -> Router<AppState> {
    preflight_router()
}

fn map_preflight_error(err: HiveError) -> (StatusCode, String) {
    match err {
        HiveError::Security(msg) | HiveError::InvalidTransition(msg) => {
            (StatusCode::BAD_REQUEST, msg)
        }
        HiveError::NotFound(msg) => (StatusCode::NOT_FOUND, msg),
        other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    }
}

pub async fn preflight_route_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<PreflightRouteRequest>,
) -> Result<Json<PreflightRouteResponse>, (StatusCode, String)> {
    let tenant_id = auth
        .scoped_tenant()
        .unwrap_or(DEFAULT_TENANT_ID)
        .to_string();
    let node = state.node.read().await;
    let resp =
        preflight_route(&node, &state.blood, &tenant_id, &req).map_err(map_preflight_error)?;
    Ok(Json(resp))
}

pub async fn preflight_check_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<PreflightCheckRequest>,
) -> Result<Json<PreflightCheckResponse>, (StatusCode, String)> {
    let tenant_id = auth
        .scoped_tenant()
        .unwrap_or(DEFAULT_TENANT_ID)
        .to_string();
    let resp = {
        let mut node = state.node.write().await;
        let out = preflight_check(&node, &tenant_id, &req).map_err(map_preflight_error)?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tenant_id,
                &auth,
                "POST",
                "/v1/preflight/check",
                &serde_json::json!({
                    "action": "cortex.preflight_check",
                    "tool_name": req.tool_name,
                    "allowed": out.allowed,
                    "fail_closed": out.fail_closed,
                    "rule_id": out.rule_id,
                }),
            )?;
        }
        out
    };
    Ok(Json(resp))
}

pub async fn preflight_record_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<PreflightRecordRequest>,
) -> Result<Json<PreflightRecordResponse>, (StatusCode, String)> {
    let tenant_id = auth.write_tenant(req.tenant_id.as_deref())?;
    let resp = {
        let mut node = state.node.write().await;
        let out = preflight_record(&mut node, &tenant_id, &req).map_err(map_preflight_error)?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tenant_id,
                &auth,
                "POST",
                "/v1/preflight/record",
                &serde_json::json!({
                    "action": "cortex.preflight_record",
                    "tool_name": req.tool_name,
                    "status": out.status,
                    "asset_id": out.asset.as_ref().map(|a| a.id.as_str()),
                    "inbox_item_id": out.inbox_item_id,
                }),
            )?;
        }
        out
    };
    state.flush_events().await;
    Ok(Json(resp))
}

pub async fn preflight_inventory_get_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<PreflightInventoryQuery>,
) -> Result<Json<PreflightInventoryResponse>, (StatusCode, String)> {
    let node = state.node.read().await;
    let resp = preflight_get_inventory(&node, auth.scoped_tenant(), &query)
        .map_err(map_preflight_error)?;
    Ok(Json(resp))
}

pub async fn preflight_inventory_put_handler(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<PreflightInventoryPutRequest>,
) -> Result<Json<PreflightInventoryPutResponse>, (StatusCode, String)> {
    let tenant_id = auth.write_tenant(req.tenant_id.as_deref())?;
    let resp = {
        let mut node = state.node.write().await;
        let out = preflight_put_inventory(&node, &tenant_id, &req).map_err(map_preflight_error)?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tenant_id,
                &auth,
                "PUT",
                "/v1/preflight/inventory",
                &serde_json::json!({
                    "action": "cortex.preflight_inventory_put",
                    "upserted_assets": out.upserted_assets,
                    "upserted_rules": out.upserted_rules,
                    "replace": req.replace,
                }),
            )?;
        }
        out
    };
    Ok(Json(resp))
}
