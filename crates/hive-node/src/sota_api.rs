use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};

use hive_core::{
    get_core_memory_block, get_core_memory_history, ingest_conversation_with_candidates,
    list_core_memory_blocks, list_self_improve_archive, pack_context, parse_slm_json_candidates,
    put_core_memory_block, restore_self_improve_archive, ContextPackRequest, ContextPackResponse,
    ConversationIngestRequest, ConversationIngestResponse, CoreMemoryBlock, CoreMemoryError,
    CoreMemoryHistoryResponse, CoreMemoryListResponse, CoreMemoryPutRequest,
    ExtractedFactCandidate, InboxError, SelfImproveArchiveResponse, SelfImproveRestoreResponse,
};

use crate::api::{record_compliance_audit_strict, AppState};
use crate::embedders::build_pooled_http_client;
use crate::enterprise_api::AuthContext;

/// Mounts Phase 2 SOTA HTTP endpoints (Conversation Extractor, Core Memory,
/// Budget-Aware Context Compiler, and Self-Improve Undo Archive/Restore).
pub fn sota_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/ingest/conversation", post(sota_ingest_conversation))
        .route(
            "/v1/core-memory",
            get(sota_core_memory_list).put(sota_core_memory_put_root),
        )
        .route(
            "/v1/core-memory/:block",
            get(sota_core_memory_get).put(sota_core_memory_put),
        )
        .route(
            "/v1/core-memory/:block/history",
            get(sota_core_memory_history),
        )
        .route("/v1/context/pack", post(sota_context_pack))
        .route("/v1/self-improve/archive", get(sota_self_improve_archive))
        .route(
            "/v1/self-improve/restore/:id",
            post(sota_self_improve_restore),
        )
}

fn map_core_err(err: CoreMemoryError) -> (StatusCode, String) {
    match err {
        CoreMemoryError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
        CoreMemoryError::Conflict(m) => (StatusCode::CONFLICT, m),
        CoreMemoryError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
        CoreMemoryError::NotFound(m) => (StatusCode::NOT_FOUND, m),
        CoreMemoryError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
    }
}

fn actor_subject(auth: &AuthContext) -> String {
    if auth.principal.subject.is_empty() {
        "local-operator".to_string()
    } else {
        auth.principal.subject.clone()
    }
}

async fn try_ollama_slm_extract(
    state: &AppState,
    req: &ConversationIngestRequest,
) -> Option<Vec<ExtractedFactCandidate>> {
    let want_slm = req.use_slm || req.extractor.trim().eq_ignore_ascii_case("ollama");
    if !want_slm {
        return None;
    }
    let egress = state.model_egress.as_ref()?;
    let base_url = std::env::var("HIVE_OLLAMA_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:11434".to_string());
    let model = std::env::var("HIVE_SLM_MODEL").unwrap_or_else(|_| "qwen2.5:3b".to_string());
    let transcript: String = req
        .turns
        .iter()
        .enumerate()
        .map(|(i, t)| format!("[turn {i} {}] {}", t.role, t.content))
        .collect::<Vec<_>>()
        .join("\n");
    let prompt = format!(
        "Extract atomic factual memories as a JSON array of objects with keys \
         `content`, `kind` (fact|preference|procedure|insight), `turn_index`. \
         Return JSON array only.\n\n{transcript}"
    );
    let body = serde_json::json!({
        "model": model,
        "prompt": prompt,
        "stream": false
    });
    let client = build_pooled_http_client(12);
    let url = format!("{}/api/generate", base_url.trim_end_matches('/'));
    let resp = egress
        .post_json(&client, &url, "conversation_slm_ollama", &model, None, &body)
        .await?;
    if !resp.status().is_success() {
        return None;
    }
    let val: serde_json::Value = resp.json().await.ok()?;
    let raw = val.get("response").and_then(|v| v.as_str())?;
    parse_slm_json_candidates(raw, &req.turns, &req.tags)
}

async fn sota_ingest_conversation(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ConversationIngestRequest>,
) -> Result<Json<ConversationIngestResponse>, (StatusCode, String)> {
    if req.turns.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "turns array must contain at least one message".into(),
        ));
    }
    let tenant_id = auth.write_tenant(req.tenant_id.as_deref())?;
    let slm_candidates = try_ollama_slm_extract(&state, &req).await;
    let resp = {
        let mut node = state.node.write().await;
        let out = ingest_conversation_with_candidates(&mut node, &tenant_id, &req, slm_candidates)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if state.enterprise_auth && !req.dry_run {
            record_compliance_audit_strict(
                &mut node,
                &tenant_id,
                &auth,
                "POST",
                "/v1/ingest/conversation",
                &serde_json::json!({
                    "action": "sota.ingest_conversation",
                    "session_id": out.session_id,
                    "extractor_used": out.extractor_used,
                    "counts": out.counts
                }),
            )?;
        }
        out
    };
    state.flush_events().await;
    Ok(Json(resp))
}

async fn sota_core_memory_list(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Json<CoreMemoryListResponse> {
    let tid = auth.scoped_tenant().unwrap_or("default");
    let mut node = state.node.write().await;
    Json(list_core_memory_blocks(&mut node, tid))
}

async fn sota_core_memory_get(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(block): Path<String>,
) -> Result<Json<CoreMemoryBlock>, (StatusCode, String)> {
    let tid = auth.scoped_tenant().unwrap_or("default");
    let mut node = state.node.write().await;
    get_core_memory_block(&mut node, tid, &block)
        .map(Json)
        .map_err(map_core_err)
}

async fn sota_core_memory_put_root(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CoreMemoryPutRequest>,
) -> Result<Json<CoreMemoryBlock>, (StatusCode, String)> {
    let block = req.block.clone().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "missing required 'block' field in PUT /v1/core-memory body".into(),
        )
    })?;
    sota_core_memory_put_inner(state, auth, block, req).await
}

async fn sota_core_memory_put(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(block): Path<String>,
    Json(req): Json<CoreMemoryPutRequest>,
) -> Result<Json<CoreMemoryBlock>, (StatusCode, String)> {
    sota_core_memory_put_inner(state, auth, block, req).await
}

async fn sota_core_memory_put_inner(
    state: AppState,
    auth: AuthContext,
    block: String,
    req: CoreMemoryPutRequest,
) -> Result<Json<CoreMemoryBlock>, (StatusCode, String)> {
    let tenant_id = auth.write_tenant(None)?;
    let actor = actor_subject(&auth);
    let updated = {
        let mut node = state.node.write().await;
        let blk = put_core_memory_block(&mut node, &tenant_id, &block, &req, &actor)
            .map_err(map_core_err)?;
        if state.enterprise_auth {
            record_compliance_audit_strict(
                &mut node,
                &tenant_id,
                &auth,
                "PUT",
                &format!("/v1/core-memory/{}", blk.block),
                &serde_json::json!({
                    "action": "sota.core_memory_put",
                    "block": blk.block,
                    "version": blk.version,
                    "content_sha256": blk.content_sha256
                }),
            )?;
        }
        blk
    };
    state.flush_events().await;
    Ok(Json(updated))
}

async fn sota_core_memory_history(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(block): Path<String>,
) -> Result<Json<CoreMemoryHistoryResponse>, (StatusCode, String)> {
    let tid = auth.scoped_tenant().unwrap_or("default");
    let node = state.node.read().await;
    get_core_memory_history(&node, tid, &block)
        .map(Json)
        .map_err(map_core_err)
}

async fn sota_context_pack(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ContextPackRequest>,
) -> Result<Json<ContextPackResponse>, (StatusCode, String)> {
    if req.query_text.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "query_text must not be empty".into(),
        ));
    }
    let tid = auth.scoped_tenant().unwrap_or("default");
    let node = state.node.read().await;
    let preflight_block = if req.include_preflight {
        let pf_req = hive_core::preflight::PreflightRouteRequest {
            session_id: req
                .session_id
                .clone()
                .unwrap_or_else(|| "context-pack".to_string()),
            message: req.query_text.clone(),
            budget: 12,
            tenant_id: Some(tid.to_string()),
        };
        hive_core::preflight::preflight_route(&node, &state.blood, tid, &pf_req)
            .ok()
            .map(|r| r.block)
            .filter(|b| !b.trim().is_empty())
    } else {
        None
    };
    Ok(Json(pack_context(
        &node,
        &state.blood,
        tid,
        &req,
        preflight_block.as_deref(),
    )))
}

async fn sota_self_improve_archive(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Json<SelfImproveArchiveResponse> {
    let node = state.node.read().await;
    Json(list_self_improve_archive(&node, auth.scoped_tenant()))
}

async fn sota_self_improve_restore(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<SelfImproveRestoreResponse>, (StatusCode, String)> {
    let actor = actor_subject(&auth);
    let resp = {
        let mut node = state.node.write().await;
        let out = restore_self_improve_archive(&mut node, auth.scoped_tenant(), &id, &actor)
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
                &format!("/v1/self-improve/restore/{id}"),
                &serde_json::json!({
                    "action": "sota.self_improve_restore",
                    "archive_id": out.id,
                    "target_kind": out.target_kind,
                    "target_key": out.target_key,
                    "restored_at": out.restored_at
                }),
            )?;
        }
        out
    };
    state.flush_events().await;
    Ok(Json(resp))
}

#[cfg(test)]
#[path = "sota_api_tests.rs"]
mod tests;
