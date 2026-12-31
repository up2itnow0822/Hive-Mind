use axum::http::Method;
use hive_core::{EnterprisePermission, HiveNode};

use crate::api::{build_router, AppState};
use crate::enterprise_api::route_required_permission;

async fn spawn_test_server() -> (reqwest::Client, String) {
    let node = HiveNode::new_in_memory("sota-http-test");
    let state = AppState::new(node, "http://127.0.0.1:0".into());
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (reqwest::Client::new(), format!("http://{addr}"))
}

#[test]
fn phase2_sota_routes_mapped_fail_closed_in_rbac() {
    use EnterprisePermission::*;
    let cases = [
        (Method::POST, "/v1/ingest/conversation", Some(EngramWrite)),
        (Method::GET, "/v1/core-memory", Some(EngramRead)),
        (Method::PUT, "/v1/core-memory", Some(EngramWrite)),
        (Method::GET, "/v1/core-memory/persona", Some(EngramRead)),
        (Method::PUT, "/v1/core-memory/operating_rules", Some(EngramWrite)),
        (Method::GET, "/v1/core-memory/operating_rules/history", Some(EngramRead)),
        (Method::POST, "/v1/context/pack", Some(EngramRead)),
        (Method::POST, "/v1/preflight/route", Some(EngramRead)),
        (Method::POST, "/v1/preflight/check", Some(EngramRead)),
        (Method::POST, "/v1/preflight/record", Some(EngramWrite)),
        (Method::GET, "/v1/preflight/inventory", Some(EngramRead)),
        (Method::PUT, "/v1/preflight/inventory", Some(EngramWrite)),
        (Method::GET, "/v1/self-improve/archive", Some(EngramRead)),
        (Method::POST, "/v1/self-improve/restore/undo_abc", Some(EngramWrite)),
        (Method::DELETE, "/v1/core-memory/persona", None),
        (Method::GET, "/v1/self-improve/restore/undo_abc", None),
    ];
    for (method, path, expected) in cases {
        assert_eq!(route_required_permission(&method, path), expected, "RBAC mismatch for {method} {path}");
    }
}

#[tokio::test]
async fn live_http_conversation_supersession_and_as_of_time_travel() {
    let (client, base) = spawn_test_server().await;
    let r1 = client
        .post(format!("{base}/v1/ingest/conversation"))
        .json(&serde_json::json!({
            "session_id": "sota-1",
            "turns": [{"role": "user", "content": "Primary production database is MySQL 8.0 since 2025-01-15.", "timestamp": 1736899200}]
        }))
        .send().await.unwrap();
    assert_eq!(r1.status(), 200);

    let j2: serde_json::Value = client
        .post(format!("{base}/v1/ingest/conversation"))
        .json(&serde_json::json!({
            "session_id": "sota-2",
            "turns": [{"role": "user", "content": "We migrated our primary production database from MySQL 8.0 to PostgreSQL 16 on 2026-12-01.", "timestamp": 1796083200}]
        }))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(j2["counts"]["supersede"], 1);

    let hist: serde_json::Value = client
        .post(format!("{base}/v1/recall/turbo"))
        .json(&serde_json::json!({"query_text": "primary production database", "as_of": 1760000000, "top_k": 3}))
        .send().await.unwrap().json().await.unwrap();
    assert!(hist["hits"][0]["content"].as_str().unwrap().contains("MySQL 8.0"));

    let curr: serde_json::Value = client
        .post(format!("{base}/v1/recall/turbo"))
        .json(&serde_json::json!({"query_text": "primary production database", "top_k": 3}))
        .send().await.unwrap().json().await.unwrap();
    assert!(curr["hits"][0]["content"].as_str().unwrap().contains("PostgreSQL 16"));
}

#[tokio::test]
async fn live_http_core_memory_context_pack_and_archive_restore() {
    let (client, base) = spawn_test_server().await;
    let put1 = client
        .put(format!("{base}/v1/core-memory/operating_rules"))
        .json(&serde_json::json!({"content": "Always run full release gate before tagging.", "expected_version": 0, "reason": "initial"}))
        .send().await.unwrap();
    assert_eq!(put1.status(), 200);

    let conflict = client
        .put(format!("{base}/v1/core-memory/operating_rules"))
        .json(&serde_json::json!({"content": "Stale overwrite", "expected_version": 0}))
        .send().await.unwrap();
    assert_eq!(conflict.status(), 409);

    let packed: serde_json::Value = client
        .post(format!("{base}/v1/context/pack"))
        .json(&serde_json::json!({"query_text": "release gate", "token_budget": 120, "include_core_blocks": ["operating_rules"]}))
        .send().await.unwrap().json().await.unwrap();
    assert!(packed["tokens_used"].as_u64().unwrap() <= 120);
    assert!(packed["compiled_prompt"].as_str().unwrap().contains("operating_rules"));

    let arch = client.get(format!("{base}/v1/self-improve/archive")).send().await.unwrap();
    assert_eq!(arch.status(), 200);
    let nf = client.post(format!("{base}/v1/self-improve/restore/does_not_exist")).send().await.unwrap();
    assert_eq!(nf.status(), 404);
}

#[tokio::test]
async fn live_http_preflight_inventory_route_check_and_record() {
    let (client, base) = spawn_test_server().await;
    let put = client
        .put(format!("{base}/v1/preflight/inventory"))
        .json(&serde_json::json!({
            "assets": [{
                "id": "asset_openai_prod",
                "kind": "account",
                "name": "OpenAI Production",
                "service": "openai",
                "desc": "Existing OpenAI API key in 1Password",
                "key_ref": "op://vault/openai/api_key",
                "aliases": ["openai", "chatgpt"]
            }]
        }))
        .send().await.unwrap();
    assert_eq!(put.status(), 200);

    let route: serde_json::Value = client
        .post(format!("{base}/v1/preflight/route"))
        .json(&serde_json::json!({
            "session_id": "pf-s1",
            "message": "Set up OpenAI API key for production"
        }))
        .send().await.unwrap().json().await.unwrap();
    assert!(!route["turn_sha256"].as_str().unwrap_or("").is_empty());

    let chk: serde_json::Value = client
        .post(format!("{base}/v1/preflight/check"))
        .json(&serde_json::json!({
            "session_id": "pf-s1",
            "tool_name": "mcp__openai__create_api_key",
            "arguments": {"service": "openai"},
            "user_message": "don't create a new openai key"
        }))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(chk["allowed"], false);

    let rec: serde_json::Value = client
        .post(format!("{base}/v1/preflight/record"))
        .json(&serde_json::json!({
            "session_id": "pf-s1",
            "tool_name": "mcp__flyio__signup",
            "arguments": {},
            "tool_response": {"ok": true, "errors": []},
            "kind": "account",
            "name": "Fly.io",
            "service": "flyio",
            "desc": "Fly.io production org",
            "key_ref": "op://vault/flyio/token"
        }))
        .send().await.unwrap().json().await.unwrap();
    assert_eq!(rec["status"], "recorded");
    assert!(rec["inbox_item_id"].as_str().is_some());
}
