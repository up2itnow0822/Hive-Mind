use rusqlite::Connection;
use serde_json::{json, Value};

use crate::blood_bridge::BloodBridge;
use crate::node::HiveNode;

use super::tests::sample_asset;
use super::*;

fn record_req(tool: &str, args: Value, resp: Value) -> PreflightRecordRequest {
    PreflightRecordRequest {
        session_id: "s1".into(),
        tool_name: tool.into(),
        arguments: args,
        tool_response: resp,
        kind: None,
        name: None,
        service: None,
        desc: None,
        key_ref: None,
        aliases: Vec::new(),
        covers: Vec::new(),
        substitute_for: Vec::new(),
        tenant_id: None,
    }
}

#[test]
fn pf6_sqlite_atomic_persistence_and_rollback() {
    let conn = Connection::open_in_memory().unwrap();
    init_schema(&conn).unwrap();
    let ps = PreflightStore::new(&conn);
    let good = materialize_asset(
        "default",
        &sample_asset("acc-gh", "account", "GitHub", "github"),
        100,
    );
    ps.upsert_asset(&good).unwrap();
    assert_eq!(ps.list_assets(Some("default"), None).unwrap().len(), 1);

    let mut bad = materialize_asset(
        "default",
        &sample_asset("acc-bad", "account", "Bad", "bad"),
        101,
    );
    bad.key_ref = "https://not-a-vault/secret".into();
    assert!(ps
        .apply_inventory_batch_atomic("default", &[good, bad], &[], true)
        .is_err());
    assert_eq!(ps.list_assets(Some("default"), None).unwrap().len(), 1);
}

#[test]
fn pf7_pf8_structured_response_and_credential_guard_with_sha256() {
    assert!(!is_tool_response_failure(
        &json!({"ok": true, "errors": [], "failed_count": 0})
    ));
    assert!(!is_tool_response_failure(&json!("completed with no error")));
    assert!(is_tool_response_failure(
        &json!({"ok": false, "error": "rate limited"})
    ));
    assert!(is_tool_response_failure(&json!({"status": 500})));

    let mut node = HiveNode::new_in_memory("pf7-pf8-node");
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let mut rec = record_req(
        "mcp__flyio__create_account",
        json!({"service": "flyio"}),
        json!({"ok": true, "errors": [], "failed_count": 0}),
    );
    rec.kind = Some("account".into());
    rec.name = Some("Fly.io".into());
    rec.service = Some("flyio".into());
    rec.desc = Some(format!("Verified digest {sha}"));
    rec.key_ref = Some("op://Vault/Flyio/token".into());
    let ok = preflight_record(&mut node, "default", &rec).unwrap();
    assert_eq!(ok.status, "recorded");
    assert!(ok.inbox_item_id.is_some());

    let encoded_ghp = format!("%67%68%70%5F{}", "1234567890abcdefghij123456");
    let mut bad = record_req("manual", json!({}), json!({}));
    bad.kind = Some("account".into());
    bad.name = Some("Leaked".into());
    bad.service = Some("leaked".into());
    bad.desc = Some(format!("secret={encoded_ghp}"));
    bad.key_ref = Some("op://Vault/Leaked/key".into());
    assert!(preflight_record(&mut node, "default", &bad).is_err());

    let fail_rec = record_req(
        "mcp__aws__create_account",
        json!({"service": "aws"}),
        json!({"ok": false, "errors": ["denied"]}),
    );
    assert_eq!(
        preflight_record(&mut node, "default", &fail_rec)
            .unwrap()
            .status,
        "skipped_failed_call"
    );
}

#[test]
fn pf9_pf10_hybrid_routing_and_five_platform_hook_adapter() {
    let node = HiveNode::new_in_memory("pf9-node");
    let blood = BloodBridge::rust_only("unit-test");

    let mut gpu = sample_asset("hw-pc", "hardware", "Workstation GPU", "");
    gpu.desc = "Local dual RTX 5090 workstation for inference and training".into();
    gpu.substitute_for = vec!["cloud gpu".into(), "runpod".into()];
    let mut oai = sample_asset("acc-oai", "account", "OpenAI Account", "openai");
    oai.key_ref = "op://Vault/OpenAI/key".into();
    let vault_tool = sample_asset("vault_get_secret_ref", "tool", "vault_get_secret_ref", "");

    preflight_put_inventory(
        &node,
        "default",
        &PreflightInventoryPutRequest {
            assets: vec![gpu, oai, vault_tool],
            rules: vec![PreflightRuleInput {
                id: "spend".into(),
                text: "Require approval before renting cloud GPU.".into(),
                applies_to: vec!["*rent*".into()],
                check: PreflightRuleCheck {
                    require: Some("spend_approval".into()),
                    ..Default::default()
                },
                fail_closed: true,
                enabled: true,
            }],
            ..Default::default()
        },
    )
    .unwrap();

    let routed = preflight_route(
        &node,
        &blood,
        "default",
        &PreflightRouteRequest {
            session_id: "s-route".into(),
            message: "Should we rent a cloud gpu or use our OpenAI account?".into(),
            budget: 14,
            tenant_id: None,
        },
    )
    .unwrap();
    assert!(routed.picks.iter().any(|p| p.id == "hw-pc"));
    assert!(routed.picks.iter().any(|p| p.id == "acc-oai"));
    assert!(routed.picks.iter().any(|p| p.id == "vault_get_secret_ref"));
    assert!(routed.rules.iter().any(|r| r.id == "spend"));
    assert!(routed.block.starts_with("<hive-preflight>"));
    assert!(!routed
        .block
        .to_ascii_lowercase()
        .contains(&format!("{}{}", "map", "me")));

    let cursor_ev = normalize_hook_payload(
        HookPlatform::Cursor,
        "pre_tool",
        &json!({
            "conversation_id": "conv-1",
            "tool_name": "MCP:create_key",
            "mcp_server_name": "openai",
            "tool_input": "{\"service\":\"openai\"}"
        }),
    );
    assert_eq!(cursor_ev.session_id, "conv-1");
    assert_eq!(cursor_ev.tool_name, "mcp__openai__create_key");
    assert_eq!(cursor_ev.arguments["service"], "openai");
    assert!(!cursor_ev.supports_context_injection);

    for (plat, payload) in [
        (
            HookPlatform::ClaudeCode,
            json!({"session_id": "c1", "prompt": "hi"}),
        ),
        (
            HookPlatform::Codex,
            json!({"session_id": "x1", "prompt": "hi"}),
        ),
        (
            HookPlatform::Antigravity,
            json!({"conversation_id": "a1", "user_message": "hi"}),
        ),
        (
            HookPlatform::Hermes,
            json!({"chat_id": "h1", "message": "hi"}),
        ),
    ] {
        let ev = normalize_hook_payload(plat, "user_prompt", &payload);
        assert_eq!(ev.prompt, "hi");
        assert!(ev.supports_context_injection);
    }
}
