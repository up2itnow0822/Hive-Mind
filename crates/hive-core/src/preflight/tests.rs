use std::collections::HashMap;

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::node::HiveNode;

use super::*;

pub(super) fn sample_asset(id: &str, kind: &str, name: &str, service: &str) -> PreflightAssetInput {
    PreflightAssetInput {
        id: Some(id.into()),
        kind: kind.into(),
        name: name.into(),
        service: service.into(),
        desc: format!("{name} managed asset"),
        provenance_source: Some("test".into()),
        ..Default::default()
    }
}

pub(super) fn check_req(tool: &str, args: Value, msg: Option<&str>) -> PreflightCheckRequest {
    PreflightCheckRequest {
        session_id: "s1".into(),
        tool_name: tool.into(),
        arguments: args,
        user_message: msg.map(str::to_string),
        prior_calls: Vec::new(),
        explicit_go_token: None,
        cost_cap_usd: None,
        estimated_cost_usd: None,
        tenant_id: None,
    }
}

#[test]
fn pf1_negation_and_scope_bound_approvals() {
    let node = HiveNode::new_in_memory("pf1-node");
    preflight_put_inventory(
        &node,
        "default",
        &PreflightInventoryPutRequest {
            rules: vec![
                PreflightRuleInput {
                    id: "spend".into(),
                    text: "Purchases require explicit scoped spend approval.".into(),
                    applies_to: vec!["*purchase*".into(), "*buy*".into()],
                    check: PreflightRuleCheck {
                        require: Some("spend_approval".into()),
                        ..Default::default()
                    },
                    fail_closed: true,
                    enabled: true,
                },
                PreflightRuleInput {
                    id: "send".into(),
                    text: "Sending external email requires explicit send approval.".into(),
                    applies_to: vec!["gmail_send".into()],
                    check: PreflightRuleCheck {
                        require: Some("send_approval".into()),
                        ..Default::default()
                    },
                    fail_closed: true,
                    enabled: true,
                },
                PreflightRuleInput {
                    id: "destroy".into(),
                    text: "Destructive commands need explicit approval.".into(),
                    applies_to: vec!["Bash".into()],
                    check: PreflightRuleCheck {
                        require: Some("approval".into()),
                        when_args: HashMap::from([("command".into(), r"\brm -rf\b".into())]),
                        ..Default::default()
                    },
                    fail_closed: true,
                    enabled: true,
                },
            ],
            ..Default::default()
        },
    )
    .unwrap();

    for bad_msg in [
        "Do NOT consider this approved to buy Vercel",
        "Don't buy Vercel right now",
        "not approved to spend on Vercel",
        "The previous PR was approved for Vercel",
        "I approve spending up to $5 on Vercel",
        "I approve buying AWS up to $500",
    ] {
        let req = check_req(
            "mcp__billing__purchase_plan",
            json!({"service": "vercel", "cost_usd": 50.0}),
            Some(bad_msg),
        );
        assert!(
            !preflight_check(&node, "default", &req).unwrap().allowed,
            "must block '{bad_msg}'"
        );
    }

    let ok_spend = preflight_check(
        &node,
        "default",
        &check_req(
            "mcp__billing__purchase_plan",
            json!({"service": "vercel", "cost_usd": 20.0}),
            Some("I approve spending up to $25 on Vercel."),
        ),
    )
    .unwrap();
    assert!(ok_spend.allowed);

    let bad_send = preflight_check(
        &node,
        "default",
        &check_req(
            "gmail_send",
            json!({"to": "alice@example.com"}),
            Some("Please draft it, don't send it."),
        ),
    )
    .unwrap();
    assert!(!bad_send.allowed);

    let bad_destroy = preflight_check(
        &node,
        "default",
        &check_req(
            "Bash",
            json!({"command": "rm -rf /tmp/build"}),
            Some("Go ahead and check if we can delete /tmp/build"),
        ),
    )
    .unwrap();
    assert!(!bad_destroy.allowed);
}

#[test]
fn pf2_fail_closed_on_corrupt_yaml_and_corrupt_persisted_rule() {
    let node = HiveNode::new_in_memory("pf2-node");
    let bad_yaml = preflight_put_inventory(
        &node,
        "default",
        &PreflightInventoryPutRequest {
            format: Some("yaml".into()),
            raw_yaml: Some("accounts:\n\t- name: \"unclosed".into()),
            ..Default::default()
        },
    );
    assert!(bad_yaml.is_err());

    let conn = Connection::open_in_memory().unwrap();
    init_preflight_schema(&conn).unwrap();
    conn.execute(
        "INSERT INTO cortex_preflight_rules (tenant_id, id, text, applies_to_json, check_json, fail_closed, enabled, created_at, updated_at)
         VALUES ('default', 'broken-spend', 'Spend rule', '[\"*purchase*\"]', '{not-valid-json', 1, 1, 0, 0)",
        [],
    )
    .unwrap();
    let ps = PreflightStore::new(&conn);
    let (rules, corrupt) = ps.list_rules(Some("default")).unwrap();
    assert_eq!(corrupt.len(), 1);
    let req = check_req("purchase_plan", json!({"service": "aws"}), None);
    let res = evaluate_gate(&[], &rules, &corrupt, &req, "", &[], &[], "");
    assert!(!res.allowed);
    assert!(res.fail_closed);
    assert_eq!(res.rule_id, "corrupt_inventory");
}

#[test]
fn pf3_url_host_parsing_never_skipped_and_handles_userinfo_ipv6_multipart_tld() {
    let node = HiveNode::new_in_memory("pf3-node");
    let mut pinecone = sample_asset("acc-pinecone", "account", "Pinecone", "pinecone");
    pinecone.key_ref = "op://Vault/Pinecone/api_key".into();
    let acme = sample_asset("acc-acme", "account", "Acme UK", "acme");
    preflight_put_inventory(
        &node,
        "default",
        &PreflightInventoryPutRequest {
            assets: vec![pinecone, acme],
            ..Default::default()
        },
    )
    .unwrap();

    let hit = preflight_check(
        &node,
        "default",
        &check_req(
            "signup",
            json!({"item": "pro-tier", "url": "https://user:pass@app.pinecone.io:8443?plan=pro"}),
            None,
        ),
    )
    .unwrap();
    assert!(!hit.allowed);
    assert_eq!(hit.rule_id, "owned");
    assert_eq!(
        hit.reuse_asset.as_ref().unwrap().key_ref,
        "op://Vault/Pinecone/api_key"
    );

    let uk_cands = extract_url_host_candidates("https://console.acme.co.uk?signup=1");
    assert!(uk_cands.contains(&"acme".to_string()));
    assert!(uk_cands.contains(&"acme.co.uk".to_string()));
    assert!(extract_url_host_candidates("http://[::1]:7420/v1/status")
        .iter()
        .any(|c| c == "::1"));
}

#[test]
fn pf4_pf5_min_alias_len_slug_matching_and_safe_regex() {
    let node = HiveNode::new_in_memory("pf4-pf5-node");
    let mut short_alias = sample_asset("acc-short", "account", "Short Corp", "shortcorp");
    short_alias.aliases = vec!["x".into(), "go".into(), "ai".into()];
    let fly = sample_asset("acc-fly", "account", "Fly.io", "fly.io");
    preflight_put_inventory(
        &node,
        "default",
        &PreflightInventoryPutRequest {
            assets: vec![short_alias, fly],
            ..Default::default()
        },
    )
    .unwrap();

    let unrelated = preflight_check(
        &node,
        "default",
        &check_req(
            "create_account",
            json!({"service": "go-lang-cloud", "item": "ai x"}),
            None,
        ),
    )
    .unwrap();
    assert!(unrelated.allowed);

    let fly_hit = preflight_check(
        &node,
        "default",
        &check_req("create_account", json!({"service": "fly-io"}), None),
    )
    .unwrap();
    assert!(!fly_hit.allowed);
    assert_eq!(fly_hit.rule_id, "owned");

    for (id, pat) in [
        ("too-long", "a".repeat(600)),
        ("lookahead", "(?!foo)bar".into()),
    ] {
        let err = preflight_put_inventory(
            &node,
            "default",
            &PreflightInventoryPutRequest {
                rules: vec![PreflightRuleInput {
                    id: id.into(),
                    text: "Unsafe regex".into(),
                    applies_to: vec!["Bash".into()],
                    check: PreflightRuleCheck {
                        block_if_args: HashMap::from([("command".into(), pat)]),
                        ..Default::default()
                    },
                    fail_closed: true,
                    enabled: true,
                }],
                ..Default::default()
            },
        );
        assert!(err.is_err(), "pattern '{id}' must be rejected");
    }
}
