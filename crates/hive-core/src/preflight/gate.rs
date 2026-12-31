use serde_json::Value;

use crate::credential_guard::redact_for_serving;
use crate::security::compile_safe_regex;

pub use super::approval::{
    extract_estimated_cost, has_scoped_approval, is_tool_response_failure, phrase_matches_bounded,
    reject_if_secret, validate_key_ref, validate_rule_regexes, ApprovalKind,
};
pub use super::target_match::{
    asset_matches_target, classify_acquisition, collect_target_signals,
    extract_url_host_candidates, is_critical_tool, TargetSignals,
};
use super::types::{
    mcp_server_of, short_tool_name, PreflightApprovalRecord, PreflightAsset, PreflightCheckRequest,
    PreflightCheckResponse, PreflightReuseAsset, PreflightRule,
};

pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn rule_applies(patterns: &[String], tool_id: &str, full_name: &str) -> bool {
    for pat in patterns {
        if pat == tool_id || (!full_name.is_empty() && pat == full_name) {
            return true;
        }
        if (pat.contains('*') || pat.contains('?'))
            && (glob_matches(pat, tool_id)
                || (!full_name.is_empty() && glob_matches(pat, full_name)))
        {
            return true;
        }
    }
    false
}

fn blocked(
    rule_id: impl Into<String>,
    fail_closed: bool,
    message: String,
) -> PreflightCheckResponse {
    PreflightCheckResponse {
        allowed: false,
        fail_closed,
        rule_id: rule_id.into(),
        reuse_asset: None,
        message,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_gate(
    assets: &[PreflightAsset],
    rules: &[PreflightRule],
    corrupt_rule_errors: &[String],
    req: &PreflightCheckRequest,
    effective_user_message: &str,
    effective_prior_calls: &[String],
    session_approvals: &[PreflightApprovalRecord],
    turn_sha256: &str,
) -> PreflightCheckResponse {
    let tool_id = short_tool_name(&req.tool_name);
    let mcp_srv = mcp_server_of(&req.tool_name);

    if !corrupt_rule_errors.is_empty() && is_critical_tool(tool_id) {
        return blocked(
            "corrupt_inventory",
            true,
            format!(
                "BLOCKED fail-closed by HIVE MIND Preflight: corrupted inventory rules prevent safe verification ({}). Repair via PUT /v1/preflight/inventory.",
                corrupt_rule_errors.join("; ")
            ),
        );
    }

    let signals = collect_target_signals(&req.arguments, mcp_srv);
    let acq = classify_acquisition(tool_id);
    if !acq.is_empty() {
        for asset in assets {
            if asset_matches_target(asset, acq, &signals) {
                let safe_desc = redact_for_serving(&asset.desc);
                let ref_note = if asset.key_ref.is_empty() {
                    String::new()
                } else {
                    format!(" Vault reference: {}.", asset.key_ref)
                };
                return PreflightCheckResponse {
                    allowed: false,
                    fail_closed: true,
                    rule_id: "owned".to_string(),
                    reuse_asset: Some(PreflightReuseAsset {
                        id: asset.id.clone(),
                        name: asset.name.clone(),
                        desc: safe_desc.clone(),
                        key_ref: asset.key_ref.clone(),
                    }),
                    message: format!(
                        "BLOCKED by HIVE MIND Preflight: you already own {} ({}).{} Reuse it instead of acquiring a duplicate.",
                        asset.name, safe_desc, ref_note
                    ),
                };
            }
        }
    }

    let known_services: Vec<String> = assets
        .iter()
        .flat_map(|a| {
            let mut v = vec![a.name.clone()];
            if !a.service.is_empty() {
                v.push(a.service.clone());
            }
            v
        })
        .collect();
    let est_cost = extract_estimated_cost(req);

    for rule in rules.iter().filter(|r| r.enabled) {
        if !rule_applies(&rule.applies_to, tool_id, &req.tool_name) {
            continue;
        }
        let mut when_ok = true;
        for (field, pat) in &rule.check.when_args {
            let re = match compile_safe_regex(pat) {
                Ok(r) => r,
                Err(e) => {
                    return blocked(
                        &rule.id,
                        true,
                        format!(
                            "BLOCKED fail-closed by HIVE MIND Preflight rule {}: invalid regex ({e}).",
                            rule.id
                        ),
                    );
                }
            };
            let val = req
                .arguments
                .get(field)
                .and_then(Value::as_str)
                .unwrap_or("");
            if !re.is_match(val) {
                when_ok = false;
                break;
            }
        }
        if !when_ok {
            continue;
        }

        if let Some(req_kind) = rule.check.require.as_deref() {
            match req_kind {
                "spend_approval" | "send_approval" | "approval" => {
                    let (akind, cap, est, hint) = match req_kind {
                        "spend_approval" => (
                            ApprovalKind::Spend,
                            req.cost_cap_usd.or(rule.check.max_cost_usd),
                            est_cost,
                            "Request explicit target-scoped and cost-capped approval first.",
                        ),
                        "send_approval" => (
                            ApprovalKind::Send,
                            None,
                            None,
                            "Save a draft or ask for explicit send approval first.",
                        ),
                        _ => (
                            ApprovalKind::General,
                            None,
                            None,
                            "Ask for explicit approval first.",
                        ),
                    };
                    if !has_scoped_approval(
                        effective_user_message,
                        akind,
                        &signals.primary_service,
                        est,
                        cap,
                        &known_services,
                        session_approvals,
                        req.explicit_go_token.as_deref(),
                        turn_sha256,
                    ) {
                        return blocked(
                            &rule.id,
                            rule.fail_closed,
                            format!(
                                "BLOCKED by HIVE MIND Preflight rule {}: {} {hint}",
                                rule.id, rule.text
                            ),
                        );
                    }
                }
                "prior_call" => {
                    let needed = rule.check.call.as_deref().unwrap_or("");
                    if needed.is_empty()
                        || !effective_prior_calls
                            .iter()
                            .any(|c| short_tool_name(c) == needed || c == needed)
                    {
                        return blocked(
                            &rule.id,
                            rule.fail_closed,
                            format!(
                                "BLOCKED by HIVE MIND Preflight rule {}: {} Call '{}' first.",
                                rule.id, rule.text, needed
                            ),
                        );
                    }
                }
                _ => {}
            }
        }

        for (field, pat) in &rule.check.block_if_args {
            let re = match compile_safe_regex(pat) {
                Ok(r) => r,
                Err(e) => {
                    return blocked(
                        &rule.id,
                        true,
                        format!(
                            "BLOCKED fail-closed by HIVE MIND Preflight rule {}: invalid block_if_args regex ({e}).",
                            rule.id
                        ),
                    );
                }
            };
            let val = req
                .arguments
                .get(field)
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| v.to_string())
                })
                .unwrap_or_default();
            if re.is_match(&val) {
                return blocked(
                    &rule.id,
                    rule.fail_closed,
                    format!(
                        "BLOCKED by HIVE MIND Preflight rule {}: {}",
                        rule.id, rule.text
                    ),
                );
            }
        }
    }

    PreflightCheckResponse {
        allowed: true,
        fail_closed: false,
        rule_id: String::new(),
        reuse_asset: None,
        message: String::new(),
    }
}
