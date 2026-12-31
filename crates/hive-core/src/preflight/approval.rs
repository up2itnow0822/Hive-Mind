use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::credential_guard::contains_secret;
use crate::security::compile_safe_regex;

use super::types::{
    canonical_service_slug, normalize_phrase, PreflightApprovalRecord, PreflightCheckRequest,
    PreflightRule, ALLOWED_KEY_REF_SCHEMES, MIN_ALIAS_MATCH_LEN,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKind {
    Spend,
    Send,
    General,
}

pub fn validate_key_ref(key_ref: &str) -> Result<(), String> {
    let trimmed = key_ref.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if contains_secret(trimmed) {
        return Err(
            "key_ref contains a raw secret; store secrets in a vault and provide only a reference URI"
                .into(),
        );
    }
    let scheme_ok = ALLOWED_KEY_REF_SCHEMES.iter().any(|s| {
        trimmed
            .strip_prefix(s)
            .is_some_and(|rest| !rest.trim().is_empty())
    });
    if !scheme_ok {
        return Err(format!(
            "key_ref must use an allowed vault URI scheme ({}) with a non-empty path",
            ALLOWED_KEY_REF_SCHEMES.join(", ")
        ));
    }
    Ok(())
}

pub fn reject_if_secret(field: &str, value: &str) -> Result<(), String> {
    if !value.is_empty() && contains_secret(value) {
        return Err(format!(
            "field '{field}' contains a raw credential or secret value; store it in a vault and pass only a key_ref"
        ));
    }
    Ok(())
}

pub fn validate_rule_regexes(rule: &PreflightRule) -> Result<(), String> {
    for (field, pat) in &rule.check.when_args {
        compile_safe_regex(pat)
            .map_err(|e| format!("rule '{}' invalid when_args[{field}] regex: {e}", rule.id))?;
    }
    for (field, pat) in &rule.check.block_if_args {
        compile_safe_regex(pat).map_err(|e| {
            format!(
                "rule '{}' invalid block_if_args[{field}] regex: {e}",
                rule.id
            )
        })?;
    }
    Ok(())
}

pub fn phrase_matches_bounded(haystack_norm: &str, phrase: &str) -> bool {
    let p = normalize_phrase(phrase);
    if p.len() < MIN_ALIAS_MATCH_LEN {
        return false;
    }
    let padded_hay = format!(" {haystack_norm} ");
    let padded_p = format!(" {p} ");
    padded_hay.contains(&padded_p)
}

pub fn extract_estimated_cost(req: &PreflightCheckRequest) -> Option<f64> {
    if let Some(c) = req.estimated_cost_usd.filter(|v| v.is_finite() && *v > 0.0) {
        return Some(c);
    }
    let map = req.arguments.as_object()?;
    for key in [
        "cost_usd",
        "estimated_cost_usd",
        "amount_usd",
        "price_usd",
        "amount",
        "price",
        "cost",
    ] {
        if let Some(v) = map.get(key) {
            if let Some(n) = v.as_f64().filter(|n| n.is_finite() && *n > 0.0) {
                return Some(n);
            }
            if let Some(s) = v.as_str() {
                if let Ok(n) = s.trim().trim_start_matches('$').parse::<f64>() {
                    if n.is_finite() && n > 0.0 {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

fn extract_clause_cost_cap(clause: &str) -> Option<f64> {
    static DOLLAR_RE: OnceLock<Regex> = OnceLock::new();
    let re = DOLLAR_RE
        .get_or_init(|| Regex::new(r"(?i)(?:\$|usd\s*)([0-9]+(?:\.[0-9]{1,2})?)").unwrap());
    re.captures_iter(clause)
        .filter_map(|c| c.get(1)?.as_str().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .reduce(f64::max)
}

fn clause_has_negation_or_non_approval(clause_lower: &str) -> bool {
    static NEG_RE: OnceLock<Regex> = OnceLock::new();
    let re = NEG_RE.get_or_init(|| {
        Regex::new(
            r"\b(not|never|don't|dont|do not|didn't|did not|won't|wont|will not|can't|cant|cannot|without|unless|cancel|stop|hold off|refuse|reject|deny|denied|disapprove|unapproved|forbid|avoid|no)\b|\b(was|were|previously|earlier|previous)\s+approved\b|\b(check|see|ask|tell me)\s+(if|whether)\b|\bgo ahead and (check|look|inspect|see|verify|test|draft|review|read)\b",
        )
        .unwrap()
    });
    re.is_match(clause_lower)
}

fn clause_matches_affirmative(clause_lower: &str, kind: ApprovalKind) -> bool {
    static SPEND_RE: OnceLock<Regex> = OnceLock::new();
    static SEND_RE: OnceLock<Regex> = OnceLock::new();
    static GEN_RE: OnceLock<Regex> = OnceLock::new();
    match kind {
        ApprovalKind::Spend => SPEND_RE
            .get_or_init(|| {
                Regex::new(
                    r"\b(i approve (buying|paying|purchasing|spending|subscribing|upgrading|renting|registering|this purchase|this spend|the spend|it)|you have my (ok|okay|approval) to (buy|pay|purchase|spend|subscribe|upgrade|rent|register)|go ahead and (buy|pay|purchase|subscribe|upgrade|rent|register)|ok(ay)? to (buy|pay|purchase|spend|subscribe|upgrade|rent|register)|approve(d)? (spending|buying|purchasing|paying|up to))\b",
                )
                .unwrap()
            })
            .is_match(clause_lower),
        ApprovalKind::Send => SEND_RE
            .get_or_init(|| {
                Regex::new(
                    r"\b(go ahead and send|send (it|this|the message|the email) now|please send (it|this)|ok(ay)? to send|i approve sending|approved to send)\b",
                )
                .unwrap()
            })
            .is_match(clause_lower),
        ApprovalKind::General => GEN_RE
            .get_or_init(|| {
                Regex::new(
                    r"\b(i approve (this|the|deleting|removing|dropping|resetting|running|executing|proceeding)|you have my (ok|okay|approval)|yes,?\s*(do it|delete it|remove it|proceed|run it)|go ahead and (delete|remove|drop|reset|force push|wipe|destroy|proceed|execute|run))\b",
                )
                .unwrap()
            })
            .is_match(clause_lower),
    }
}

fn clause_binds_target(clause_norm: &str, target_service: &str, known_services: &[String]) -> bool {
    let target_slug = canonical_service_slug(target_service);
    if target_slug.len() < MIN_ALIAS_MATCH_LEN {
        return true;
    }
    let clause_slug = canonical_service_slug(clause_norm);
    if clause_slug.contains(&target_slug) || phrase_matches_bounded(clause_norm, target_service) {
        return true;
    }
    for other in known_services {
        let other_slug = canonical_service_slug(other);
        if other_slug.len() >= MIN_ALIAS_MATCH_LEN
            && other_slug != target_slug
            && (clause_slug.contains(&other_slug) || phrase_matches_bounded(clause_norm, other))
        {
            return false;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub fn has_scoped_approval(
    user_message: &str,
    kind: ApprovalKind,
    target_service: &str,
    estimated_cost: Option<f64>,
    req_cost_cap: Option<f64>,
    known_services: &[String],
    session_approvals: &[PreflightApprovalRecord],
    explicit_go_token: Option<&str>,
    turn_sha256: &str,
) -> bool {
    let kind_str = match kind {
        ApprovalKind::Spend => "spend",
        ApprovalKind::Send => "send",
        ApprovalKind::General => "general",
    };

    if let Some(tok) = explicit_go_token.filter(|t| !t.trim().is_empty()) {
        let target_slug = canonical_service_slug(target_service);
        for rec in session_approvals {
            if !rec.consumed
                && rec.nonce == tok
                && (turn_sha256.is_empty() || rec.turn_sha256 == turn_sha256)
                && rec.action_kind == kind_str
                && (target_slug.is_empty()
                    || canonical_service_slug(&rec.target_service) == target_slug)
            {
                let cap = rec.max_cost_usd.or(req_cost_cap);
                if let Some(est) = estimated_cost {
                    if cap.is_some_and(|c| c.is_finite() && c >= est) {
                        return true;
                    }
                } else {
                    return true;
                }
            }
        }
    }

    if user_message.trim().is_empty() {
        return false;
    }

    for raw_clause in user_message.split(['.', '!', '?', ';', '\n']) {
        let clause_lower = raw_clause.trim().to_ascii_lowercase();
        if clause_lower.is_empty() || clause_has_negation_or_non_approval(&clause_lower) {
            continue;
        }
        if !clause_matches_affirmative(&clause_lower, kind) {
            continue;
        }
        let clause_norm = normalize_phrase(&clause_lower);
        if !target_service.is_empty()
            && !clause_binds_target(&clause_norm, target_service, known_services)
        {
            continue;
        }
        if kind == ApprovalKind::Spend {
            let effective_cap = extract_clause_cost_cap(&clause_lower).or(req_cost_cap);
            if let Some(est) = estimated_cost {
                if !effective_cap.is_some_and(|cap| cap.is_finite() && cap >= est) {
                    continue;
                }
            }
        }
        return true;
    }
    false
}

pub fn is_tool_response_failure(resp: &Value) -> bool {
    match resp {
        Value::Null => false,
        Value::Object(map) => {
            if map.get("ok").and_then(Value::as_bool) == Some(false)
                || map.get("success").and_then(Value::as_bool) == Some(false)
                || map.get("failed").and_then(Value::as_bool) == Some(true)
            {
                return true;
            }
            for code_key in ["status", "status_code", "http_status"] {
                if map
                    .get(code_key)
                    .and_then(Value::as_i64)
                    .is_some_and(|c| c >= 400)
                {
                    return true;
                }
            }
            for exit_key in ["exit_code", "returncode", "return_code"] {
                if map
                    .get(exit_key)
                    .and_then(Value::as_i64)
                    .is_some_and(|c| c != 0)
                {
                    return true;
                }
            }
            if let Some(err) = map.get("error") {
                match err {
                    Value::Null | Value::Bool(false) => {}
                    Value::String(s) if s.trim().is_empty() => {}
                    Value::Array(a) if a.is_empty() => {}
                    Value::Object(o) if o.is_empty() => {}
                    _ => return true,
                }
            }
            if let Some(Value::Array(errs)) = map.get("errors") {
                if !errs.is_empty() {
                    return true;
                }
            }
            false
        }
        Value::String(s) => {
            let scrubbed = s
                .to_ascii_lowercase()
                .replace("no error", "")
                .replace("no errors", "")
                .replace("0 errors", "")
                .replace("without error", "")
                .replace("error-free", "");
            [
                "error:",
                "failed",
                "denied",
                "blocked",
                "unauthorized",
                "forbidden",
            ]
            .iter()
            .any(|w| scrubbed.contains(w))
        }
        _ => false,
    }
}
