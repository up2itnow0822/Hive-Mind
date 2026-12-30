use std::collections::HashMap;

use crate::types::{HiveError, HiveResult};

use super::approval::{reject_if_secret, validate_key_ref, validate_rule_regexes};
use super::types::{
    slugify_id, PreflightAsset, PreflightAssetInput, PreflightRule, PreflightRuleCheck,
    PreflightRuleInput, ALLOWED_ASSET_KINDS,
};

pub fn validate_asset_fields(asset: &PreflightAsset) -> HiveResult<()> {
    if !ALLOWED_ASSET_KINDS.contains(&asset.kind.as_str()) {
        return Err(HiveError::InvalidTransition(format!(
            "unsupported preflight asset kind '{}'",
            asset.kind
        )));
    }
    if asset.id.trim().is_empty() || asset.name.trim().is_empty() {
        return Err(HiveError::InvalidTransition(
            "preflight asset id and name must be non-empty".into(),
        ));
    }
    validate_key_ref(&asset.key_ref).map_err(HiveError::Security)?;
    reject_if_secret("name", &asset.name).map_err(HiveError::Security)?;
    reject_if_secret("service", &asset.service).map_err(HiveError::Security)?;
    reject_if_secret("desc", &asset.desc).map_err(HiveError::Security)?;
    for a in &asset.aliases {
        reject_if_secret("aliases", a).map_err(HiveError::Security)?;
    }
    for c in &asset.covers {
        reject_if_secret("covers", c).map_err(HiveError::Security)?;
    }
    for s in &asset.substitute_for {
        reject_if_secret("substitute_for", s).map_err(HiveError::Security)?;
    }
    Ok(())
}

pub fn validate_rule_fields(rule: &PreflightRule) -> HiveResult<()> {
    if rule.id.trim().is_empty() || rule.text.trim().is_empty() {
        return Err(HiveError::InvalidTransition(
            "preflight rule id and text must be non-empty".into(),
        ));
    }
    reject_if_secret("rule.text", &rule.text).map_err(HiveError::Security)?;
    validate_rule_regexes(rule).map_err(HiveError::Security)?;
    Ok(())
}

pub fn materialize_asset(tenant_id: &str, inp: &PreflightAssetInput, now: i64) -> PreflightAsset {
    let kind = if inp.kind.eq_ignore_ascii_case("api_key") {
        "account".to_string()
    } else {
        inp.kind.trim().to_ascii_lowercase()
    };
    let id = inp
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{kind}-{}", slugify_id(&inp.name)));
    PreflightAsset {
        id,
        tenant_id: tenant_id.to_string(),
        kind,
        name: inp.name.trim().to_string(),
        service: inp.service.trim().to_ascii_lowercase(),
        desc: inp.desc.trim().to_string(),
        key_ref: inp.key_ref.trim().to_string(),
        aliases: inp.aliases.clone(),
        covers: inp.covers.clone(),
        substitute_for: inp.substitute_for.clone(),
        provenance_source: inp
            .provenance_source
            .clone()
            .unwrap_or_else(|| "inventory_api".to_string()),
        created_at: now,
        updated_at: now,
    }
}

pub fn materialize_rule(tenant_id: &str, inp: &PreflightRuleInput, now: i64) -> PreflightRule {
    PreflightRule {
        id: inp.id.trim().to_string(),
        tenant_id: tenant_id.to_string(),
        text: inp.text.trim().to_string(),
        applies_to: inp.applies_to.clone(),
        check: inp.check.clone(),
        fail_closed: inp.fail_closed,
        enabled: inp.enabled,
        created_at: now,
        updated_at: now,
    }
}

fn unquote_scalar(raw: &str, line_no: usize) -> Result<String, String> {
    let t = raw.trim();
    if t.starts_with('"') {
        if t.len() < 2 || !t.ends_with('"') {
            return Err(format!("YAML line {line_no}: unclosed double quote"));
        }
        return Ok(t[1..t.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\"));
    }
    if t.starts_with('\'') {
        if t.len() < 2 || !t.ends_with('\'') {
            return Err(format!("YAML line {line_no}: unclosed single quote"));
        }
        return Ok(t[1..t.len() - 1].replace("''", "'"));
    }
    Ok(t.to_string())
}

fn parse_inline_list(raw: &str, line_no: usize) -> Result<Vec<String>, String> {
    let t = raw.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return Err(format!("YAML line {line_no}: malformed inline list '{t}'"));
    }
    let inner = t[1..t.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        let item = unquote_scalar(part, line_no)?;
        if !item.is_empty() {
            out.push(item);
        }
    }
    Ok(out)
}

fn parse_inline_check_map(raw: &str, line_no: usize) -> Result<PreflightRuleCheck, String> {
    let t = raw.trim();
    if !t.starts_with('{') || !t.ends_with('}') {
        return Err(format!("YAML line {line_no}: malformed inline check map"));
    }
    let inner = t[1..t.len() - 1].trim();
    if inner.is_empty() {
        return Ok(PreflightRuleCheck::default());
    }
    if let Ok(parsed) = serde_json::from_str::<PreflightRuleCheck>(t) {
        return Ok(parsed);
    }
    let mut check = PreflightRuleCheck::default();
    for pair in inner.split(',') {
        let Some((k, v)) = pair.split_once(':') else {
            return Err(format!(
                "YAML line {line_no}: malformed check entry '{pair}'"
            ));
        };
        let key = k.trim();
        let val = unquote_scalar(v, line_no)?;
        match key {
            "require" => check.require = Some(val),
            "call" => check.call = Some(val),
            "max_cost_usd" => {
                check.max_cost_usd = Some(
                    val.parse::<f64>()
                        .map_err(|_| format!("YAML line {line_no}: invalid max_cost_usd"))?,
                );
            }
            _ => {
                return Err(format!(
                    "YAML line {line_no}: unsupported inline check key '{key}'"
                ))
            }
        }
    }
    Ok(check)
}

pub fn parse_inventory_yaml_strict(
    raw: &str,
) -> Result<(Vec<PreflightAssetInput>, Vec<PreflightRuleInput>), String> {
    let group_kinds: HashMap<&str, &str> = [
        ("hardware", "hardware"),
        ("networks", "network"),
        ("services", "service"),
        ("apps", "app"),
        ("accounts", "account"),
        ("subscriptions", "subscription"),
        ("domains", "domain"),
        ("tools", "tool"),
        ("skills", "skill"),
    ]
    .into_iter()
    .collect();

    let mut assets: Vec<PreflightAssetInput> = Vec::new();
    let mut rules: Vec<PreflightRuleInput> = Vec::new();
    let mut section: Option<String> = None;

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.contains('\t') {
            return Err(format!(
                "YAML line {line_no}: tabs are forbidden in YAML indentation"
            ));
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                section = Some("rules".to_string());
                let mut rule = PreflightRuleInput::default();
                let Some((k, v)) = rest.split_once(':') else {
                    return Err(format!(
                        "YAML line {line_no}: expected key: value after '-'"
                    ));
                };
                apply_rule_kv(&mut rule, k.trim(), v.trim(), line_no)?;
                rules.push(rule);
            } else if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim();
                let rest = v.trim();
                if key == "rules" || group_kinds.contains_key(key) {
                    section = Some(key.to_string());
                    if !rest.is_empty() && rest != "[]" {
                        return Err(format!(
                            "YAML line {line_no}: unexpected scalar for section '{key}'"
                        ));
                    }
                } else {
                    return Err(format!(
                        "YAML line {line_no}: unknown top-level section '{key}'"
                    ));
                }
            } else {
                return Err(format!("YAML line {line_no}: malformed top-level entry"));
            }
            continue;
        }

        let Some(sec) = section.as_deref() else {
            return Err(format!(
                "YAML line {line_no}: indented content without a section header"
            ));
        };
        if sec == "rules" {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let mut rule = PreflightRuleInput::default();
                let Some((k, v)) = rest.split_once(':') else {
                    return Err(format!(
                        "YAML line {line_no}: expected key: value in rule item"
                    ));
                };
                apply_rule_kv(&mut rule, k.trim(), v.trim(), line_no)?;
                rules.push(rule);
            } else if let Some(rule) = rules.last_mut() {
                let Some((k, v)) = trimmed.split_once(':') else {
                    return Err(format!(
                        "YAML line {line_no}: expected key: value inside rule"
                    ));
                };
                apply_rule_kv(rule, k.trim(), v.trim(), line_no)?;
            } else {
                return Err(format!("YAML line {line_no}: rule field before list item"));
            }
        } else if let Some(&kind) = group_kinds.get(sec) {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let mut asset = PreflightAssetInput {
                    kind: kind.to_string(),
                    provenance_source: Some("inventory_yaml".to_string()),
                    ..Default::default()
                };
                let Some((k, v)) = rest.split_once(':') else {
                    return Err(format!(
                        "YAML line {line_no}: expected key: value in asset item"
                    ));
                };
                apply_asset_kv(&mut asset, k.trim(), v.trim(), line_no)?;
                assets.push(asset);
            } else if let Some(asset) = assets.last_mut() {
                let Some((k, v)) = trimmed.split_once(':') else {
                    return Err(format!(
                        "YAML line {line_no}: expected key: value inside asset"
                    ));
                };
                apply_asset_kv(asset, k.trim(), v.trim(), line_no)?;
            } else {
                return Err(format!("YAML line {line_no}: asset field before list item"));
            }
        }
    }
    Ok((assets, rules))
}

fn apply_asset_kv(
    asset: &mut PreflightAssetInput,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "id" => asset.id = Some(unquote_scalar(val, line_no)?),
        "name" => asset.name = unquote_scalar(val, line_no)?,
        "service" => asset.service = unquote_scalar(val, line_no)?,
        "desc" => asset.desc = unquote_scalar(val, line_no)?,
        "key_ref" => asset.key_ref = unquote_scalar(val, line_no)?,
        "aliases" => asset.aliases = parse_inline_list(val, line_no)?,
        "covers" => asset.covers = parse_inline_list(val, line_no)?,
        "substitute_for" => asset.substitute_for = parse_inline_list(val, line_no)?,
        other => {
            return Err(format!(
                "YAML line {line_no}: unsupported asset key '{other}'"
            ))
        }
    }
    Ok(())
}

fn apply_rule_kv(
    rule: &mut PreflightRuleInput,
    key: &str,
    val: &str,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "id" => rule.id = unquote_scalar(val, line_no)?,
        "text" => rule.text = unquote_scalar(val, line_no)?,
        "applies_to" => rule.applies_to = parse_inline_list(val, line_no)?,
        "check" => rule.check = parse_inline_check_map(val, line_no)?,
        "fail_closed" => rule.fail_closed = val != "false",
        "enabled" => rule.enabled = val != "false",
        other => {
            return Err(format!(
                "YAML line {line_no}: unsupported rule key '{other}'"
            ))
        }
    }
    Ok(())
}
