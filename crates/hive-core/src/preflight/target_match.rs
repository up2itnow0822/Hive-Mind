use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;
use url::{Host, Url};

use super::approval::phrase_matches_bounded;
use super::types::{
    canonical_service_slug, mcp_server_of, normalize_phrase, slugify_id, PreflightAsset,
    PreflightRecordRequest, LEARNABLE_ASSET_KINDS, MIN_ALIAS_MATCH_LEN, TARGET_FIELDS, URL_FIELDS,
};
use super::yaml_parser::validate_asset_fields;
use crate::types::{now_unix_secs, HiveError, HiveResult};

const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
    "com.br", "com.cn", "co.nz", "co.kr", "com.mx", "co.in", "com.sg", "com.tw",
];

const IGNORED_SUBDOMAINS: &[&str] = &[
    "www",
    "app",
    "console",
    "dashboard",
    "login",
    "auth",
    "accounts",
    "account",
    "api",
    "portal",
    "billing",
    "cloud",
    "my",
    "admin",
    "signup",
    "register",
];

#[derive(Debug, Clone)]
pub struct TargetSignals {
    pub phrase_haystack: String,
    pub exact_slugs: HashSet<String>,
    pub raw_domains: Vec<String>,
    pub primary_service: String,
}

pub fn classify_acquisition(tool_id: &str) -> &'static str {
    static PATS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let pats = PATS.get_or_init(|| {
        vec![
            (
                "domain",
                Regex::new(r"(?i)(register|buy|purchase)_?domain|domains?_?(register|buy|purchase)")
                    .unwrap(),
            ),
            (
                "api_key",
                Regex::new(r"(?i)(create|generate|new|mint|issue|add)_?(api_?)?(key|token|secret|credential)s?\b|(api_?key|token)s?_(create|new|generate)")
                    .unwrap(),
            ),
            (
                "account",
                Regex::new(r"(?i)(create|new|open|register)_?(account|user|org|organization|workspace)\b|sign_?up|signup|(account|user)s?_(create|new|register)")
                    .unwrap(),
            ),
            (
                "purchase",
                Regex::new(r"(?i)purchase|buy|checkout|subscribe|subscription_create|upgrade_?plan|change_?plan|(^|_)rent|order_create|create_order")
                    .unwrap(),
            ),
        ]
    });
    for (tag, re) in pats {
        if re.is_match(tool_id) {
            return tag;
        }
    }
    ""
}

pub fn is_critical_tool(tool_id: &str) -> bool {
    let low = tool_id.to_ascii_lowercase();
    if !classify_acquisition(&low).is_empty() {
        return true;
    }
    matches!(low.as_str(), "bash" | "shell" | "exec" | "run_command")
        || low.contains("delete")
        || low.contains("destroy")
        || low.contains("drop")
        || low.contains("spend")
        || low.contains("pay")
        || low.contains("transfer")
        || low.contains("credential")
        || low.contains("secret")
        || low.contains("send")
}

pub fn extract_url_host_candidates(raw_url: &str) -> Vec<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let parsed = Url::parse(trimmed).or_else(|_| {
        if !trimmed.contains("://") && (trimmed.contains('.') || trimmed.starts_with('[')) {
            Url::parse(&format!("https://{trimmed}"))
        } else {
            Err(url::ParseError::RelativeUrlWithoutBase)
        }
    });
    let Ok(url) = parsed else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match url.host() {
        Some(Host::Domain(dom)) => {
            let clean = dom.trim_end_matches('.').to_ascii_lowercase();
            if clean.is_empty() {
                return out;
            }
            out.push(clean.clone());
            let parts: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
            let suffix_len = if parts.len() >= 3 {
                let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
                if MULTI_PART_PUBLIC_SUFFIXES.contains(&last2.as_str()) {
                    2
                } else {
                    1
                }
            } else if parts.len() == 2 {
                1
            } else {
                0
            };
            let core_end = parts.len().saturating_sub(suffix_len);
            let core_parts: Vec<&str> = parts[..core_end]
                .iter()
                .copied()
                .filter(|p| !IGNORED_SUBDOMAINS.contains(p))
                .collect();
            if let Some(&reg_label) = core_parts.last() {
                out.push(reg_label.to_string());
                if suffix_len > 0 {
                    let suffix = parts[core_end..].join(".");
                    out.push(format!("{reg_label}.{suffix}"));
                }
            }
            if core_parts.len() > 1 {
                out.push(core_parts.join(" "));
            }
        }
        Some(Host::Ipv4(ip)) => out.push(ip.to_string()),
        Some(Host::Ipv6(ip)) => out.push(ip.to_string()),
        None => {}
    }
    out
}

pub fn collect_target_signals(args: &Value, mcp_server: Option<&str>) -> TargetSignals {
    let mut phrases = Vec::new();
    let mut exact_slugs = HashSet::new();
    let mut raw_domains = Vec::new();
    let mut primary_service = String::new();

    if let Some(map) = args.as_object() {
        for field in TARGET_FIELDS {
            if let Some(val) = map.get(*field).and_then(Value::as_str) {
                let norm = normalize_phrase(val);
                if !norm.is_empty() {
                    if primary_service.is_empty()
                        && matches!(*field, "service" | "vendor" | "provider" | "domain")
                    {
                        primary_service = val.trim().to_string();
                    }
                    if *field == "domain" {
                        raw_domains.push(val.trim().to_ascii_lowercase());
                    }
                    phrases.push(norm);
                    let slug = canonical_service_slug(val);
                    if !slug.is_empty() {
                        exact_slugs.insert(slug);
                    }
                }
            }
        }
        for field in URL_FIELDS {
            if let Some(raw_url) = map.get(*field).and_then(Value::as_str) {
                for cand in extract_url_host_candidates(raw_url) {
                    if primary_service.is_empty() && !cand.contains('.') {
                        primary_service = cand.clone();
                    }
                    if cand.contains('.') {
                        raw_domains.push(cand.clone());
                    }
                    let norm = normalize_phrase(&cand);
                    if !norm.is_empty() {
                        phrases.push(norm);
                    }
                    let slug = canonical_service_slug(&cand);
                    if !slug.is_empty() {
                        exact_slugs.insert(slug);
                    }
                }
            }
        }
    }

    if let Some(srv) = mcp_server {
        let srv_norm = normalize_phrase(srv);
        if !srv_norm.is_empty() {
            if primary_service.is_empty() {
                primary_service = srv.to_string();
            }
            if phrases.is_empty() {
                phrases.push(srv_norm);
            }
            let slug = canonical_service_slug(srv);
            if !slug.is_empty() {
                exact_slugs.insert(slug);
            }
        }
    }

    TargetSignals {
        phrase_haystack: phrases.join(" "),
        exact_slugs,
        raw_domains,
        primary_service,
    }
}

pub fn asset_matches_target(asset: &PreflightAsset, kind: &str, signals: &TargetSignals) -> bool {
    if kind == "domain" {
        if asset.kind != "domain" {
            return false;
        }
        let asset_dom = normalize_phrase(&asset.name);
        let asset_slug = canonical_service_slug(&asset.name);
        return signals
            .raw_domains
            .iter()
            .any(|d| normalize_phrase(d) == asset_dom || canonical_service_slug(d) == asset_slug);
    }
    if matches!(kind, "account" | "api_key") && asset.kind != "account" {
        return false;
    }
    if matches!(kind, "account" | "api_key") && !asset.service.is_empty() {
        let svc_slug = canonical_service_slug(&asset.service);
        if !svc_slug.is_empty() && signals.exact_slugs.contains(&svc_slug) {
            return true;
        }
    }
    let mut candidates: Vec<&str> = Vec::new();
    if matches!(kind, "account" | "api_key") {
        candidates.push(&asset.service);
        candidates.push(&asset.name);
        candidates.extend(asset.aliases.iter().map(String::as_str));
    } else if kind == "purchase" {
        candidates.extend(asset.covers.iter().map(String::as_str));
        candidates.extend(asset.substitute_for.iter().map(String::as_str));
        if asset.kind == "subscription" {
            candidates.push(&asset.name);
            candidates.push(&asset.service);
        }
    }
    for cand in candidates {
        if phrase_matches_bounded(&signals.phrase_haystack, cand) {
            return true;
        }
        let slug = canonical_service_slug(cand);
        if slug.len() >= MIN_ALIAS_MATCH_LEN && signals.exact_slugs.contains(&slug) {
            return true;
        }
    }
    false
}

pub fn build_recorded_asset(
    tenant_id: &str,
    session_id: &str,
    tool_short: &str,
    req: &PreflightRecordRequest,
) -> HiveResult<Option<PreflightAsset>> {
    let raw_kind = if let Some(k) = req
        .kind
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        k
    } else {
        match classify_acquisition(tool_short) {
            "account" | "api_key" => "account".to_string(),
            "purchase" => "subscription".to_string(),
            "domain" => "domain".to_string(),
            _ => return Ok(None),
        }
    };
    if !LEARNABLE_ASSET_KINDS.contains(&raw_kind.as_str()) {
        return Err(HiveError::InvalidTransition(format!(
            "unsupported learnable preflight kind '{raw_kind}'"
        )));
    }
    let kind = if raw_kind == "api_key" {
        "account".to_string()
    } else {
        raw_kind
    };
    let signals = collect_target_signals(&req.arguments, mcp_server_of(&req.tool_name));
    let service = req
        .service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| signals.primary_service.to_ascii_lowercase());
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if service.is_empty() {
                String::new()
            } else {
                format!("{service} {kind}")
            }
        });
    if name.is_empty() {
        return Err(HiveError::InvalidTransition(
            "preflight record requires a target name or service".into(),
        ));
    }
    let desc = req
        .desc
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if tool_short.is_empty() {
                format!("Recorded {kind} in HIVE MIND Preflight inventory.")
            } else {
                format!(
                    "Recorded after {tool_short} succeeded (session {}). Attach vault key_ref in Review Inbox.",
                    &session_id[..session_id.len().min(8)]
                )
            }
        });
    let now = now_unix_secs();
    let svc_slug = slugify_id(if service.is_empty() { &name } else { &service });
    let asset = PreflightAsset {
        id: format!("learned-{kind}-{svc_slug}"),
        tenant_id: tenant_id.to_string(),
        kind,
        name,
        service,
        desc,
        key_ref: req.key_ref.as_deref().unwrap_or("").trim().to_string(),
        aliases: req.aliases.clone(),
        covers: req.covers.clone(),
        substitute_for: req.substitute_for.clone(),
        provenance_source: if tool_short.is_empty() {
            "manual".to_string()
        } else {
            format!("auto:{tool_short}")
        },
        created_at: now,
        updated_at: now,
    };
    validate_asset_fields(&asset)?;
    Ok(Some(asset))
}
