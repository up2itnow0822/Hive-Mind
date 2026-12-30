pub mod approval;
pub mod gate;
pub mod hooks_adapter;
pub mod router;
pub mod store;
pub mod target_match;
pub mod types;
pub mod yaml_parser;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_ext;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use rusqlite::Connection;

use crate::blood_bridge::BloodBridge;
use crate::credential_guard::redact_for_serving;
use crate::engram::sha256_hex_str;
use crate::enterprise_types::DEFAULT_TENANT_ID;
use crate::inbox::enqueue_inbox_item;
use crate::node::HiveNode;
use crate::types::{now_unix_secs, HiveError, HiveResult};

pub use gate::{
    classify_acquisition, collect_target_signals, evaluate_gate, extract_url_host_candidates,
    glob_matches, has_scoped_approval, is_critical_tool, is_tool_response_failure,
    phrase_matches_bounded, reject_if_secret, rule_applies, validate_key_ref,
    validate_rule_regexes, ApprovalKind, TargetSignals,
};
pub use router::{render_preflight_block, route_preflight_items};
pub use store::{
    init_preflight_schema, init_schema, materialize_asset, materialize_rule,
    parse_inventory_yaml_strict, validate_asset_fields, validate_rule_fields, PreflightStore,
};
pub use types::*;

const MAX_INMEM_PREFLIGHT_DBS: usize = 64;

fn inmem_preflight_dbs() -> &'static Mutex<HashMap<String, Connection>> {
    static DBS: OnceLock<Mutex<HashMap<String, Connection>>> = OnceLock::new();
    DBS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn with_preflight_conn<T>(
    node: &HiveNode,
    f: impl FnOnce(&Connection) -> HiveResult<T>,
) -> HiveResult<T> {
    if let Some(store) = node.store_ref() {
        let conn = store.lock_conn()?;
        init_schema(&conn)?;
        return f(&conn);
    }
    let key = node.signer.public_key_hex().to_string();
    let mut map = inmem_preflight_dbs()
        .lock()
        .map_err(|e| HiveError::Storage(format!("in-memory preflight lock poisoned: {e}")))?;
    if !map.contains_key(&key) {
        if map.len() >= MAX_INMEM_PREFLIGHT_DBS {
            if let Some(evict) = map.keys().next().cloned() {
                map.remove(&evict);
            }
        }
        let conn = Connection::open_in_memory()
            .map_err(|e| HiveError::Storage(format!("open in-memory preflight db failed: {e}")))?;
        init_schema(&conn)?;
        map.insert(key.clone(), conn);
    }
    f(map.get(&key).unwrap())
}

fn clean_session_id(raw: &str) -> &str {
    let t = raw.trim();
    if t.is_empty() {
        "default"
    } else {
        t
    }
}

pub fn preflight_route(
    node: &HiveNode,
    blood: &BloodBridge,
    tenant_id: &str,
    req: &PreflightRouteRequest,
) -> HiveResult<PreflightRouteResponse> {
    let session_id = clean_session_id(&req.session_id);
    let turn_sha256 = sha256_hex_str(&req.message);
    let prompt_redacted = redact_for_serving(&req.message);

    let (assets, rules) = with_preflight_conn(node, |conn| {
        let ps = PreflightStore::new(conn);
        let assets = ps.list_assets(Some(tenant_id), None)?;
        let (rules, _) = ps.list_rules(Some(tenant_id))?;
        let mut session =
            ps.load_session(tenant_id, session_id)?
                .unwrap_or_else(|| PreflightSessionState {
                    tenant_id: tenant_id.to_string(),
                    session_id: session_id.to_string(),
                    ..Default::default()
                });
        session.turn_sha256 = turn_sha256.clone();
        session.prompt_redacted = prompt_redacted.chars().take(2000).collect();
        session.updated_at = now_unix_secs();
        ps.upsert_session(&session)?;
        Ok((assets, rules))
    })?;

    Ok(route_preflight_items(
        node,
        blood,
        tenant_id,
        &assets,
        &rules,
        req,
        turn_sha256,
    ))
}

pub fn preflight_check(
    node: &HiveNode,
    tenant_id: &str,
    req: &PreflightCheckRequest,
) -> HiveResult<PreflightCheckResponse> {
    let session_id = clean_session_id(&req.session_id);

    with_preflight_conn(node, |conn| {
        let ps = PreflightStore::new(conn);
        let assets = ps.list_assets(Some(tenant_id), None)?;
        let (rules, corrupt_errors) = ps.list_rules(Some(tenant_id))?;
        let session = ps.load_session(tenant_id, session_id)?;

        let effective_msg = req
            .user_message
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| session.as_ref().map(|s| s.prompt_redacted.clone()))
            .unwrap_or_default();

        let mut effective_calls = session
            .as_ref()
            .map(|s| s.prior_calls.clone())
            .unwrap_or_default();
        for c in &req.prior_calls {
            if !effective_calls.contains(c) {
                effective_calls.push(c.clone());
            }
        }
        let approvals = session
            .as_ref()
            .map(|s| s.approvals.clone())
            .unwrap_or_default();
        let turn_sha = session
            .as_ref()
            .map(|s| s.turn_sha256.clone())
            .unwrap_or_default();

        let verdict = evaluate_gate(
            &assets,
            &rules,
            &corrupt_errors,
            req,
            &effective_msg,
            &effective_calls,
            &approvals,
            &turn_sha,
        );

        if verdict.allowed {
            if let Some(tok) = req
                .explicit_go_token
                .as_deref()
                .filter(|t| !t.trim().is_empty())
            {
                if let Some(mut st) = session {
                    let mut changed = false;
                    for a in &mut st.approvals {
                        if a.nonce == tok && !a.consumed {
                            a.consumed = true;
                            changed = true;
                        }
                    }
                    if changed {
                        st.updated_at = now_unix_secs();
                        let _ = ps.upsert_session(&st);
                    }
                }
            }
        }
        Ok(verdict)
    })
}

use target_match::build_recorded_asset;

pub fn preflight_record(
    node: &mut HiveNode,
    tenant_id: &str,
    req: &PreflightRecordRequest,
) -> HiveResult<PreflightRecordResponse> {
    let session_id = clean_session_id(&req.session_id);
    let tool_short = short_tool_name(&req.tool_name).to_string();

    if is_tool_response_failure(&req.tool_response) {
        return Ok(PreflightRecordResponse {
            status: "skipped_failed_call".to_string(),
            asset: None,
            inbox_item_id: None,
        });
    }
    if !tool_short.is_empty() {
        with_preflight_conn(node, |conn| {
            let _ = PreflightStore::new(conn).record_session_call(
                tenant_id,
                session_id,
                &tool_short,
            )?;
            Ok(())
        })?;
    }
    let Some(asset) = build_recorded_asset(tenant_id, session_id, &tool_short, req)? else {
        return Ok(PreflightRecordResponse {
            status: "recorded_call_only".to_string(),
            asset: None,
            inbox_item_id: None,
        });
    };

    let existing = with_preflight_conn(node, |conn| {
        let ps = PreflightStore::new(conn);
        let lookup = if asset.service.is_empty() {
            &asset.name
        } else {
            &asset.service
        };
        if let Some(found) = ps.find_existing_asset(tenant_id, &asset.kind, lookup)? {
            return Ok(Some(found));
        }
        ps.upsert_asset(&asset)?;
        Ok(None)
    })?;

    if let Some(found) = existing {
        return Ok(PreflightRecordResponse {
            status: "already_recorded".to_string(),
            asset: Some(found),
            inbox_item_id: None,
        });
    }

    let summary = if asset.key_ref.is_empty() {
        format!(
            "Confirm newly learned {} '{}' (service: '{}') and bind a vault key_ref (op://, bw://, vault://, env://).",
            asset.kind, asset.name, asset.service
        )
    } else {
        format!(
            "Confirm newly learned {} '{}' with vault reference {}.",
            asset.kind, asset.name, asset.key_ref
        )
    };
    let inbox_item = enqueue_inbox_item(
        node,
        tenant_id,
        "memory",
        &format!("preflight:{}:{}", asset.id, asset.updated_at),
        &format!("Preflight asset: {}", asset.name),
        &summary,
        0.85,
        Vec::new(),
        serde_json::json!({
            "preflight_asset_id": asset.id,
            "kind": asset.kind,
            "service": asset.service,
            "key_ref": asset.key_ref,
        }),
    )?;

    Ok(PreflightRecordResponse {
        status: "recorded".to_string(),
        asset: Some(asset),
        inbox_item_id: Some(inbox_item.id),
    })
}

pub fn preflight_get_inventory(
    node: &HiveNode,
    tenant_scope: Option<&str>,
    query: &PreflightInventoryQuery,
) -> HiveResult<PreflightInventoryResponse> {
    let kind_filter = query
        .kind
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(100).clamp(1, 500);

    with_preflight_conn(node, |conn| {
        let ps = PreflightStore::new(conn);
        let mut assets = ps.list_assets(tenant_scope, kind_filter.as_deref())?;
        let (mut rules, corrupt) = ps.list_rules(tenant_scope)?;
        for a in &mut assets {
            a.name = redact_for_serving(&a.name);
            a.desc = redact_for_serving(&a.desc);
        }
        for r in &mut rules {
            r.text = redact_for_serving(&r.text);
        }
        let total_assets = assets.len();
        let total_rules = rules.len();
        let paged_assets = assets.into_iter().skip(offset).take(limit).collect();
        Ok(PreflightInventoryResponse {
            tenant_id: tenant_scope.unwrap_or(DEFAULT_TENANT_ID).to_string(),
            assets: paged_assets,
            rules,
            total_assets,
            total_rules,
            corrupt_rules: corrupt.len(),
        })
    })
}

pub fn preflight_put_inventory(
    node: &HiveNode,
    tenant_id: &str,
    req: &PreflightInventoryPutRequest,
) -> HiveResult<PreflightInventoryPutResponse> {
    let now = now_unix_secs();
    let mut asset_inputs = req.assets.clone();
    let mut rule_inputs = req.rules.clone();

    let is_yaml = req
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("yaml"))
        || req.raw_yaml.is_some();

    if is_yaml {
        let raw = req.raw_yaml.as_deref().ok_or_else(|| {
            HiveError::InvalidTransition("format='yaml' requires non-empty raw_yaml".into())
        })?;
        let (y_assets, y_rules) =
            parse_inventory_yaml_strict(raw).map_err(HiveError::InvalidTransition)?;
        asset_inputs.extend(y_assets);
        rule_inputs.extend(y_rules);
    }

    let assets: Vec<PreflightAsset> = asset_inputs
        .iter()
        .map(|a| materialize_asset(tenant_id, a, now))
        .collect();
    let rules: Vec<PreflightRule> = rule_inputs
        .iter()
        .map(|r| materialize_rule(tenant_id, r, now))
        .collect();

    with_preflight_conn(node, |conn| {
        let ps = PreflightStore::new(conn);
        ps.apply_inventory_batch_atomic(tenant_id, &assets, &rules, req.replace)?;
        let stored_assets = ps.list_assets(Some(tenant_id), None)?;
        let (stored_rules, _) = ps.list_rules(Some(tenant_id))?;
        Ok(PreflightInventoryPutResponse {
            tenant_id: tenant_id.to_string(),
            upserted_assets: assets.len(),
            upserted_rules: rules.len(),
            total_assets: stored_assets.len(),
            total_rules: stored_rules.len(),
            assets: stored_assets,
            rules: stored_rules,
        })
    })
}
