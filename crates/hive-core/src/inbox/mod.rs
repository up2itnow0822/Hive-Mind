pub mod types;

use sha2::{Digest, Sha256};

use crate::credential_guard::redact_for_serving;
use crate::engram::sha256_hex_str;
use crate::node::{HiveNode, IngestRequest};
use crate::tiers::HardSwitchRequest;
use crate::types::{
    now_unix_secs, EdgeType, HiveEvent, HiveResult, MemoryKind, MemoryTier, PrivacyTier,
    ProvenanceInput, SourceType,
};

pub use types::*;

pub fn deterministic_inbox_id(tenant_id: &str, category: &str, key_material: &str) -> String {
    let mut h = Sha256::new();
    h.update(tenant_id.as_bytes());
    h.update(b":");
    h.update(category.as_bytes());
    h.update(b":");
    h.update(key_material.as_bytes());
    format!("ibx_{}", &hex::encode(h.finalize())[..16])
}

pub fn compute_evidence_sha256(node: &HiveNode, engram_ids: &[String]) -> Option<String> {
    if engram_ids.is_empty() {
        return Some(sha256_hex_str(""));
    }
    let mut sorted = engram_ids.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut h = Sha256::new();
    for eid in &sorted {
        let actor = node.engrams.get(eid)?;
        if actor.deleted_at.is_some() || actor.provenance.revoked {
            return None;
        }
        h.update(actor.id.as_bytes());
        h.update(b":");
        h.update(actor.content.as_bytes());
        h.update(b"\n");
    }
    Some(hex::encode(h.finalize()))
}

pub fn allowed_actions_for_category(category: &str) -> Vec<String> {
    match category {
        "memory" => vec!["promote", "approve", "reject", "snooze", "dismiss"],
        "link" => vec!["approve", "reject", "snooze", "dismiss"],
        "discovery" => vec!["approve", "save", "reject", "snooze", "dismiss"],
        "contradiction" => vec!["approve", "reject", "snooze", "dismiss"],
        _ => vec!["approve", "reject", "dismiss"],
    }
    .into_iter()
    .map(str::to_string)
    .collect()
}

#[allow(clippy::too_many_arguments)]
pub fn enqueue_inbox_item(
    node: &mut HiveNode,
    tenant_id: &str,
    category: &str,
    key_material: &str,
    title: &str,
    summary: &str,
    confidence: f64,
    engram_ids: Vec<String>,
    payload: serde_json::Value,
) -> HiveResult<InboxItem> {
    let id = deterministic_inbox_id(tenant_id, category, key_material);
    let now = now_unix_secs();
    let evidence_sha256 =
        compute_evidence_sha256(node, &engram_ids).unwrap_or_else(|| sha256_hex_str(summary));

    let item = InboxItem {
        id: id.clone(),
        tenant_id: tenant_id.to_string(),
        category: category.to_string(),
        status: "pending".to_string(),
        title: redact_for_serving(title).chars().take(160).collect(),
        summary: redact_for_serving(summary).chars().take(500).collect(),
        confidence: confidence.clamp(0.0, 1.0),
        created_at: now,
        updated_at: now,
        snoozed_until: None,
        engram_ids,
        allowed_actions: allowed_actions_for_category(category),
        evidence_sha256,
        payload,
        decided_by: None,
        decided_at: None,
    };

    if let Some(store) = &node.store {
        store.upsert_cortex_inbox_item(&item)?;
    }
    node.cortex_inbox.insert(id.clone(), item.clone());
    node.events.push(HiveEvent::InboxItemCreated {
        item_id: id,
        category: category.to_string(),
    });
    Ok(item)
}

pub fn list_inbox_items(
    node: &HiveNode,
    tenant_scope: Option<&str>,
    query: &InboxListQuery,
) -> InboxListResponse {
    let now = now_unix_secs();
    let cat_filter = query
        .category
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let status_filter = query
        .status
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "pending".to_string());
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(30).clamp(1, 100);

    let mut counts = InboxCounts::default();
    let mut unread = 0usize;
    let mut all_scoped: Vec<InboxItem> = node
        .cortex_inbox
        .values()
        .filter(|it| tenant_scope.is_none_or(|tid| it.tenant_id == tid))
        .cloned()
        .collect();

    for item in &mut all_scoped {
        if item.status == "snoozed" && item.snoozed_until.is_some_and(|u| u <= now) {
            item.status = "pending".to_string();
            item.snoozed_until = None;
        }
        if item.status == "pending" {
            unread += 1;
            match item.category.as_str() {
                "discovery" => counts.discovery += 1,
                "memory" => counts.memory += 1,
                "link" => counts.link += 1,
                "contradiction" => counts.contradiction += 1,
                _ => {}
            }
        }
    }

    let mut filtered: Vec<InboxItem> = all_scoped
        .into_iter()
        .filter(|it| cat_filter.as_deref().is_none_or(|cf| it.category == cf))
        .filter(|it| status_filter == "all" || it.status == status_filter)
        .map(|mut it| {
            it.title = redact_for_serving(&it.title);
            it.summary = redact_for_serving(&it.summary);
            it
        })
        .collect();

    filtered.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.id.cmp(&b.id)));
    let total = filtered.len();
    let items = filtered.into_iter().skip(offset).take(limit).collect();

    InboxListResponse {
        tenant_id: tenant_scope.unwrap_or("default").to_string(),
        total,
        unread,
        offset,
        limit,
        counts,
        items,
    }
}

fn validate_inbox_decision(
    node: &HiveNode,
    tenant_scope: Option<&str>,
    item_id: &str,
    action: &str,
    now: i64,
) -> Result<InboxItem, InboxError> {
    if !matches!(action, "approve" | "promote" | "reject" | "dismiss" | "snooze" | "save") {
        return Err(InboxError::BadRequest(format!("unsupported inbox action '{action}'")));
    }
    let existing = node
        .cortex_inbox
        .get(item_id)
        .cloned()
        .ok_or_else(|| InboxError::NotFound(format!("inbox item '{item_id}' not found")))?;
    if tenant_scope.is_some_and(|tid| existing.tenant_id != tid) {
        return Err(InboxError::NotFound(format!("inbox item '{item_id}' not found")));
    }
    if matches!(existing.status.as_str(), "accepted" | "rejected") {
        return Err(InboxError::Conflict(format!("inbox item '{item_id}' already decided")));
    }
    if existing.status == "snoozed"
        && existing.snoozed_until.is_some_and(|u| u > now)
        && !matches!(action, "dismiss" | "reject")
    {
        return Err(InboxError::Conflict(format!("inbox item '{item_id}' is snoozed")));
    }
    if matches!(action, "approve" | "promote" | "save") && !existing.engram_ids.is_empty() {
        match compute_evidence_sha256(node, &existing.engram_ids) {
            Some(live_sha) if live_sha == existing.evidence_sha256 => {}
            Some(_) => {
                return Err(InboxError::Conflict(format!(
                    "evidence_sha256 drifted for inbox item '{item_id}'"
                )));
            }
            None => {
                return Err(InboxError::Conflict(format!(
                    "source engram missing, deleted, or revoked for inbox item '{item_id}'"
                )));
            }
        }
    }
    Ok(existing)
}

fn apply_approve_action(
    node: &mut HiveNode,
    existing: &InboxItem,
    decided_by: &str,
    reason: &str,
    affected: &mut Vec<String>,
) -> Result<Option<String>, InboxError> {
    match existing.category.as_str() {
        "link" if existing.engram_ids.len() >= 2 => {
            let (from, to) = (&existing.engram_ids[0], &existing.engram_ids[1]);
            let et = existing
                .payload
                .get("edge_type")
                .and_then(|v| v.as_str())
                .map(parse_edge_type)
                .unwrap_or(EdgeType::Associates);
            let w = existing.payload.get("weight").and_then(|v| v.as_f64()).unwrap_or(0.75) as f32;
            let _ = node.link_engrams(from, to, et, w);
            let _ = node.link_engrams(to, from, et, w * 0.9);
            let _ = node.record_mutation_audit(from, "inbox_link_approve", decided_by, reason, None, None);
            Ok(None)
        }
        "discovery" => {
            let content = format!("{}\n\n{}\n\nDerived from: {}", existing.title, existing.summary, existing.engram_ids.join(", "));
            let created = node
                .ingest(IngestRequest {
                    content,
                    abstract_form: Some(existing.title.clone()),
                    kind: MemoryKind::Insight,
                    tier: MemoryTier::Short,
                    privacy_tier: PrivacyTier::LocalOnly,
                    tags: vec!["cortex-discovery".into(), "provisional".into()],
                    importance: 6,
                    source_peer: None,
                    provenance: Some(ProvenanceInput {
                        source_id: Some(format!("inbox:{}", existing.id)),
                        source_type: Some(SourceType::Manual),
                        author_agent: Some(decided_by.to_string()),
                        derived_from_ids: existing.engram_ids.clone(),
                        is_inferred: true,
                        ..Default::default()
                    }),
                    tenant_id: Some(existing.tenant_id.clone()),
                    valid_from: None,
                    valid_to: None,
                })
                .map_err(|e| InboxError::Internal(format!("failed to create discovery insight: {e}")))?;
            for src_id in &existing.engram_ids {
                let _ = node.link_engrams(&created.id, src_id, EdgeType::DerivedFrom, 0.8);
            }
            let _ = node.record_mutation_audit(&created.id, "inbox_discovery_save", decided_by, reason, None, None);
            affected.push(created.id.clone());
            Ok(Some(created.id))
        }
        "memory" => {
            for eid in &existing.engram_ids {
                let _ = node.hard_switch_tier(eid, &HardSwitchRequest {
                    target: MemoryTier::Medium,
                    lock: false,
                    quarantine: false,
                    reason: reason.to_string(),
                });
                let _ = node.record_mutation_audit(eid, "inbox_memory_approve", decided_by, reason, None, None);
            }
            Ok(None)
        }
        _ => {
            if let Some(eid) = existing.engram_ids.first() {
                let _ = node.record_mutation_audit(eid, "inbox_approve", decided_by, reason, None, None);
            }
            Ok(None)
        }
    }
}

pub fn decide_inbox_item(
    node: &mut HiveNode,
    tenant_scope: Option<&str>,
    item_id: &str,
    req: &InboxDecideRequest,
    decided_by: &str,
) -> Result<InboxDecideResponse, InboxError> {
    let action = req.action.trim().to_ascii_lowercase();
    let now = now_unix_secs();
    let existing = validate_inbox_decision(node, tenant_scope, item_id, &action, now)?;
    let mut affected = existing.engram_ids.clone();
    let mut created_engram_id: Option<String> = None;
    let reason = req.reason.clone().unwrap_or_else(|| format!("inbox {action} by {decided_by}"));

    let new_status = match action.as_str() {
        "promote" => {
            let tgt = req.target_tier.as_deref().map(MemoryTier::from_str_lossy).unwrap_or(MemoryTier::Long);
            let safe_target = match tgt {
                MemoryTier::Perm => MemoryTier::Perm,
                MemoryTier::Medium => MemoryTier::Medium,
                _ => MemoryTier::Long,
            };
            for eid in &existing.engram_ids {
                if let Some(a) = node.engrams.get_mut(eid) {
                    a.quarantined = false;
                }
                let _ = node.hard_switch_tier(eid, &HardSwitchRequest {
                    target: safe_target,
                    lock: safe_target == MemoryTier::Perm,
                    quarantine: false,
                    reason: reason.clone(),
                });
                let _ = node.record_mutation_audit(eid, "inbox_promote", decided_by, &reason, None, None);
            }
            "accepted".to_string()
        }
        "approve" | "save" => {
            created_engram_id = apply_approve_action(node, &existing, decided_by, &reason, &mut affected)?;
            "accepted".to_string()
        }
        "reject" | "dismiss" => {
            if action == "reject" && existing.category == "memory" {
                for eid in &existing.engram_ids {
                    if let Some(a) = node.engrams.get_mut(eid) {
                        a.quarantined = true;
                        a.tier = MemoryTier::Temp;
                        a.tier_locked = false;
                        if let Some(store) = &node.store {
                            let _ = store.upsert_engram(a);
                        }
                    }
                    let _ = node.record_mutation_audit(eid, "inbox_reject_quarantine", decided_by, &reason, None, None);
                }
            }
            "rejected".to_string()
        }
        "snooze" => "snoozed".to_string(),
        _ => "rejected".to_string(),
    };

    let mut updated = existing;
    updated.status = new_status.clone();
    updated.updated_at = now;
    updated.decided_by = Some(decided_by.to_string());
    updated.decided_at = Some(now);
    updated.snoozed_until = if action == "snooze" {
        Some(now + req.snooze_seconds.unwrap_or(86_400).clamp(60, 2_592_000))
    } else {
        None
    };

    if let Some(store) = &node.store {
        store.upsert_cortex_inbox_item(&updated).map_err(|e| InboxError::Internal(e.to_string()))?;
    }
    node.cortex_inbox.insert(updated.id.clone(), updated);
    node.events.push(HiveEvent::InboxItemDecided {
        item_id: item_id.to_string(),
        action: action.clone(),
        new_status: new_status.clone(),
    });

    Ok(InboxDecideResponse {
        id: item_id.to_string(),
        action,
        new_status,
        affected_engram_ids: affected,
        created_engram_id,
        decided_by: decided_by.to_string(),
        decided_at: now,
    })
}

fn parse_edge_type(s: &str) -> EdgeType {
    match s.trim().to_ascii_lowercase().as_str() {
        "causes" => EdgeType::Causes,
        "refines" => EdgeType::Refines,
        "contradicts" => EdgeType::Contradicts,
        "co_useful" => EdgeType::CoUseful,
        "derived_from" => EdgeType::DerivedFrom,
        "shortcut" => EdgeType::Shortcut,
        _ => EdgeType::Associates,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbox_promote_and_evidence_drift_conflict() {
        let mut node = HiveNode::new_in_memory("test-inbox");
        let eid = node
            .ingest(IngestRequest {
                content: "Provisional observation about Rust quadtree performance".into(),
                tier: MemoryTier::Short,
                ..Default::default()
            })
            .unwrap()
            .id;

        let item = enqueue_inbox_item(
            &mut node, "default", "memory", &eid, "Promote quadtree note",
            "Promote provisional memory to Long tier", 0.88, vec![eid.clone()], serde_json::json!({}),
        )
        .unwrap();

        let resp = decide_inbox_item(
            &mut node, Some("default"), &item.id,
            &InboxDecideRequest {
                action: "promote".into(),
                reason: Some("owner confirmed".into()),
                snooze_seconds: None,
                target_tier: Some("long".into()),
            },
            "owner",
        )
        .unwrap();
        assert_eq!(resp.new_status, "accepted");
        assert_eq!(node.engrams.get(&eid).unwrap().tier, MemoryTier::Long);

        let err = decide_inbox_item(
            &mut node, Some("default"), &item.id,
            &InboxDecideRequest { action: "reject".into(), reason: None, snooze_seconds: None, target_tier: None },
            "owner",
        )
        .unwrap_err();
        assert!(matches!(err, InboxError::Conflict(_)));
    }
}
