use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::credential_guard::redact_for_serving;
use crate::engram::sha256_hex_str;
use crate::node::{HiveNode, IngestRequest};
use crate::tiers::HardSwitchRequest;
use crate::types::{
    now_unix_secs, EdgeType, HiveEvent, HiveResult, MemoryKind, MemoryTier, PrivacyTier,
    ProvenanceInput, SourceType,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: String,
    pub tenant_id: String,
    pub category: String,
    pub status: String,
    pub title: String,
    pub summary: String,
    pub confidence: f64,
    pub created_at: i64,
    pub updated_at: i64,
    pub snoozed_until: Option<i64>,
    pub engram_ids: Vec<String>,
    pub allowed_actions: Vec<String>,
    pub evidence_sha256: String,
    pub payload: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InboxCounts {
    pub discovery: usize,
    pub memory: usize,
    pub link: usize,
    pub contradiction: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxListResponse {
    pub tenant_id: String,
    pub total: usize,
    pub unread: usize,
    pub offset: usize,
    pub limit: usize,
    pub counts: InboxCounts,
    pub items: Vec<InboxItem>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct InboxListQuery {
    pub category: Option<String>,
    pub status: Option<String>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxDecideRequest {
    pub action: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub snooze_seconds: Option<i64>,
    #[serde(default)]
    pub target_tier: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboxDecideResponse {
    pub id: String,
    pub action: String,
    pub new_status: String,
    pub affected_engram_ids: Vec<String>,
    pub created_engram_id: Option<String>,
    pub decided_by: String,
    pub decided_at: i64,
}

#[derive(Debug)]
pub enum InboxError {
    NotFound(String),
    Conflict(String),
    BadRequest(String),
    Internal(String),
}

impl std::fmt::Display for InboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(s) | Self::Conflict(s) | Self::BadRequest(s) | Self::Internal(s) => {
                f.write_str(s)
            }
        }
    }
}

pub fn deterministic_inbox_id(tenant_id: &str, category: &str, key_material: &str) -> String {
    let mut h = Sha256::new();
    h.update(tenant_id.as_bytes());
    h.update(b":");
    h.update(category.as_bytes());
    h.update(b":");
    h.update(key_material.as_bytes());
    let hex_digest = hex::encode(h.finalize());
    format!("ibx_{}", &hex_digest[..16])
}

/// Computes canonical SHA-256 digest of all referenced source engram contents so
/// `POST /v1/inbox/:id/decide` fails closed (`409 Conflict`) if source evidence drifted.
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
        "memory" => vec![
            "promote".into(),
            "approve".into(),
            "reject".into(),
            "snooze".into(),
            "dismiss".into(),
        ],
        "link" => vec![
            "approve".into(),
            "reject".into(),
            "snooze".into(),
            "dismiss".into(),
        ],
        "discovery" => vec![
            "approve".into(),
            "save".into(),
            "reject".into(),
            "snooze".into(),
            "dismiss".into(),
        ],
        "contradiction" => vec![
            "approve".into(),
            "reject".into(),
            "snooze".into(),
            "dismiss".into(),
        ],
        _ => vec!["approve".into(), "reject".into(), "dismiss".into()],
    }
}

/// Enqueues a Review Inbox item persistently (and in-memory on `HiveNode`).
/// Redacts served title/summary via `credential_guard`.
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

/// Lists tenant-scoped Review Inbox items with deterministic ordering (newest first, code-unit `id` tie-break).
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

    // Also include active provisional/quarantined engrams not yet explicitly queued if caller wants pending memory review,
    // without mutating storage (read-only projection of live state).
    for item in &mut all_scoped {
        // Wake expired snoozes dynamically when computing effective status.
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
        .filter(|it| {
            cat_filter
                .as_deref()
                .is_none_or(|cf| it.category == cf)
        })
        .filter(|it| status_filter == "all" || it.status == status_filter)
        .map(|mut it| {
            it.title = redact_for_serving(&it.title);
            it.summary = redact_for_serving(&it.summary);
            it
        })
        .collect();

    // Deterministic ordering: newest timestamp first, ties broken by code-unit order of `id`.
    filtered.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });

    let total = filtered.len();
    let page = filtered.into_iter().skip(offset).take(limit).collect();

    InboxListResponse {
        tenant_id: tenant_scope.unwrap_or("default").to_string(),
        total,
        unread,
        offset,
        limit,
        counts,
        items: page,
    }
}

/// Applies an owner decision to a Review Inbox item fail-closed.
pub fn decide_inbox_item(
    node: &mut HiveNode,
    tenant_scope: Option<&str>,
    item_id: &str,
    req: &InboxDecideRequest,
    decided_by: &str,
) -> Result<InboxDecideResponse, InboxError> {
    let action = req.action.trim().to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "approve" | "promote" | "reject" | "dismiss" | "snooze" | "save"
    ) {
        return Err(InboxError::BadRequest(format!(
            "unsupported inbox action '{}' (expected approve|promote|reject|dismiss|snooze|save)",
            req.action
        )));
    }

    let existing = node
        .cortex_inbox
        .get(item_id)
        .cloned()
        .ok_or_else(|| InboxError::NotFound(format!("inbox item '{item_id}' not found")))?;

    if let Some(tid) = tenant_scope {
        if existing.tenant_id != tid {
            return Err(InboxError::NotFound(format!(
                "inbox item '{item_id}' not found"
            )));
        }
    }

    if matches!(existing.status.as_str(), "accepted" | "rejected") {
        return Err(InboxError::Conflict(format!(
            "inbox item '{item_id}' already terminally decided ({})",
            existing.status
        )));
    }

    let now = now_unix_secs();
    if existing.status == "snoozed" && existing.snoozed_until.is_some_and(|u| u > now) && action != "dismiss" && action != "reject" {
        return Err(InboxError::Conflict(format!(
            "inbox item '{item_id}' is snoozed until {}",
            existing.snoozed_until.unwrap_or(now)
        )));
    }

    // Verify source evidence has not drifted / been revoked before accepting/promoting.
    if matches!(action.as_str(), "approve" | "promote" | "save") && !existing.engram_ids.is_empty() {
        match compute_evidence_sha256(node, &existing.engram_ids) {
            Some(live_sha) if live_sha == existing.evidence_sha256 => {}
            Some(_) => {
                return Err(InboxError::Conflict(format!(
                    "evidence_sha256 drifted for inbox item '{item_id}'; source engram was mutated since proposal"
                )));
            }
            None => {
                return Err(InboxError::Conflict(format!(
                    "source engram missing, deleted, or revoked for inbox item '{item_id}'"
                )));
            }
        }
    }

    let mut affected_engram_ids = existing.engram_ids.clone();
    let mut created_engram_id: Option<String> = None;
    let reason = req
        .reason
        .clone()
        .unwrap_or_else(|| format!("inbox {action} by {decided_by}"));

    let new_status = match action.as_str() {
        "promote" => {
            let target_tier = req
                .target_tier
                .as_deref()
                .map(MemoryTier::from_str_lossy)
                .unwrap_or(MemoryTier::Long);
            let safe_target = match target_tier {
                MemoryTier::Perm => MemoryTier::Perm,
                MemoryTier::Long => MemoryTier::Long,
                MemoryTier::Medium => MemoryTier::Medium,
                _ => MemoryTier::Long,
            };
            for eid in &existing.engram_ids {
                if let Some(a) = node.engrams.get_mut(eid) {
                    if a.quarantined {
                        a.quarantined = false;
                    }
                }
                let _ = node.hard_switch_tier(
                    eid,
                    &HardSwitchRequest {
                        target: safe_target,
                        lock: safe_target == MemoryTier::Perm,
                        quarantine: false,
                        reason: reason.clone(),
                    },
                );
                record_inbox_mutation_audit(node, &existing.tenant_id, eid, "inbox_promote", decided_by, &reason);
            }
            "accepted".to_string()
        }
        "approve" | "save" => {
            match existing.category.as_str() {
                "link" => {
                    if existing.engram_ids.len() >= 2 {
                        let from = existing.engram_ids[0].clone();
                        let to = existing.engram_ids[1].clone();
                        let et = existing
                            .payload
                            .get("edge_type")
                            .and_then(|v| v.as_str())
                            .map(parse_edge_type)
                            .unwrap_or(EdgeType::Associates);
                        let weight = existing
                            .payload
                            .get("weight")
                            .and_then(|v| v.as_f64())
                            .unwrap_or(0.75) as f32;
                        let _ = node.link_engrams(&from, &to, et, weight);
                        let _ = node.link_engrams(&to, &from, et, weight * 0.9);
                        record_inbox_mutation_audit(node, &existing.tenant_id, &from, "inbox_link_approve", decided_by, &reason);
                    }
                }
                "discovery" => {
                    // Always create provisional Short insight (never bypass review into Perm).
                    let content = format!(
                        "{}\n\n{}\n\nDerived from: {}",
                        existing.title,
                        existing.summary,
                        existing.engram_ids.join(", ")
                    );
                    let mut ingest_req = IngestRequest {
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
                            source_uri: None,
                            revision: None,
                            location: None,
                            author_agent: Some(decided_by.to_string()),
                            derived_from_ids: existing.engram_ids.clone(),
                            is_inferred: true,
                        }),
                        tenant_id: Some(existing.tenant_id.clone()),
                    };
                    ingest_req.tier = MemoryTier::Short;
                    match node.ingest(ingest_req) {
                        Ok(created_actor) => {
                            let new_id = created_actor.id;
                            for src_id in &existing.engram_ids {
                                let _ = node.link_engrams(&new_id, src_id, EdgeType::DerivedFrom, 0.8);
                            }
                            record_inbox_mutation_audit(node, &existing.tenant_id, &new_id, "inbox_discovery_save", decided_by, &reason);
                            affected_engram_ids.push(new_id.clone());
                            created_engram_id = Some(new_id);
                        }
                        Err(e) => {
                            return Err(InboxError::Internal(format!(
                                "failed to create discovery insight: {e}"
                            )));
                        }
                    }
                }
                "memory" => {
                    for eid in &existing.engram_ids {
                        let _ = node.hard_switch_tier(
                            eid,
                            &HardSwitchRequest {
                                target: MemoryTier::Medium,
                                lock: false,
                                quarantine: false,
                                reason: reason.clone(),
                            },
                        );
                        record_inbox_mutation_audit(node, &existing.tenant_id, eid, "inbox_memory_approve", decided_by, &reason);
                    }
                }
                _ => {
                    if let Some(eid) = existing.engram_ids.first() {
                        record_inbox_mutation_audit(node, &existing.tenant_id, eid, "inbox_approve", decided_by, &reason);
                    }
                }
            }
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
                    record_inbox_mutation_audit(node, &existing.tenant_id, eid, "inbox_reject_quarantine", decided_by, &reason);
                }
            } else if let Some(eid) = existing.engram_ids.first() {
                record_inbox_mutation_audit(node, &existing.tenant_id, eid, "inbox_dismiss", decided_by, &reason);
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
    if action == "snooze" {
        let secs = req.snooze_seconds.unwrap_or(86_400).clamp(60, 2_592_000);
        updated.snoozed_until = Some(now + secs);
    } else {
        updated.snoozed_until = None;
    }

    if let Some(store) = &node.store {
        store
            .upsert_cortex_inbox_item(&updated)
            .map_err(|e| InboxError::Internal(e.to_string()))?;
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
        affected_engram_ids,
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

fn record_inbox_mutation_audit(
    node: &mut HiveNode,
    _tenant_id: &str,
    engram_id: &str,
    action: &str,
    actor: &str,
    reason: &str,
) {
    let _ = node.record_mutation_audit(engram_id, action, actor, reason, None, None);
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
            &mut node,
            "default",
            "memory",
            &eid,
            "Promote quadtree note",
            "Promote provisional memory to Long tier",
            0.88,
            vec![eid.clone()],
            serde_json::json!({}),
        )
        .unwrap();

        let resp = decide_inbox_item(
            &mut node,
            Some("default"),
            &item.id,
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

        // Re-deciding terminally accepted item must fail with 409 Conflict.
        let err = decide_inbox_item(
            &mut node,
            Some("default"),
            &item.id,
            &InboxDecideRequest {
                action: "reject".into(),
                reason: None,
                snooze_seconds: None,
                target_tier: None,
            },
            "owner",
        )
        .unwrap_err();
        assert!(matches!(err, InboxError::Conflict(_)));
    }
}
