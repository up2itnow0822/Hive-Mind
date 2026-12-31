use crate::contradiction::classify_conflict_pair;
use crate::embeddings::{cosine_f32, lexical_overlap};
use crate::engram::sha256_hex_str;
use crate::inbox::enqueue_inbox_item;
use crate::node::{HiveNode, IngestRequest};
use crate::types::{
    now_unix_secs, ConflictKind, EdgeType, HiveResult, MemoryTier, ProvenanceInput, SourceType,
};

use super::deterministic::extract_deterministic_candidates;
use super::types::{
    ConversationIngestRequest, ConversationIngestResponse, ExtractedFactCandidate, ExtractionAction,
    ExtractionCounts,
};

enum ReconcilePlan {
    Noop { existing_id: String, reason: String },
    Supersede { target_id: String, reason: String },
    Update { target_id: String, reason: String },
    Add { reason: String },
}

fn preview(s: &str) -> String {
    s.chars().take(160).collect()
}

fn plan_reconciliation(
    node: &HiveNode,
    tenant_id: &str,
    cand: &ExtractedFactCandidate,
    cand_vec: &[f32],
) -> ReconcilePlan {
    let cand_digest = sha256_hex_str(&cand.content);
    let cand_ts = cand.valid_from.or(cand.turn_timestamp).unwrap_or_else(now_unix_secs);

    let mut best_update: Option<(f32, String)> = None;
    let mut best_supersede: Option<(f32, String, String)> = None;

    for e in node.engrams.values() {
        if e.tenant_id != tenant_id
            || !e.is_active
            || e.deleted_at.is_some()
            || e.quarantined
            || e.superseded_by.is_some()
            || e.provenance.revoked
        {
            continue;
        }
        if e.provenance.content_digest == cand_digest
            || e.content.trim().eq_ignore_ascii_case(cand.content.trim())
        {
            return ReconcilePlan::Noop {
                existing_id: e.id.clone(),
                reason: "Exact duplicate already present".into(),
            };
        }
        let cos = cosine_f32(cand_vec, &e.embedding);
        let lex = lexical_overlap(&cand.content, &e.content);
        if cos >= 0.94 && lex >= 0.85 {
            return ReconcilePlan::Noop {
                existing_id: e.id.clone(),
                reason: format!("Semantic duplicate (cos={cos:.2}, lex={lex:.2})"),
            };
        }
        let assess = classify_conflict_pair(
            &e.content,
            &cand.content,
            Some(e.valid_from.unwrap_or(e.created_at)),
            Some(cand_ts),
        );
        if assess.kind == ConflictKind::TemporalSupersession && !e.tier_locked {
            if best_supersede.as_ref().is_none_or(|b| cos > b.0) {
                best_supersede = Some((
                    cos,
                    e.id.clone(),
                    format!("TemporalSupersession over {}", preview(&e.content)),
                ));
            }
            continue;
        }
        if cos >= 0.78 && lex >= 0.50 && !e.tier_locked {
            if best_update.as_ref().is_none_or(|b| cos > b.0) {
                best_update = Some((cos, e.id.clone()));
            }
        }
    }

    if let Some((_, target_id, reason)) = best_supersede {
        return ReconcilePlan::Supersede { target_id, reason };
    }
    if let Some((cos, target_id)) = best_update {
        return ReconcilePlan::Update {
            target_id,
            reason: format!("Refined existing memory (cos={cos:.2})"),
        };
    }
    ReconcilePlan::Add {
        reason: "New atomic fact extracted from conversation".into(),
    }
}

fn build_turn_provenance(
    session_id: &str,
    cand: &ExtractedFactCandidate,
    derived_from: Vec<String>,
) -> ProvenanceInput {
    ProvenanceInput {
        source_id: Some(format!("conversation:{session_id}:turn:{}", cand.turn_index)),
        source_type: Some(SourceType::Conversation),
        source_uri: None,
        revision: Some(cand.turn_sha256.clone()),
        location: Some(format!("turn:{}", cand.turn_index)),
        author_agent: Some(format!("conversation:{}", cand.role)),
        derived_from_ids: derived_from,
        is_inferred: false,
    }
}

fn apply_supersession_fields(
    node: &mut HiveNode,
    old_id: &str,
    new_id: &str,
    cutoff: i64,
) -> HiveResult<()> {
    let inv_ts = now_unix_secs().max(cutoff);
    if let Some(old) = node.engrams.get_mut(old_id) {
        old.superseded_by = Some(new_id.to_string());
        old.valid_to = Some(cutoff);
        old.invalidated_at = Some(inv_ts);
        old.q_value = old.q_value.min(0.25);
        for ed in &mut old.edges {
            if ed.edge_type != EdgeType::Contradicts && ed.invalidated_at.is_none() {
                ed.valid_to = Some(cutoff);
                ed.invalidated_at = Some(inv_ts);
            }
        }
        let snap = old.clone();
        if let Some(store) = &node.store {
            store.upsert_engram(&snap)?;
        }
    }
    Ok(())
}

fn bump_count(op_str: &str, counts: &mut ExtractionCounts) {
    match op_str {
        "SUPERSEDE" => counts.supersede += 1,
        "UPDATE" => counts.update += 1,
        _ => counts.add += 1,
    }
}

fn stage_candidate_to_inbox(
    node: &mut HiveNode,
    tenant_id: &str,
    session_id: &str,
    cand: &ExtractedFactCandidate,
    op_str: &str,
    target_id: Option<String>,
    reason: String,
    counts: &mut ExtractionCounts,
) -> HiveResult<ExtractionAction> {
    let key_mat = format!("conv:{session_id}:{}:{}", cand.turn_index, cand.turn_sha256);
    let eids: Vec<String> = target_id.iter().cloned().collect();
    let payload = serde_json::json!({
        "op": op_str,
        "session_id": session_id,
        "turn_index": cand.turn_index,
        "turn_sha256": cand.turn_sha256,
        "content": cand.content,
        "kind": cand.kind.as_str(),
        "valid_from": cand.valid_from,
    });
    let item = enqueue_inbox_item(
        node,
        tenant_id,
        "conversation_extract",
        &key_mat,
        &preview(&cand.content),
        &reason,
        0.85,
        eids,
        payload,
    )?;
    bump_count(op_str, counts);
    Ok(ExtractionAction {
        op: op_str.into(),
        engram_id: Some(item.id),
        superseded_engram_id: target_id,
        kind: cand.kind,
        valid_from: cand.valid_from,
        content_preview: preview(&cand.content),
        reason: format!("{reason} (staged to Review Inbox)"),
    })
}

fn commit_candidate(
    node: &mut HiveNode,
    tenant_id: &str,
    session_id: &str,
    req: &ConversationIngestRequest,
    cand: &ExtractedFactCandidate,
    plan: ReconcilePlan,
    counts: &mut ExtractionCounts,
) -> HiveResult<ExtractionAction> {
    let (op_str, target_id, reason) = match plan {
        ReconcilePlan::Noop { existing_id, reason } => {
            counts.noop += 1;
            return Ok(ExtractionAction {
                op: "NOOP".into(),
                engram_id: Some(existing_id),
                superseded_engram_id: None,
                kind: cand.kind,
                valid_from: cand.valid_from,
                content_preview: preview(&cand.content),
                reason,
            });
        }
        ReconcilePlan::Supersede { target_id, reason } => ("SUPERSEDE", Some(target_id), reason),
        ReconcilePlan::Update { target_id, reason } => ("UPDATE", Some(target_id), reason),
        ReconcilePlan::Add { reason } => ("ADD", None, reason),
    };

    if req.dry_run {
        bump_count(op_str, counts);
        return Ok(ExtractionAction {
            op: op_str.into(),
            engram_id: None,
            superseded_engram_id: target_id,
            kind: cand.kind,
            valid_from: cand.valid_from,
            content_preview: preview(&cand.content),
            reason,
        });
    }
    if req.stage_to_inbox {
        return stage_candidate_to_inbox(
            node, tenant_id, session_id, cand, op_str, target_id, reason, counts,
        );
    }

    let derived = target_id.iter().cloned().collect();
    let actor = node.ingest(IngestRequest {
        content: cand.content.clone(),
        abstract_form: None,
        kind: cand.kind,
        tier: MemoryTier::Medium,
        privacy_tier: req.privacy_tier,
        tags: cand.tags.clone(),
        importance: 6,
        source_peer: None,
        provenance: Some(build_turn_provenance(session_id, cand, derived)),
        tenant_id: Some(tenant_id.to_string()),
        valid_from: cand.valid_from,
        valid_to: cand.valid_to,
    })?;

    if actor.quarantined {
        counts.quarantined += 1;
    }
    if let Some(old_id) = &target_id {
        if !actor.quarantined && matches!(op_str, "SUPERSEDE" | "UPDATE") {
            if op_str == "UPDATE" {
                let _ = node.link_engrams(&actor.id, old_id, EdgeType::Refines, 0.9);
            }
            let cutoff = cand.valid_from.unwrap_or(actor.created_at);
            apply_supersession_fields(node, old_id, &actor.id, cutoff)?;
            bump_count(op_str, counts);
        } else {
            counts.add += 1;
        }
    } else {
        counts.add += 1;
    }

    Ok(ExtractionAction {
        op: op_str.into(),
        engram_id: Some(actor.id),
        superseded_engram_id: target_id,
        kind: cand.kind,
        valid_from: cand.valid_from,
        content_preview: preview(&cand.content),
        reason,
    })
}

pub fn ingest_conversation_with_candidates(
    node: &mut HiveNode,
    tenant_id: &str,
    req: &ConversationIngestRequest,
    slm_candidates: Option<Vec<ExtractedFactCandidate>>,
) -> HiveResult<ConversationIngestResponse> {
    let session_id = if req.session_id.trim().is_empty() {
        format!("conv_{}", now_unix_secs())
    } else {
        req.session_id.trim().to_string()
    };
    let (extractor_used, candidates) = match slm_candidates {
        Some(cands) if !cands.is_empty() => ("ollama".to_string(), cands),
        _ => (
            "deterministic".to_string(),
            extract_deterministic_candidates(&req.turns, &req.tags),
        ),
    };

    let mut counts = ExtractionCounts::default();
    let mut actions = Vec::with_capacity(candidates.len());
    for cand in &candidates {
        let cand_vec = node.embedder.embed(&cand.content);
        let plan = plan_reconciliation(node, tenant_id, cand, &cand_vec);
        let action = commit_candidate(node, tenant_id, &session_id, req, cand, plan, &mut counts)?;
        actions.push(action);
    }

    Ok(ConversationIngestResponse {
        session_id,
        tenant_id: tenant_id.to_string(),
        extractor_used,
        dry_run: req.dry_run,
        actions,
        counts,
    })
}
