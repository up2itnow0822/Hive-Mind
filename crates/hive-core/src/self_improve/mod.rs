pub mod archive;
pub mod types;

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use crate::blood_bridge::BloodBridge;
use crate::credential_guard::redact_for_serving;
use crate::inbox::enqueue_inbox_item;
use crate::node::HiveNode;
use crate::serendipity::{discover_serendipity_bridges, SerendipityDiscoverRequest};
use crate::types::{now_unix_secs, HiveResult};

pub use archive::{
    emit_reuse_skill_drafts, list_self_improve_archive, load_undo_archives_from_store,
    persist_undo_archive, restore_self_improve_archive,
};
pub use types::*;

/// Normalizes a task fingerprint for deterministic 3x reuse escalation tracking.
pub fn normalize_task_key(raw: &str) -> String {
    let parts: Vec<String> = raw
        .to_ascii_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| s.len() >= 2)
        .take(6)
        .map(str::to_string)
        .collect();
    parts.join("_")
}

/// Evaluates fail-closed governance gates for RSI level >= 3 and sensitive actions.
pub fn evaluate_governance_gate(req: &SelfImproveCycleRequest) -> Option<String> {
    let has_valid_go = req.explicit_go
        && req
            .cost_cap_usd
            .is_some_and(|cap| cap.is_finite() && cap > 0.0);

    if req.rsi_level > RSI_MAX_AUTONOMOUS_LEVEL && !has_valid_go {
        return Some(format!(
            "blocked fail-closed: rsi_level={} exceeds autonomous L1-L2 cap (requires explicit_go=true and finite cost_cap_usd > 0)",
            req.rsi_level
        ));
    }
    if !req.sandbox && !has_valid_go {
        return Some(
            "blocked fail-closed: non-sandbox live_production execution requires explicit_go=true and finite cost_cap_usd > 0"
                .into(),
        );
    }
    if let Some(raw_kind) = req.action_kind.as_deref() {
        let kind = raw_kind.trim().to_ascii_lowercase();
        if GO_REQUIRED_GATES.contains(&kind.as_str()) && !has_valid_go {
            return Some(format!(
                "blocked fail-closed: action_kind='{kind}' requires explicit_go=true and finite cost_cap_usd > 0"
            ));
        }
    }
    None
}

fn classify_reuse_stage(count: u64, cluster_skill_count: usize) -> (&'static str, &'static str) {
    if count >= 9 && cluster_skill_count >= 3 {
        ("harness", "recommend_harness")
    } else if count >= 3 && cluster_skill_count >= 3 {
        ("plugin", "recommend_plugin")
    } else if count >= 3 {
        ("skill_or_script", "recommend_skill_or_script")
    } else {
        ("observing", "keep_observing")
    }
}

pub fn build_reuse_candidates(reuse_counts: &HashMap<String, u64>) -> Vec<ReuseCandidate> {
    let mut prefix_skills: HashMap<String, usize> = HashMap::new();
    for (key, &cnt) in reuse_counts {
        if cnt >= 3 {
            let cluster = key.split('_').next().unwrap_or(key).to_string();
            *prefix_skills.entry(cluster).or_insert(0) += 1;
        }
    }

    let mut out: Vec<ReuseCandidate> = reuse_counts
        .iter()
        .map(|(k, &cnt)| {
            let cluster = k.split('_').next().unwrap_or(k);
            let cluster_cnt = prefix_skills.get(cluster).copied().unwrap_or(0);
            let (stage, rec) = classify_reuse_stage(cnt, cluster_cnt);
            ReuseCandidate {
                key: k.clone(),
                count: cnt,
                stage: stage.to_string(),
                recommendation: rec.to_string(),
            }
        })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    out
}

pub fn get_self_improve_status(
    node: &HiveNode,
    tenant_scope: Option<&str>,
) -> SelfImproveStatusResponse {
    let scoped_cycles: Vec<&SelfImproveCycleRecord> = node
        .self_improve
        .cycles
        .iter()
        .filter(|c| tenant_scope.is_none_or(|tid| c.tenant_id == tid))
        .collect();

    let pending_proposals = node
        .cortex_inbox
        .values()
        .filter(|it| tenant_scope.is_none_or(|tid| it.tenant_id == tid))
        .filter(|it| it.status == "pending")
        .count();

    let undo_archive_count = node
        .self_improve
        .undo_archive
        .iter()
        .filter(|u| tenant_scope.is_none_or(|tid| u.tenant_id == tid))
        .count();

    SelfImproveStatusResponse {
        ok: true,
        mode: SELF_IMPROVE_MODE.to_string(),
        psi_enabled: true,
        rsi_max_level: RSI_MAX_AUTONOMOUS_LEVEL,
        go_required_gates: GO_REQUIRED_GATES.iter().map(|s| (*s).to_string()).collect(),
        cycles_total: scoped_cycles.len(),
        pending_proposals,
        reuse_candidates: build_reuse_candidates(&node.self_improve.reuse_counts),
        last_cycle: scoped_cycles.last().copied().cloned(),
        undo_archive_count,
    }
}

fn deterministic_cycle_id(tenant_id: &str, ts: i64, seq: usize) -> String {
    let mut h = Sha256::new();
    h.update(tenant_id.as_bytes());
    h.update(ts.to_le_bytes());
    h.update((seq as u64).to_le_bytes());
    format!("sic_{}", &hex::encode(h.finalize())[..14])
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn archive_existing_pending_inbox(
    node: &mut HiveNode,
    tenant_id: &str,
    cycle_id: &str,
    title: &str,
    now: i64,
) -> usize {
    let prev = node
        .cortex_inbox
        .values()
        .find(|it| it.tenant_id == tenant_id && it.title == title && it.status == "pending")
        .map(|it| (it.id.clone(), it.summary.clone()));
    let Some((prev_id, prev_summary)) = prev else {
        return 0;
    };
    let redacted = redact_for_serving(&prev_summary);
    let undo = UndoArchiveEntry {
        id: format!("undo_{}", &sha256_hex(&format!("{cycle_id}:{prev_id}"))[..12]),
        tenant_id: tenant_id.to_string(),
        cycle_id: cycle_id.to_string(),
        target_kind: "inbox_item".to_string(),
        created_at: now,
        target_key: prev_id,
        content_sha256: sha256_hex(&redacted),
        prior_snapshot: redacted,
        reason: "non-destructive undo snapshot before PSI proposal refresh".into(),
        restored_at: None,
    };
    if let Some(store) = &node.store {
        let _ = persist_undo_archive(store, &undo);
    }
    node.self_improve.undo_archive.push(undo);
    1
}

fn run_psi_pipeline(
    node: &mut HiveNode,
    bridge: &BloodBridge,
    tenant_id: &str,
    cycle_id: &str,
    now: i64,
) -> (Vec<PsiPhaseReport>, usize, usize, f64) {
    let telem = node.controller.summary();
    let active_in_tenant = node
        .engrams
        .values()
        .filter(|e| e.tenant_id == tenant_id && e.is_active && e.deleted_at.is_none())
        .count();
    let phase1 = PsiPhaseReport {
        phase: "guided_exploration".into(),
        status: "completed".into(),
        candidates_found: active_in_tenant.min(24),
        quality_score: if telem.p95_latency_ms <= 50.0 { 0.90 } else { 0.72 },
        archived_count: 0,
        summary: format!(
            "Inspected {active_in_tenant} active engrams (p95={:.2}ms, strategy={:?})",
            telem.p95_latency_ms, telem.current_profile.index_strategy
        ),
    };

    let ser = discover_serendipity_bridges(
        node,
        bridge,
        Some(tenant_id),
        &SerendipityDiscoverRequest {
            anchor_ids: Vec::new(),
            limit: 6,
            min_bridge_distance: 2,
            enqueue_to_inbox: false,
            tenant_id: Some(tenant_id.to_string()),
        },
        None,
        0.40,
    );
    let bridge_count = ser.bridges.len();
    let avg_bridge = if bridge_count > 0 {
        ser.bridges.iter().map(|b| b.score).sum::<f64>() / (bridge_count as f64)
    } else {
        0.65
    };
    let phase2 = PsiPhaseReport {
        phase: "out_of_basin_utility".into(),
        status: "completed".into(),
        candidates_found: bridge_count,
        quality_score: avg_bridge.clamp(0.0, 1.0),
        archived_count: 0,
        summary: format!("Discovered {bridge_count} cross-cluster bridges via {}", ser.engine),
    };

    let top_reuse = build_reuse_candidates(&node.self_improve.reuse_counts)
        .into_iter()
        .filter(|r| r.count >= 3)
        .count();
    let synth_count = bridge_count.min(3) + top_reuse.min(3);
    let phase3 = PsiPhaseReport {
        phase: "compositional_synthesis".into(),
        status: "completed".into(),
        candidates_found: synth_count,
        quality_score: if synth_count > 0 { 0.84 } else { 0.75 },
        archived_count: 0,
        summary: format!("Synthesized {synth_count} draft sandbox candidates"),
    };

    let mut queued = 0usize;
    let mut archived = 0usize;
    for brg in ser.bridges.iter().take(2).filter(|b| b.score >= 0.50) {
        archived += archive_existing_pending_inbox(node, tenant_id, cycle_id, &brg.title, now);
        let eids: Vec<String> = brg.evidence.iter().map(|e| e.engram_id.clone()).collect();
        let key_mat = format!("psi:{cycle_id}:{}", brg.id);
        let payload = serde_json::json!({
            "origin": "psi_quality_gated_adoption",
            "adoption_mode": "sandbox_draft_only",
            "bridge_id": brg.id,
        });
        if enqueue_inbox_item(
            node,
            tenant_id,
            "discovery",
            &key_mat,
            &brg.title,
            &format!("[sandbox/draft_pr] {}", brg.why_now),
            brg.score,
            eids,
            payload,
        )
        .is_ok()
        {
            queued += 1;
        }
    }

    let overall_q =
        ((phase1.quality_score + phase2.quality_score + phase3.quality_score) / 3.0).clamp(0.0, 1.0);
    let phase4 = PsiPhaseReport {
        phase: "quality_gated_adoption".into(),
        status: "sandbox_queued".into(),
        candidates_found: queued,
        quality_score: overall_q,
        archived_count: archived,
        summary: format!("Queued {queued} sandbox proposals ({archived} undo snapshots saved)"),
    };
    (vec![phase1, phase2, phase3, phase4], queued, archived, overall_q)
}

fn record_observed_tasks(node: &mut HiveNode, tenant_id: &str, tasks: &[String], now: i64) {
    for raw_task in tasks {
        let key = normalize_task_key(raw_task);
        if key.is_empty() {
            continue;
        }
        let cnt = node.self_improve.reuse_counts.entry(key.clone()).or_insert(0);
        *cnt = cnt.saturating_add(1);
        let new_val = *cnt;
        if let Some(store) = &node.store {
            let _ = store.upsert_reuse_tracker(tenant_id, &key, new_val, now);
        }
    }
}

/// Runs a governed PSI-first + L1-L2 RSI cycle. Returns `(response, blocked)`.
pub fn run_self_improve_cycle(
    node: &mut HiveNode,
    bridge: &BloodBridge,
    tenant_id: &str,
    req: &SelfImproveCycleRequest,
) -> HiveResult<(SelfImproveCycleResponse, bool)> {
    let now = now_unix_secs();
    let cycle_id = deterministic_cycle_id(tenant_id, now, node.self_improve.cycles.len());
    record_observed_tasks(node, tenant_id, &req.observed_tasks, now);

    if let Some(reason) = evaluate_governance_gate(req) {
        let rec = build_cycle_record(cycle_id, tenant_id, now, req, Some(reason.clone()), 0.0, 0, 0);
        persist_cycle(node, &rec);
        return Ok((
            SelfImproveCycleResponse {
                ok: false,
                cycle: rec,
                psi_phases: Vec::new(),
                rsi_review: RsiReviewReport {
                    level: req.rsi_level,
                    status: "blocked".into(),
                    findings: vec![reason.clone()],
                    reuse_escalations: Vec::new(),
                },
                blocked_reason: Some(reason),
            },
            true,
        ));
    }

    let (psi_phases, queued, archived, psi_quality) = if req.run_psi {
        run_psi_pipeline(node, bridge, tenant_id, &cycle_id, now)
    } else {
        (Vec::new(), 0, 0, 0.80)
    };

    let reuse_escalations: Vec<ReuseCandidate> =
        build_reuse_candidates(&node.self_improve.reuse_counts)
            .into_iter()
            .filter(|r| r.count >= 3)
            .collect();
    let skill_drafts = emit_reuse_skill_drafts(node, tenant_id, &cycle_id, &reuse_escalations);
    let total_queued = queued + skill_drafts;

    let rsi_review = build_rsi_review(req, psi_quality, total_queued, reuse_escalations);
    let rec = build_cycle_record(cycle_id, tenant_id, now, req, None, psi_quality, total_queued, archived);
    persist_cycle(node, &rec);

    Ok((
        SelfImproveCycleResponse {
            ok: true,
            cycle: rec,
            psi_phases,
            rsi_review,
            blocked_reason: None,
        },
        false,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_cycle_record(
    id: String,
    tenant_id: &str,
    timestamp: i64,
    req: &SelfImproveCycleRequest,
    blocked_reason: Option<String>,
    quality_score: f64,
    proposals_queued: usize,
    undo_archived: usize,
) -> SelfImproveCycleRecord {
    SelfImproveCycleRecord {
        id,
        tenant_id: tenant_id.to_string(),
        timestamp,
        mode: SELF_IMPROVE_MODE.to_string(),
        sandbox: req.sandbox,
        run_psi: req.run_psi,
        run_rsi: req.run_rsi,
        rsi_level: req.rsi_level,
        action_kind: req.action_kind.clone(),
        blocked_reason,
        quality_score,
        proposals_queued,
        undo_archived,
        note: req.note.as_deref().map(redact_for_serving),
    }
}

fn build_rsi_review(
    req: &SelfImproveCycleRequest,
    psi_quality: f64,
    queued: usize,
    reuse_escalations: Vec<ReuseCandidate>,
) -> RsiReviewReport {
    if !req.run_rsi {
        return RsiReviewReport {
            level: req.rsi_level,
            status: "skipped".into(),
            findings: Vec::new(),
            reuse_escalations,
        };
    }
    let mut findings = vec![format!(
        "RSI L{} sandbox evaluation completed (quality={:.3}, proposals_queued={})",
        req.rsi_level, psi_quality, queued
    )];
    if !reuse_escalations.is_empty() {
        findings.push(format!(
            "{} recurring task(s) reached >=3x reuse escalation threshold",
            reuse_escalations.len()
        ));
    }
    RsiReviewReport {
        level: req.rsi_level,
        status: "sandbox_evaluated".into(),
        findings,
        reuse_escalations,
    }
}

fn persist_cycle(node: &mut HiveNode, rec: &SelfImproveCycleRecord) {
    if let Some(store) = &node.store {
        let _ = store.insert_self_improve_cycle(rec);
    }
    node.self_improve.cycles.push(rec.clone());
}

#[cfg(test)]
mod tests;
