use rusqlite::params;

use crate::engram::sha256_hex_str;
use crate::inbox::{enqueue_inbox_item, InboxError};
use crate::node::HiveNode;
use crate::store::HiveStore;
use crate::types::{now_unix_secs, HiveResult, MemoryMutationAudit};

use super::types::{
    ReuseCandidate, SelfImproveArchiveResponse, SelfImproveRestoreResponse, UndoArchiveEntry,
    UndoArchiveItem,
};

const INSERT_UNDO_ARCHIVE_SQL: &str =
    "INSERT OR REPLACE INTO self_improve_undo_archives
     (tenant_id, id, cycle_id, target_kind, target_key, previous_payload_json, content_sha256, reason, created_at, restored_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";

fn effective_archive_hash(entry: &UndoArchiveEntry) -> String {
    if entry.content_sha256.is_empty() {
        sha256_hex_str(&entry.prior_snapshot)
    } else {
        entry.content_sha256.clone()
    }
}

pub fn persist_undo_archive(store: &HiveStore, entry: &UndoArchiveEntry) -> HiveResult<()> {
    let payload_json = serde_json::to_string(entry)?;
    let hash = effective_archive_hash(entry);
    store.with_conn(|conn| {
        let mut stmt = conn.prepare_cached(INSERT_UNDO_ARCHIVE_SQL)?;
        stmt.execute(params![
            &entry.tenant_id,
            &entry.id,
            &entry.cycle_id,
            &entry.target_kind,
            &entry.target_key,
            &payload_json,
            &hash,
            &entry.reason,
            entry.created_at,
            entry.restored_at
        ])?;
        Ok(())
    })?;
    let _ = store.insert_self_improve_undo(entry);
    Ok(())
}

fn decode_undo_row(raw: &str, restored_at: Option<i64>) -> Option<UndoArchiveEntry> {
    let mut entry: UndoArchiveEntry = serde_json::from_str(raw).ok()?;
    if restored_at.is_some() {
        entry.restored_at = restored_at;
    }
    entry.content_sha256 = effective_archive_hash(&entry);
    Some(entry)
}

pub fn load_undo_archives_from_store(store: &HiveStore) -> HiveResult<Vec<UndoArchiveEntry>> {
    let mut entries = store.with_conn(|conn| {
        let mut stmt = conn.prepare(
            "SELECT previous_payload_json, restored_at FROM self_improve_undo_archives ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (raw, restored_at) = row?;
            if let Some(entry) = decode_undo_row(&raw, restored_at) {
                out.push(entry);
            }
        }
        Ok(out)
    })?;

    if entries.is_empty() {
        entries = store.load_self_improve_undo()?;
    }
    Ok(entries)
}

pub fn list_self_improve_archive(
    node: &HiveNode,
    tenant_scope: Option<&str>,
) -> SelfImproveArchiveResponse {
    let mut archives: Vec<UndoArchiveItem> = node
        .self_improve
        .undo_archive
        .iter()
        .filter(|u| tenant_scope.is_none_or(|tid| u.tenant_id == tid))
        .map(|u| UndoArchiveItem {
            id: u.id.clone(),
            cycle_id: u.cycle_id.clone(),
            target_kind: u.target_kind.clone(),
            target_key: u.target_key.clone(),
            content_sha256: if u.content_sha256.is_empty() {
                sha256_hex_str(&u.prior_snapshot)
            } else {
                u.content_sha256.clone()
            },
            reason: u.reason.clone(),
            created_at: u.created_at,
            restored_at: u.restored_at,
        })
        .collect();
    archives.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.id.cmp(&b.id)));
    SelfImproveArchiveResponse {
        tenant_id: tenant_scope.unwrap_or("default").to_string(),
        count: archives.len(),
        archives,
    }
}

pub fn restore_self_improve_archive(
    node: &mut HiveNode,
    tenant_scope: Option<&str>,
    archive_id: &str,
    actor: &str,
) -> Result<SelfImproveRestoreResponse, InboxError> {
    let idx = node
        .self_improve
        .undo_archive
        .iter()
        .position(|u| {
            u.id == archive_id && tenant_scope.is_none_or(|tid| u.tenant_id == tid)
        })
        .ok_or_else(|| {
            InboxError::NotFound(format!("undo archive '{archive_id}' not found"))
        })?;

    let now = now_unix_secs();
    let entry = node.self_improve.undo_archive[idx].clone();

    if entry.target_kind == "engram" {
        if let Some(eng) = node.engrams.get_mut(&entry.target_key) {
            if eng.tenant_id == entry.tenant_id {
                eng.content = entry.prior_snapshot.clone();
                eng.deleted_at = None;
                eng.is_active = true;
                eng.last_activated_at = now;
                let snap = eng.clone();
                node.turbo_index.upsert(
                    &snap.id,
                    &snap.tenant_id,
                    &snap.content,
                    &snap.tags,
                    &snap.embedding,
                );
                if let Some(store) = &node.store {
                    let _ = store.upsert_engram(&snap);
                }
            }
        }
    } else if let Some(item) = node.cortex_inbox.get_mut(&entry.target_key) {
        if item.tenant_id == entry.tenant_id {
            item.summary = entry.prior_snapshot.clone();
            item.status = "pending".to_string();
            item.updated_at = now;
            let snap = item.clone();
            if let Some(store) = &node.store {
                let _ = store.upsert_cortex_inbox_item(&snap);
            }
        }
    }

    node.self_improve.undo_archive[idx].restored_at = Some(now);
    let updated_entry = node.self_improve.undo_archive[idx].clone();
    if let Some(store) = &node.store {
        persist_undo_archive(store, &updated_entry)
            .map_err(|e| InboxError::Internal(e.to_string()))?;
    }

    let audit = MemoryMutationAudit {
        id: format!("mut_{}", uuid::Uuid::new_v4().simple()),
        timestamp: now,
        engram_id: updated_entry.target_key.clone(),
        action: "self_improve_undo_restore".to_string(),
        actor: actor.to_string(),
        reason: format!("Restored undo archive {}", updated_entry.id),
        before_summary: None,
        after_summary: Some(format!(
            "archive_id={} target_kind={} restored_at={}",
            updated_entry.id, updated_entry.target_kind, now
        )),
    };
    if let Some(store) = &node.store {
        let _ = store.append_mutation_audit(&audit);
    }
    node.mutation_audit.push(audit);

    Ok(SelfImproveRestoreResponse {
        ok: true,
        id: updated_entry.id,
        target_kind: updated_entry.target_kind,
        target_key: updated_entry.target_key,
        restored_at: now,
    })
}

/// Emits a non-auto-installed reviewable procedural skill draft into Review Inbox
/// whenever a recurring pattern reaches `>= 3` (`3x` reuse escalation threshold).
pub fn emit_reuse_skill_drafts(
    node: &mut HiveNode,
    tenant_id: &str,
    cycle_id: &str,
    reuse_escalations: &[ReuseCandidate],
) -> usize {
    let mut emitted = 0usize;
    for cand in reuse_escalations.iter().filter(|r| r.count >= 3) {
        let title = format!("Skill Draft: {}", cand.key.replace('_', " "));
        let already_exists = node.cortex_inbox.values().any(|it| {
            it.tenant_id == tenant_id
                && it.category == "skill_draft"
                && it.title == title
        });
        if already_exists {
            continue;
        }
        let key_mat = format!("skill_draft:{tenant_id}:{}", cand.key);
        let summary = format!(
            "[draft_only; auto_install=false] Pattern '{}' reached {}x reuse (stage={}). Review & approve before promoting to a reusable skill.",
            cand.key, cand.count, cand.stage
        );
        let payload = serde_json::json!({
            "origin": "psi_3x_reuse_distillation",
            "cycle_id": cycle_id,
            "task_key": cand.key,
            "count": cand.count,
            "stage": cand.stage,
            "recommendation": cand.recommendation,
            "auto_install": false,
            "draft_markdown": format!(
                "# Draft Skill: {}\n\n- Observed {} times\n- Stage: {}\n- Owner review required before activation.\n",
                cand.key, cand.count, cand.stage
            )
        });
        if enqueue_inbox_item(
            node,
            tenant_id,
            "skill_draft",
            &key_mat,
            &title,
            &summary,
            0.88,
            Vec::new(),
            payload,
        )
        .is_ok()
        {
            emitted += 1;
        }
    }
    emitted
}
