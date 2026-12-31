use super::*;
use crate::node::IngestRequest;
use crate::types::{MemoryKind, MemoryTier};

#[test]
fn psi_first_cycle_and_3x_reuse_escalation() {
    let mut node = HiveNode::new_in_memory("test-self-improve");
    let _ = node.ingest(IngestRequest {
        content: "Renderer blocked by slow quadtree collision checks".into(),
        kind: MemoryKind::Task,
        tier: MemoryTier::Long,
        tags: vec!["ui".into()],
        ..Default::default()
    });
    let _ = node.ingest(IngestRequest {
        content: "Implemented native Blood quadtree solver reducing collision latency".into(),
        kind: MemoryKind::Insight,
        tier: MemoryTier::Long,
        tags: vec!["blood".into()],
        ..Default::default()
    });
    let bridge = BloodBridge::rust_only("unit-test");
    let req = SelfImproveCycleRequest {
        observed_tasks: vec!["audit rust".into(), "audit rust".into(), "audit rust".into()],
        ..Default::default()
    };
    let (resp, blocked) = run_self_improve_cycle(&mut node, &bridge, "default", &req).unwrap();
    assert!(!blocked && resp.ok && resp.psi_phases.len() == 4);
    assert_eq!(resp.psi_phases[0].phase, "guided_exploration");
    assert_eq!(resp.psi_phases[3].phase, "quality_gated_adoption");
    assert_eq!(
        resp.rsi_review.reuse_escalations[0].recommendation,
        "recommend_skill_or_script"
    );
    // 3x pattern must emit a reviewable skill_draft into Review Inbox (never auto-installed)
    let draft = node
        .cortex_inbox
        .values()
        .find(|it| it.category == "skill_draft")
        .expect("3x reuse must emit skill_draft into inbox");
    assert_eq!(draft.payload.get("auto_install").and_then(|v| v.as_bool()), Some(false));
}

#[test]
fn undo_archive_list_restore_and_tenant_isolation() {
    let dir = std::env::temp_dir().join(format!("hive_si_restore_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("hive.db");

    let archive_id = {
        let mut node = HiveNode::open_persistent("si-restore", &db).unwrap();
        let item = crate::inbox::enqueue_inbox_item(
            &mut node,
            "default",
            "discovery",
            "k1",
            "Bridge Title",
            "Original snapshot summary",
            0.85,
            Vec::new(),
            serde_json::json!({}),
        )
        .unwrap();
        let undo = UndoArchiveEntry {
            id: "undo_test_001".into(),
            tenant_id: "default".into(),
            cycle_id: "sic_001".into(),
            target_kind: "inbox_item".into(),
            created_at: now_unix_secs(),
            target_key: item.id.clone(),
            prior_snapshot: "Original snapshot summary".into(),
            content_sha256: crate::engram::sha256_hex_str("Original snapshot summary"),
            reason: "pre-refresh snapshot".into(),
            restored_at: None,
        };
        persist_undo_archive(node.store.as_ref().unwrap(), &undo).unwrap();
        node.self_improve.undo_archive.push(undo.clone());

        // Mutate the inbox item, then restore it non-destructively
        node.cortex_inbox.get_mut(&item.id).unwrap().summary = "Mutated summary".into();
        let list = list_self_improve_archive(&node, Some("default"));
        assert_eq!(list.count, 1);

        // Cross-tenant restore must fail with NotFound (404)
        let cross = restore_self_improve_archive(&mut node, Some("other-tenant"), &undo.id, "op");
        assert!(matches!(cross, Err(crate::inbox::InboxError::NotFound(_))));

        let restored = restore_self_improve_archive(&mut node, Some("default"), &undo.id, "op").unwrap();
        assert!(restored.ok);
        assert_eq!(node.cortex_inbox.get(&item.id).unwrap().summary, "Original snapshot summary");
        undo.id
    };

    // Cold restart must retain archive & restored_at timestamp
    let reopened = HiveNode::open_persistent("si-restore", &db).unwrap();
    let list2 = list_self_improve_archive(&reopened, Some("default"));
    assert_eq!(list2.count, 1);
    assert_eq!(list2.archives[0].id, archive_id);
    assert!(list2.archives[0].restored_at.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fails_closed_on_level3_and_go_required_gates() {
    let mut node = HiveNode::new_in_memory("test-si-gate");
    let bridge = BloodBridge::rust_only("unit-test");
    let (r1, b1) = run_self_improve_cycle(
        &mut node,
        &bridge,
        "default",
        &SelfImproveCycleRequest {
            rsi_level: 3,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(b1 && !r1.ok && r1.blocked_reason.is_some());

    for gate in GO_REQUIRED_GATES {
        let (r, b) = run_self_improve_cycle(
            &mut node,
            &bridge,
            "default",
            &SelfImproveCycleRequest {
                action_kind: Some((*gate).into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(b && !r.ok);
    }
    let (r_ok, b_ok) = run_self_improve_cycle(
        &mut node,
        &bridge,
        "default",
        &SelfImproveCycleRequest {
            action_kind: Some("weight_rewrite".into()),
            explicit_go: true,
            cost_cap_usd: Some(5.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!b_ok && r_ok.ok);
}
