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
