use super::*;
use crate::node::IngestRequest;
use crate::types::MemoryKind;

#[test]
fn discovers_cross_cluster_bridge_and_skips_credentials() {
    let mut node = HiveNode::new_in_memory("test-serendipity");
    let a = node
        .ingest(IngestRequest {
            content: "Graph renderer is blocked by slow quadtree collision checks under high latency"
                .into(),
            kind: MemoryKind::Task,
            tier: MemoryTier::Long,
            tags: vec!["ui-graph".into()],
            ..Default::default()
        })
        .unwrap()
        .id;
    let _b = node
        .ingest(IngestRequest {
            content: "Implemented native Blood quadtree Barnes-Hut solver reducing collision latency 10x"
                .into(),
            kind: MemoryKind::Insight,
            tier: MemoryTier::Long,
            tags: vec!["blood-engine".into()],
            ..Default::default()
        })
        .unwrap();
    let secret_tok = format!("{}{}", "ghp_", "1234567890abcdefghij123456");
    let secret_id = node
        .ingest(IngestRequest {
            content: format!("Blocked quadtree secret token {secret_tok}"),
            kind: MemoryKind::Fact,
            tier: MemoryTier::Long,
            tags: vec!["secrets".into()],
            ..Default::default()
        })
        .unwrap()
        .id;

    let bridge = BloodBridge::rust_only("unit-test");
    let resp = discover_serendipity_bridges(
        &mut node,
        &bridge,
        Some("default"),
        &SerendipityDiscoverRequest {
            anchor_ids: vec![a],
            limit: 10,
            min_bridge_distance: 2,
            enqueue_to_inbox: true,
            tenant_id: None,
        },
        None,
        0.35,
    );
    assert!(!resp.bridges.is_empty());
    assert_eq!(resp.bridges[0].mode, "unblock");
    assert!(!resp.enqueued_inbox_ids.is_empty());
    for b in &resp.bridges {
        for ev in &b.evidence {
            assert_ne!(ev.engram_id, secret_id);
        }
    }
}
