pub mod deterministic;
pub mod reconcile;
pub mod types;

pub use deterministic::{
    extract_deterministic_candidates, parse_iso_date_to_unix, parse_slm_json_candidates,
};
pub use reconcile::ingest_conversation_with_candidates;
pub use types::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blood_bridge::BloodBridge;
    use crate::node::HiveNode;
    use crate::turbo_index::{execute_turbo_recall, TurboRecallRequest};
    use crate::types::PrivacyTier;

    fn mk_conv_req(session: &str, turns: Vec<ConversationTurn>) -> ConversationIngestRequest {
        ConversationIngestRequest {
            session_id: session.into(),
            tenant_id: Some("default".into()),
            turns,
            extractor: "deterministic".into(),
            use_slm: false,
            stage_to_inbox: false,
            privacy_tier: PrivacyTier::LocalOnly,
            tags: vec!["database".into()],
            dry_run: false,
        }
    }

    #[test]
    fn conversation_extraction_supersedes_and_supports_as_of_time_travel() {
        let mut node = HiveNode::new_in_memory("conv-bitemporal");
        let req1 = mk_conv_req("s1", vec![ConversationTurn {
            role: "user".into(),
            content: "Our primary production database is MySQL 8.0 since 2025-01-15.".into(),
            timestamp: Some(1_736_899_200),
        }]);
        assert_eq!(ingest_conversation_with_candidates(&mut node, "default", &req1, None).unwrap().counts.add, 1);

        let req2 = mk_conv_req("s2", vec![
            ConversationTurn {
                role: "user".into(),
                content: "We migrated our primary production database from MySQL 8.0 to PostgreSQL 16 on 2026-12-01.".into(),
                timestamp: Some(1_796_083_200),
            },
            ConversationTurn {
                role: "assistant".into(),
                content: "Noted — updating architecture docs.".into(),
                timestamp: Some(1_796_083_205),
            },
        ]);
        let r2 = ingest_conversation_with_candidates(&mut node, "default", &req2, None).unwrap();
        assert_eq!((r2.counts.supersede, r2.actions.len()), (1, 1));
        assert_eq!(ingest_conversation_with_candidates(&mut node, "default", &req2, None).unwrap().counts.noop, 1);

        let bridge = BloodBridge::discover(None).with_ffi_enabled(false);
        let hist = execute_turbo_recall(&node, &bridge, Some("default"), &TurboRecallRequest {
            query_text: "What is our primary production database?".into(),
            top_k: 3, as_of: Some(1_760_000_000), ..Default::default()
        });
        assert!(hist.hits[0].content.contains("MySQL 8.0"));

        let curr = execute_turbo_recall(&node, &bridge, Some("default"), &TurboRecallRequest {
            query_text: "What is our primary production database?".into(),
            top_k: 3, as_of: None, ..Default::default()
        });
        assert!(curr.hits[0].content.contains("PostgreSQL 16"));
    }
}
