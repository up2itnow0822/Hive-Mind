pub mod blocks;
pub mod pack;
pub mod tokenizer;
pub mod types;

pub use blocks::{
    get_core_memory_block, get_core_memory_history, list_core_memory_blocks,
    load_core_memory_from_store, put_core_memory_block, validate_block_name,
};
pub use pack::pack_context;
pub use tokenizer::{count_tokens, truncate_to_token_budget, TOKENIZER_NAME};
pub use types::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blood_bridge::BloodBridge;
    use crate::node::{HiveNode, IngestRequest};
    use crate::types::{MemoryKind, MemoryTier};

    #[test]
    fn core_memory_versioning_conflict_and_secret_guard() {
        let mut node = HiveNode::new_in_memory("ctx-core-mem-test");
        assert!(list_core_memory_blocks(&mut node, "default").blocks.iter().any(|b| b.block == "operating_rules"));

        let v1 = put_core_memory_block(
            &mut node, "default", "operating_rules",
            &CoreMemoryPutRequest {
                block: None, content: "Always run cargo test before commit.".into(),
                max_chars: Some(2000), reason: Some("init rule".into()), expected_version: Some(0),
            }, "operator",
        ).unwrap();
        assert_eq!(v1.version, 1);

        let err = put_core_memory_block(
            &mut node, "default", "operating_rules",
            &CoreMemoryPutRequest {
                block: None, content: "Stale write".into(),
                max_chars: None, reason: None, expected_version: Some(0),
            }, "operator",
        ).unwrap_err();
        assert!(matches!(err, CoreMemoryError::Conflict(_)));

        let sec_err = put_core_memory_block(
            &mut node, "default", "scratchpad",
            &CoreMemoryPutRequest {
                block: None, content: "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234567890".into(),
                max_chars: None, reason: None, expected_version: None,
            }, "operator",
        ).unwrap_err();
        assert!(matches!(sec_err, CoreMemoryError::BadRequest(_)));

        let v2 = put_core_memory_block(
            &mut node, "default", "operating_rules",
            &CoreMemoryPutRequest {
                block: None, content: "Always run cargo test and Anvil security gate before commit.".into(),
                max_chars: None, reason: Some("add anvil gate".into()), expected_version: Some(1),
            }, "operator",
        ).unwrap();
        assert_eq!(v2.version, 2);
        let hist = get_core_memory_history(&node, "default", "operating_rules").unwrap();
        assert_eq!((hist.history.len(), hist.history[0].version), (1, 1));
    }

    #[test]
    fn context_pack_enforces_exact_bpe_token_budget() {
        let mut node = HiveNode::new_in_memory("ctx-pack-test");
        put_core_memory_block(
            &mut node, "default", "operating_rules",
            &CoreMemoryPutRequest {
                block: None, content: "Always run cargo test and Anvil gate before commit.".into(),
                max_chars: None, reason: None, expected_version: Some(0),
            }, "operator",
        ).unwrap();
        for i in 0..8 {
            node.ingest(IngestRequest {
                content: format!(
                    "Deployment checklist item {i}: verify WAL backup integrity, TLS certs, and zero-downtime migration rollout step {i}."
                ),
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Long,
                ..Default::default()
            }).unwrap();
        }
        let bridge = BloodBridge::discover(None).with_ffi_enabled(false);
        let packed = pack_context(
            &node, &bridge, "default",
            &ContextPackRequest {
                query_text: "deployment checklist WAL backup".into(),
                session_id: Some("s1".into()),
                token_budget: 140,
                include_core_blocks: Some(vec!["operating_rules".into()]),
                include_preflight: true,
                include_recent_turns: None,
                as_of: None,
                top_k: Some(8),
            },
            Some("<hive-preflight>Use existing CI runner</hive-preflight>"),
        );
        assert!(packed.tokens_used <= 140);
        assert_eq!(packed.tokenizer, TOKENIZER_NAME);
        assert!(packed.compiled_prompt.contains("<hive-preflight>"));
        assert!(packed.compiled_prompt.contains("<core-memory>"));
        assert!(!packed.included_engram_ids.is_empty() && !packed.omitted_engram_ids.is_empty());
    }
}
