use std::collections::HashSet;

use crate::blood_bridge::BloodBridge;
use crate::credential_guard::redact_for_serving;
use crate::node::HiveNode;
use crate::turbo_index::{execute_turbo_recall, TurboRecallRequest};
use crate::types::now_unix_secs;

use super::tokenizer::{count_tokens, truncate_to_token_budget, TOKENIZER_NAME};
use super::types::{
    ContextPackRequest, ContextPackResponse, ContextPackSections, CoreMemoryBlock,
};

fn collect_selected_blocks(
    node: &HiveNode,
    tenant_id: &str,
    include: Option<&[String]>,
) -> Vec<CoreMemoryBlock> {
    let mut out: Vec<CoreMemoryBlock> = match include {
        Some(names) => names
            .iter()
            .filter_map(|n| {
                let k = (tenant_id.to_string(), n.trim().to_ascii_lowercase());
                node.core_memory.get(&k).cloned()
            })
            .filter(|b| !b.content.trim().is_empty())
            .collect(),
        None => {
            let mut all: Vec<CoreMemoryBlock> = node
                .core_memory
                .values()
                .filter(|b| b.tenant_id == tenant_id && !b.content.trim().is_empty())
                .cloned()
                .collect();
            all.sort_by(|a, b| a.block.cmp(&b.block));
            all
        }
    };
    out.dedup_by(|a, b| a.block == b.block);
    out
}

fn collect_one_hop_context(
    node: &HiveNode,
    tenant_id: &str,
    seed_ids: &[String],
    seen: &mut HashSet<String>,
    as_of: Option<i64>,
) -> Vec<(String, String)> {
    let now = now_unix_secs();
    let mut neighbors = Vec::new();
    for sid in seed_ids.iter().take(4) {
        let Some(actor) = node.engrams.get(sid) else {
            continue;
        };
        for ed in actor.edges.iter().take(3) {
            if !ed.is_valid_at(as_of, now) || seen.contains(&ed.target_id) {
                continue;
            }
            if let Some(dst) = node.engrams.get(&ed.target_id) {
                if dst.tenant_id == tenant_id && dst.is_valid_at(as_of, now) {
                    seen.insert(dst.id.clone());
                    neighbors.push((
                        dst.id.clone(),
                        format!(
                            "- [1-hop {}] {}",
                            dst.kind.as_str(),
                            redact_for_serving(&dst.content)
                        ),
                    ));
                }
            }
        }
    }
    neighbors
}

fn pack_core_memory_section(
    node: &HiveNode,
    tenant_id: &str,
    include: Option<&[String]>,
    remaining: usize,
) -> Option<(String, usize)> {
    let blocks = collect_selected_blocks(node, tenant_id, include);
    if blocks.is_empty() || remaining <= 12 {
        return None;
    }
    let mut core_lines = Vec::new();
    let tag_overhead = count_tokens("<core-memory>\n\n</core-memory>");
    let mut core_rem = remaining.saturating_sub(tag_overhead);
    for blk in blocks {
        let line = format!("[{} v{}] {}", blk.block, blk.version, blk.content.trim());
        let fit = truncate_to_token_budget(&line, core_rem);
        let t = count_tokens(&fit);
        if t == 0 || t > core_rem {
            break;
        }
        core_rem = core_rem.saturating_sub(t + 1);
        core_lines.push(fit);
    }
    if core_lines.is_empty() {
        return None;
    }
    let sec = format!("<core-memory>\n{}\n</core-memory>", core_lines.join("\n"));
    let sec_tok = count_tokens(&sec);
    (sec_tok <= remaining).then_some((sec, sec_tok))
}

fn pack_recalled_section(
    node: &HiveNode,
    bridge: &BloodBridge,
    tenant_id: &str,
    req: &ContextPackRequest,
    remaining: usize,
) -> (Option<(String, usize)>, Vec<String>, Vec<String>) {
    let recall_resp = execute_turbo_recall(
        node,
        bridge,
        Some(tenant_id),
        &TurboRecallRequest {
            query_text: req.query_text.clone(),
            top_k: req.top_k.unwrap_or(12).clamp(1, 50),
            as_of: req.as_of,
            prefer_blood: true,
            ..Default::default()
        },
    );

    let mut seen = HashSet::new();
    let mut candidate_lines: Vec<(String, String)> = Vec::new();
    for hit in &recall_resp.hits {
        if seen.insert(hit.engram_id.clone()) {
            candidate_lines.push((
                hit.engram_id.clone(),
                format!(
                    "- [{} {} score={:.2}] {}",
                    hit.tier,
                    hit.kind,
                    hit.score,
                    redact_for_serving(&hit.content)
                ),
            ));
        }
    }
    let primary_ids: Vec<String> = recall_resp.hits.iter().map(|h| h.engram_id.clone()).collect();
    candidate_lines.extend(collect_one_hop_context(
        node,
        tenant_id,
        &primary_ids,
        &mut seen,
        req.as_of,
    ));

    let mut included_ids = Vec::new();
    let mut omitted_ids = Vec::new();
    let rec_overhead = count_tokens("<recalled-memories>\n\n</recalled-memories>");
    let mut rec_lines = Vec::new();
    let mut rec_rem = remaining.saturating_sub(rec_overhead);

    for (eid, line) in candidate_lines {
        if rec_rem < 8 {
            omitted_ids.push(eid);
            continue;
        }
        let fit = truncate_to_token_budget(&line, rec_rem);
        let t = count_tokens(&fit);
        if t == 0 || t > rec_rem {
            omitted_ids.push(eid);
            continue;
        }
        rec_rem = rec_rem.saturating_sub(t + 1);
        rec_lines.push(fit);
        included_ids.push(eid);
    }

    let section = if rec_lines.is_empty() {
        None
    } else {
        let sec = format!(
            "<recalled-memories>\n{}\n</recalled-memories>",
            rec_lines.join("\n")
        );
        let sec_tok = count_tokens(&sec);
        (sec_tok <= remaining).then_some((sec, sec_tok))
    };
    (section, included_ids, omitted_ids)
}

/// Packs Preflight push block + Core Memory blocks + deduplicated Turbo/Blood Recall hits
/// and 1-hop graph context strictly within `req.token_budget` using exact `cl100k_base` BPE tokens.
pub fn pack_context(
    node: &HiveNode,
    bridge: &BloodBridge,
    tenant_id: &str,
    req: &ContextPackRequest,
    preflight_block: Option<&str>,
) -> ContextPackResponse {
    let budget = req.token_budget.clamp(64, 128_000);
    let wrapper_overhead = count_tokens("<hive-context>\n\n</hive-context>");
    let mut remaining = budget.saturating_sub(wrapper_overhead);
    let mut sections = ContextPackSections::default();
    let mut parts: Vec<String> = Vec::new();

    if req.include_preflight {
        if let Some(pf) = preflight_block.filter(|s| !s.trim().is_empty()) {
            let trimmed = truncate_to_token_budget(pf.trim(), remaining);
            let tok = count_tokens(&trimmed);
            if tok > 0 && tok <= remaining {
                remaining = remaining.saturating_sub(tok);
                sections.preflight_tokens = tok;
                parts.push(trimmed);
            }
        }
    }

    if let Some((sec, sec_tok)) =
        pack_core_memory_section(node, tenant_id, req.include_core_blocks.as_deref(), remaining)
    {
        remaining = remaining.saturating_sub(sec_tok);
        sections.core_memory_tokens = sec_tok;
        parts.push(sec);
    }

    let (rec_section, included_ids, omitted_ids) =
        pack_recalled_section(node, bridge, tenant_id, req, remaining);
    if let Some((sec, sec_tok)) = rec_section {
        sections.recalled_tokens = sec_tok;
        parts.push(sec);
    }

    let mut compiled = format!("<hive-context>\n{}\n</hive-context>", parts.join("\n"));
    let mut tokens_used = count_tokens(&compiled);
    if tokens_used > budget {
        compiled = truncate_to_token_budget(&compiled, budget);
        tokens_used = count_tokens(&compiled);
    }

    ContextPackResponse {
        tenant_id: tenant_id.to_string(),
        token_budget: budget,
        tokens_used,
        tokenizer: TOKENIZER_NAME.to_string(),
        sections,
        included_engram_ids: included_ids,
        omitted_engram_ids: omitted_ids,
        compiled_prompt: compiled,
    }
}
