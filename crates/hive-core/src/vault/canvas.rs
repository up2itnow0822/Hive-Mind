use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::Utc;
use sha2::{Digest, Sha256};

use crate::credential_guard::redact_for_serving;
use crate::engram::EngramActor;
use crate::graph_layout::assign_clusters;
use crate::node::{HiveNode, IngestRequest};
use crate::types::{
    EdgeType, HiveError, HiveResult, MemoryKind, MemoryTier, PrivacyTier, ProvenanceInput,
    SourceType,
};

use super::markdown::engram_vault_rel_path;
use super::types::*;

pub fn deterministic_canvas_hex_id(tenant_id: &str, entity: &str) -> String {
    let mut h = Sha256::new();
    h.update(tenant_id.as_bytes());
    h.update(b":canvas:");
    h.update(entity.as_bytes());
    hex::encode(h.finalize())[..16].to_string()
}

fn canvas_color_for_tier(tier: MemoryTier) -> &'static str {
    match tier {
        MemoryTier::Perm => "4",
        MemoryTier::Long => "5",
        MemoryTier::Medium => "6",
        MemoryTier::Short => "3",
        MemoryTier::Temp => "2",
        MemoryTier::Archived => "1",
    }
}

fn capitalize_tier(t: MemoryTier) -> &'static str {
    match t {
        MemoryTier::Perm => "Perm",
        MemoryTier::Long => "Long",
        MemoryTier::Medium => "Medium",
        MemoryTier::Short => "Short",
        MemoryTier::Temp => "Temp",
        MemoryTier::Archived => "Archived",
    }
}

pub fn export_json_canvas(
    node: &HiveNode,
    tenant_scope: Option<&str>,
    query: &VaultCanvasQuery,
) -> VaultCanvasExportEnvelope {
    let tenant_label = tenant_scope.unwrap_or("default").to_string();
    let limit = query.limit.unwrap_or(500).clamp(1, 2000);
    let include_edges = query.include_edges.unwrap_or(true);
    let group_by = query.group_by.as_deref().unwrap_or("tier").trim().to_ascii_lowercase();

    let mut actors: Vec<&EngramActor> = node
        .engrams
        .values()
        .filter(|a| tenant_scope.is_none_or(|tid| a.tenant_id == tid))
        .filter(|a| a.deleted_at.is_none() && !a.provenance.revoked && !a.quarantined)
        .collect();
    actors.sort_by(|a, b| b.q_value.total_cmp(&a.q_value).then_with(|| a.id.cmp(&b.id)));
    actors.truncate(limit);

    let (cluster_map, cluster_labels) = assign_clusters(&actors);
    let mut groups: BTreeMap<String, Vec<&EngramActor>> = BTreeMap::new();
    for a in &actors {
        let gkey = match group_by.as_str() {
            "none" => "All Engrams".to_string(),
            "cluster" => {
                let cid = *cluster_map.get(&a.id).unwrap_or(&0);
                format!("Cluster: {}", cluster_labels.get(&cid).cloned().unwrap_or_else(|| cid.to_string()))
            }
            "tag" => a.tags.first().map(|t| format!("Tag: #{t}")).unwrap_or_else(|| "Tag: untagged".into()),
            _ => format!("Tier: {}", capitalize_tier(a.tier)),
        };
        groups.entry(gkey).or_default().push(*a);
    }

    let mut canvas_nodes = Vec::new();
    let mut engram_to_canvas_id = HashMap::with_capacity(actors.len());
    let mut group_count = 0usize;
    let (card_w, card_h, gap_x, gap_y, pad, cols) = (320i64, 180i64, 40i64, 40i64, 40i64, 3i64);
    let mut group_x_cursor = 0i64;

    for (glabel, members) in &groups {
        let rows = ((members.len() as i64) + cols - 1) / cols;
        let used_cols = (members.len() as i64).min(cols).max(1);
        let gw = used_cols * card_w + (used_cols - 1).max(0) * gap_x + pad * 2;
        let gh = rows.max(1) * card_h + (rows - 1).max(0) * gap_y + pad * 2;

        if group_by != "none" {
            canvas_nodes.push(CanvasNode {
                id: deterministic_canvas_hex_id(&tenant_label, &format!("group:{glabel}")),
                node_type: "group".to_string(),
                x: group_x_cursor - pad,
                y: -pad,
                width: gw,
                height: gh,
                color: members.first().map(|m| canvas_color_for_tier(m.tier).to_string()),
                text: None,
                file: None,
                label: Some(glabel.clone()),
                url: None,
            });
            group_count += 1;
        }
        for (idx, actor) in members.iter().enumerate() {
            let cid = deterministic_canvas_hex_id(&tenant_label, &actor.id);
            engram_to_canvas_id.insert(actor.id.clone(), cid.clone());
            canvas_nodes.push(CanvasNode {
                id: cid,
                node_type: "file".to_string(),
                x: group_x_cursor + ((idx as i64) % cols) * (card_w + gap_x),
                y: ((idx as i64) / cols) * (card_h + gap_y),
                width: card_w,
                height: card_h,
                color: Some(canvas_color_for_tier(actor.tier).to_string()),
                text: None,
                file: Some(engram_vault_rel_path(actor)),
                label: None,
                url: None,
            });
        }
        group_x_cursor += gw + 100;
    }

    let canvas_edges = if include_edges {
        build_canvas_edges(&tenant_label, &actors, &engram_to_canvas_id)
    } else {
        Vec::new()
    };

    VaultCanvasExportEnvelope {
        spec: "jsoncanvas-1.0".to_string(),
        tenant_id: tenant_label,
        generated_at: Utc::now().to_rfc3339(),
        validation: CanvasValidationSummary {
            valid: true,
            node_count: canvas_nodes.len(),
            edge_count: canvas_edges.len(),
            group_count,
        },
        canvas: JsonCanvasDocument { nodes: canvas_nodes, edges: canvas_edges },
    }
}

fn build_canvas_edges(
    tenant_label: &str,
    actors: &[&EngramActor],
    id_map: &HashMap<String, String>,
) -> Vec<CanvasEdge> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for actor in actors {
        let Some(from_cid) = id_map.get(&actor.id) else { continue };
        for ed in &actor.edges {
            let Some(to_cid) = id_map.get(&ed.target_id) else { continue };
            if from_cid == to_cid || !seen.insert((from_cid.clone(), to_cid.clone())) {
                continue;
            }
            let label = match ed.edge_type {
                EdgeType::Associates => "associates",
                EdgeType::Causes => "causes",
                EdgeType::Refines => "refines",
                EdgeType::Contradicts => "contradicts",
                EdgeType::CoUseful => "co_useful",
                EdgeType::DerivedFrom => "derived_from",
                EdgeType::Shortcut => "shortcut",
            };
            out.push(CanvasEdge {
                id: deterministic_canvas_hex_id(tenant_label, &format!("edge:{from_cid}:{to_cid}:{label}")),
                from_node: from_cid.clone(),
                from_side: Some("right".into()),
                from_end: Some("none".into()),
                to_node: to_cid.clone(),
                to_side: Some("left".into()),
                to_end: Some("arrow".into()),
                color: None,
                label: Some(label.to_string()),
            });
        }
    }
    out
}

pub fn validate_and_import_json_canvas(
    node: &mut HiveNode,
    tenant_id: &str,
    req: &VaultCanvasImportRequest,
) -> HiveResult<VaultCanvasImportResponse> {
    let mut node_ids: HashSet<&str> = HashSet::with_capacity(req.canvas.nodes.len());
    for cn in &req.canvas.nodes {
        if cn.id.trim().is_empty() || !node_ids.insert(cn.id.as_str()) {
            return Err(HiveError::InvalidTransition(format!("invalid or duplicate JSON Canvas node id '{}'", cn.id)));
        }
    }
    let mut edge_ids: HashSet<&str> = HashSet::with_capacity(req.canvas.edges.len());
    for ce in &req.canvas.edges {
        if ce.id.trim().is_empty() || !edge_ids.insert(ce.id.as_str()) {
            return Err(HiveError::InvalidTransition(format!("invalid or duplicate JSON Canvas edge id '{}'", ce.id)));
        }
        if !node_ids.contains(ce.from_node.as_str()) || !node_ids.contains(ce.to_node.as_str()) {
            return Err(HiveError::InvalidTransition(format!("dangling JSON Canvas edge '{}'", ce.id)));
        }
    }

    let mut canvas_to_engram = HashMap::new();
    let mut engram_ids = Vec::new();
    if req.import_text_nodes {
        for cn in req.canvas.nodes.iter().filter(|n| n.node_type == "text") {
            let Some(text) = cn.text.as_deref().map(str::trim).filter(|s| !s.is_empty()) else { continue };
            let eid = node
                .ingest(IngestRequest {
                    content: redact_for_serving(text),
                    kind: MemoryKind::Insight,
                    tier: MemoryTier::Short,
                    privacy_tier: PrivacyTier::LocalOnly,
                    tags: vec!["canvas-import".into()],
                    importance: 5,
                    provenance: Some(ProvenanceInput {
                        source_id: Some(format!("canvas:{}", cn.id)),
                        source_type: Some(SourceType::File),
                        location: Some(format!("x={},y={}", cn.x, cn.y)),
                        author_agent: Some("hive-cortex-canvas".into()),
                        ..Default::default()
                    }),
                    tenant_id: Some(tenant_id.to_string()),
                    ..Default::default()
                })?
                .id;
            canvas_to_engram.insert(cn.id.clone(), eid.clone());
            engram_ids.push(eid);
        }
    }

    let mut imported_edges = 0usize;
    if req.import_edges {
        for ce in &req.canvas.edges {
            if let (Some(src), Some(dst)) = (canvas_to_engram.get(&ce.from_node), canvas_to_engram.get(&ce.to_node)) {
                let et = match ce.label.as_deref().unwrap_or("associates") {
                    "causes" => EdgeType::Causes,
                    "refines" => EdgeType::Refines,
                    "contradicts" => EdgeType::Contradicts,
                    "co_useful" => EdgeType::CoUseful,
                    "derived_from" => EdgeType::DerivedFrom,
                    "shortcut" => EdgeType::Shortcut,
                    _ => EdgeType::Associates,
                };
                if node.link_engrams(src, dst, et, 0.75).is_ok() {
                    imported_edges += 1;
                }
            }
        }
    }

    Ok(VaultCanvasImportResponse {
        imported_nodes: engram_ids.len(),
        imported_edges,
        engram_ids,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_canvas_export_and_import_validation() {
        let mut node = HiveNode::new_in_memory("test-canvas");
        let e1 = node.ingest(IngestRequest { content: "First canvas node".into(), tier: MemoryTier::Perm, ..Default::default() }).unwrap().id;
        let e2 = node.ingest(IngestRequest { content: "Second canvas node".into(), tier: MemoryTier::Long, ..Default::default() }).unwrap().id;
        node.link_engrams(&e1, &e2, EdgeType::Refines, 0.8).unwrap();

        let env = export_json_canvas(&node, Some("default"), &VaultCanvasQuery::default());
        assert_eq!(env.spec, "jsoncanvas-1.0");
        assert!(env.validation.valid && env.validation.edge_count >= 1);
        assert!(env.canvas.nodes.iter().all(|n| n.id.len() == 16 && n.id.chars().all(|c| c.is_ascii_hexdigit())));

        let bad_doc = JsonCanvasDocument {
            nodes: vec![CanvasNode { id: "1122334455667788".into(), node_type: "text".into(), x: 0, y: 0, width: 200, height: 100, color: None, text: Some("hi".into()), file: None, label: None, url: None }],
            edges: vec![CanvasEdge { id: "9988776655443322".into(), from_node: "1122334455667788".into(), from_side: None, from_end: None, to_node: "missing000000000".into(), to_side: None, to_end: None, color: None, label: None }],
        };
        assert!(validate_and_import_json_canvas(&mut node, "default", &VaultCanvasImportRequest { canvas: bad_doc, tenant_id: None, import_text_nodes: true, import_edges: true }).is_err());
    }
}
