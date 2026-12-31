use std::path::Path;

use crate::engram::EngramActor;
use crate::graph_layout::derive_title;
use crate::node::HiveNode;
use crate::types::EdgeType;

use super::markdown::parse_wikilinks;

pub fn normalize_wikilink_key(raw: &str) -> String {
    let before_heading = raw.split('#').next().unwrap_or(raw).trim();
    let trimmed = before_heading
        .trim_end_matches(".md")
        .trim_end_matches(".MD")
        .trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_space = true;
    for ch in trimmed.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    out.trim().to_string()
}

fn first_heading_or_prefix(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let first_line = content.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let cleaned = first_line.trim().trim_start_matches('#').trim();
    if !cleaned.is_empty() {
        out.push(normalize_wikilink_key(cleaned));
        for sep in [": ", " — ", " - ", " | "] {
            if let Some((left, _)) = cleaned.split_once(sep) {
                let k = normalize_wikilink_key(left);
                if k.len() >= 3 {
                    out.push(k);
                }
            }
        }
    }
    let title = normalize_wikilink_key(&derive_title(content));
    if !title.is_empty() && !out.contains(&title) {
        out.push(title);
    }
    out
}

pub fn engram_match_keys(actor: &EngramActor) -> Vec<String> {
    let mut keys = first_heading_or_prefix(&actor.content);
    for alias in &actor.aliases {
        let k = normalize_wikilink_key(alias);
        if !k.is_empty() && !keys.contains(&k) {
            keys.push(k);
        }
    }
    if let Some(rel) = &actor.vault_rel_path {
        let k_rel = normalize_wikilink_key(rel);
        if !k_rel.is_empty() && !keys.contains(&k_rel) {
            keys.push(k_rel);
        }
        let stem = Path::new(rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(rel);
        let k_stem = normalize_wikilink_key(stem);
        if !k_stem.is_empty() && !keys.contains(&k_stem) {
            keys.push(k_stem);
        }
    }
    keys
}

/// Resolves a human-written Obsidian `[[target]]` against same-tenant engrams by ID,
/// `vault_rel_path`, normalized title/heading, frontmatter `aliases`, or unambiguous title prefix.
pub fn resolve_wikilink_target(
    node: &HiveNode,
    tenant_id: &str,
    raw_target: &str,
    exclude_id: Option<&str>,
) -> Option<String> {
    let target_trim = raw_target.trim().replace('\\', "/");
    if target_trim.is_empty() {
        return None;
    }
    if exclude_id != Some(target_trim.as_str())
        && node.engram_belongs_to_tenant(&target_trim, tenant_id)
    {
        return Some(target_trim);
    }

    let target_lower = target_trim.to_ascii_lowercase();
    let target_extless = target_lower.trim_end_matches(".md");
    let norm_query = normalize_wikilink_key(&target_trim);
    let base_query = Path::new(target_extless)
        .file_name()
        .and_then(|s| s.to_str())
        .map(normalize_wikilink_key)
        .unwrap_or_else(|| norm_query.clone());
    if norm_query.is_empty() {
        return None;
    }

    let mut exact_hits: Vec<String> = Vec::new();
    let mut prefix_hits: Vec<(usize, String)> = Vec::new();

    for actor in node.engrams.values() {
        if actor.tenant_id != tenant_id
            || actor.deleted_at.is_some()
            || actor.provenance.revoked
            || exclude_id == Some(actor.id.as_str())
        {
            continue;
        }
        if let Some(rel) = &actor.vault_rel_path {
            let r_low = rel.to_ascii_lowercase();
            let r_ext = r_low.trim_end_matches(".md");
            if r_low == target_lower || r_ext == target_extless {
                return Some(actor.id.clone());
            }
        }
        let keys = engram_match_keys(actor);
        if keys.iter().any(|k| k == &norm_query || k == &base_query) {
            exact_hits.push(actor.id.clone());
            continue;
        }
        if norm_query.len() >= 3 {
            let prefix = format!("{norm_query} ");
            if let Some(k) = keys
                .iter()
                .find(|k| k.starts_with(&prefix) || k.contains(&format!(" {norm_query}")))
            {
                prefix_hits.push((k.len(), actor.id.clone()));
            }
        }
    }

    if !exact_hits.is_empty() {
        exact_hits.sort();
        return exact_hits.into_iter().next();
    }
    if !prefix_hits.is_empty() {
        prefix_hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        return prefix_hits.into_iter().next().map(|(_, id)| id);
    }
    None
}

/// Synchronously parses `[[wikilinks]]` on a newly ingested engram (forward pass)
/// and links any existing engrams whose `[[wikilinks]]` now resolve to the new engram
/// (retroactive pass). Returns the number of newly created/reinforced wikilink edges.
fn collect_retroactive_wikilink_sources(
    node: &HiveNode,
    tenant_id: &str,
    new_id: &str,
) -> Vec<(String, String)> {
    node.engrams
        .values()
        .filter(|a| {
            a.id != new_id
                && a.tenant_id == tenant_id
                && a.deleted_at.is_none()
                && !a.provenance.revoked
                && a.content.contains("[[")
        })
        .map(|a| (a.id.clone(), a.content.clone()))
        .collect()
}

pub fn link_wikilinks_on_ingest(node: &mut HiveNode, new_id: &str) -> usize {
    let Some((tenant_id, new_content)) = node
        .engrams
        .get(new_id)
        .map(|a| (a.tenant_id.clone(), a.content.clone()))
    else {
        return 0;
    };

    let mut pairs: Vec<(String, String)> = parse_wikilinks(&new_content)
        .into_iter()
        .filter_map(|wl| resolve_wikilink_target(node, &tenant_id, &wl.target, Some(new_id)))
        .map(|dst_id| (new_id.to_string(), dst_id))
        .collect();

    for (src_id, content) in collect_retroactive_wikilink_sources(node, &tenant_id, new_id) {
        for wl in parse_wikilinks(&content) {
            if resolve_wikilink_target(node, &tenant_id, &wl.target, Some(&src_id)).as_deref()
                == Some(new_id)
            {
                pairs.push((src_id.clone(), new_id.to_string()));
            }
        }
    }

    pairs.sort();
    pairs.dedup();
    pairs
        .into_iter()
        .filter(|(src, dst)| src != dst && node.link_engrams(src, dst, EdgeType::Associates, 0.85).is_ok())
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::IngestRequest;
    use crate::types::{MemoryKind, MemoryTier};
    use crate::vault::{sync_vault, VaultSyncRequest};

    #[test]
    fn ingest_resolves_wikilinks_and_vault_roundtrip_is_lossless() {
        let mut node = HiveNode::new_in_memory("wikilink-test");
        let a = node
            .ingest(IngestRequest {
                content: "d3-force Physics: Barnes-Hut repulsion kernel".into(),
                kind: MemoryKind::Semantic,
                tier: MemoryTier::Long,
                ..Default::default()
            })
            .unwrap();
        let b = node
            .ingest(IngestRequest {
                content: "Blood Engine: Zero-copy staticlib accelerator".into(),
                kind: MemoryKind::Semantic,
                tier: MemoryTier::Long,
                ..Default::default()
            })
            .unwrap();
        let c = node
            .ingest(IngestRequest {
                content: "Architecture overview: See [[d3-force Physics]] and [[Blood Engine]] for details.".into(),
                kind: MemoryKind::Insight,
                tier: MemoryTier::Long,
                ..Default::default()
            })
            .unwrap();
        let targets: Vec<&str> = c.edges.iter().map(|e| e.target_id.as_str()).collect();
        assert!(targets.contains(&a.id.as_str()), "missing d3-force Physics edge");
        assert!(targets.contains(&b.id.as_str()), "missing Blood Engine edge");

        let dir = std::env::temp_dir().join(format!("hive_rt_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let custom_md = "---\ncustom_owner_field: \"preserve-exact\"\naliases:\n  - \"Custom Alias\"\n---\n\nCustom note referencing [[d3-force Physics]] and [[Blood Engine]].\n";
        std::fs::write(dir.join("custom-note.md"), custom_md).unwrap();

        let sync_req = VaultSyncRequest {
            vault_path: dir.to_string_lossy().to_string(),
            direction: "bidirectional".into(),
            tenant_id: Some("default".into()),
            dry_run: false,
            emit_canvas: false,
            emit_bases: false,
            mirror_typed_edges_as_wikilinks: true,
            default_privacy_tier: "local_only".into(),
            preserve_foreign_frontmatter: true,
        };
        let rep1 = sync_vault(&mut node, "default", Some(&dir), true, &sync_req).unwrap();
        assert_eq!(rep1.wikilinks_resolved, 2);
        let rep2 = sync_vault(&mut node, "default", Some(&dir), true, &sync_req).unwrap();
        assert_eq!(rep2.wikilinks_unresolved, 0);

        let mut custom_files = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains("custom-note") {
                custom_files.push(name);
            }
        }
        let concepts_dir = dir.join("wiki/concepts");
        if concepts_dir.exists() {
            for entry in std::fs::read_dir(&concepts_dir).unwrap().flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.contains("custom-note") {
                    custom_files.push(format!("wiki/concepts/{name}"));
                }
            }
        }
        assert_eq!(custom_files, vec!["custom-note.md".to_string()]);
        let after = std::fs::read_to_string(dir.join("custom-note.md")).unwrap();
        assert!(after.contains("custom_owner_field: \"preserve-exact\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
