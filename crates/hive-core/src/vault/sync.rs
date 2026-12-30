use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::engram::{sha256_hex_str, EngramActor};
use crate::graph_layout::derive_title;
use crate::node::{HiveNode, IngestRequest};
use crate::types::{
    now_unix_secs, EdgeType, HiveError, HiveEvent, HiveResult, MemoryKind, MemoryTier,
    PrivacyTier, ProvenanceInput, SourceType,
};

use super::bases::generate_obsidian_bases;
use super::canvas::export_json_canvas;
use super::markdown::{
    canonical_engram_vault_rel_path, hive_cortex_schema_markdown, parse_markdown_note,
    parse_wikilinks, render_engram_markdown, render_vault_index_markdown, ParsedMarkdownNote,
};
use super::security::{
    assert_safe_dir_or_create, assert_safe_regular_or_missing, collect_markdown_files,
    resolve_safe_vault_root,
};
use super::types::*;
use super::wikilink_resolver::resolve_wikilink_target;

#[derive(Default)]
struct SyncCounters {
    imported_notes: usize,
    exported_notes: usize,
    updated_notes: usize,
    skipped_unchanged: usize,
    wikilinks_resolved: usize,
    wikilinks_unresolved: usize,
    edges_mirrored: usize,
    credentials_redacted: usize,
    warnings: Vec<String>,
}

fn extract_inline_hashtags(body: &str, tags: &mut Vec<String>) {
    for word in body.split_whitespace() {
        let Some(tag) = word.strip_prefix('#') else { continue };
        let clean: String = tag.chars().take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_').collect();
        if clean.len() >= 2 && !tags.iter().any(|t| t.eq_ignore_ascii_case(&clean)) {
            tags.push(clean.to_ascii_lowercase());
        }
    }
}

fn import_vault_notes(
    node: &mut HiveNode,
    vault_root: &Path,
    tenant_id: &str,
    default_privacy: PrivacyTier,
    dry_run: bool,
    c: &mut SyncCounters,
) -> HiveResult<()> {
    let mut md_files = Vec::new();
    if vault_root.exists() {
        collect_markdown_files(vault_root, vault_root, &mut md_files)?;
    }
    let mut path_to_id = HashMap::new();
    let mut extless_to_id = HashMap::new();
    let mut basename_counts: HashMap<String, usize> = HashMap::new();
    let mut basename_to_id = HashMap::new();
    let mut pending_links = Vec::new();

    for file_path in &md_files {
        assert_safe_regular_or_missing(file_path, false)?;
        let raw = fs::read_to_string(file_path)?;
        let rel = file_path.strip_prefix(vault_root).unwrap_or(file_path).to_string_lossy().replace('\\', "/");
        let parsed = parse_markdown_note(&raw);
        let body = parsed.body.trim();
        if body.is_empty() {
            continue;
        }
        let links = parse_wikilinks(body);
        let mut tags = parsed.owned_tags.clone();
        extract_inline_hashtags(body, &mut tags);

        let existing = parsed
            .owned_id
            .as_deref()
            .filter(|id| node.engram_belongs_to_tenant(id, tenant_id))
            .map(str::to_string)
            .or_else(|| {
                node.engrams
                    .values()
                    .find(|a| {
                        a.tenant_id == tenant_id
                            && a.deleted_at.is_none()
                            && a.vault_rel_path.as_deref() == Some(rel.as_str())
                    })
                    .map(|a| a.id.clone())
            });
        let eid = if let Some(id) = existing {
            update_existing_note(node, &id, &rel, body, tags, parsed.owned_aliases.clone(), dry_run, c);
            id
        } else {
            c.imported_notes += 1;
            ingest_imported_note(node, &rel, &parsed, body, tags, tenant_id, default_privacy, dry_run)?
        };

        let extless = rel.trim_end_matches(".md").to_string();
        let base = Path::new(&extless).file_name().and_then(|s| s.to_str()).unwrap_or(&extless).to_ascii_lowercase();
        path_to_id.insert(rel.to_ascii_lowercase(), eid.clone());
        extless_to_id.insert(extless.to_ascii_lowercase(), eid.clone());
        *basename_counts.entry(base.clone()).or_insert(0) += 1;
        basename_to_id.insert(base, eid.clone());

        if !dry_run {
            if let Some(store) = &node.store {
                let _ = store.upsert_cortex_vault_link(tenant_id, &eid, &rel, &sha256_hex_str(body), now_unix_secs());
            }
        }
        if !links.is_empty() {
            pending_links.push((eid, rel, links));
        }
    }

    for (src_id, rel, links) in pending_links {
        for wl in links {
            let raw_t = wl.target.trim().replace('\\', "/");
            let lower = raw_t.to_ascii_lowercase();
            let extless_lower = lower.trim_end_matches(".md");
            let resolved = path_to_id
                .get(&lower)
                .or_else(|| extless_to_id.get(extless_lower))
                .cloned()
                .or_else(|| node.engram_belongs_to_tenant(&raw_t, tenant_id).then(|| raw_t.clone()))
                .or_else(|| {
                    (!raw_t.contains('/') && basename_counts.get(extless_lower).copied() == Some(1))
                        .then(|| basename_to_id.get(extless_lower).cloned())
                        .flatten()
                })
                .or_else(|| resolve_wikilink_target(node, tenant_id, &raw_t, Some(&src_id)));
            if let Some(dst_id) = resolved {
                c.wikilinks_resolved += 1;
                if !dry_run && src_id != dst_id {
                    let _ = node.link_engrams(&src_id, &dst_id, EdgeType::Associates, 0.75);
                }
            } else {
                c.wikilinks_unresolved += 1;
                c.warnings.push(format!("Unresolved wikilink [[{}]] in {rel}", wl.target));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn update_existing_note(
    node: &mut HiveNode,
    eid: &str,
    rel: &str,
    body: &str,
    tags: Vec<String>,
    aliases: Vec<String>,
    dry_run: bool,
    c: &mut SyncCounters,
) {
    let changed = node.engrams.get(eid).is_some_and(|a| {
        a.content.trim() != body
            || a.vault_rel_path.as_deref() != Some(rel)
            || a.aliases != aliases
    });
    if !changed {
        c.skipped_unchanged += 1;
        return;
    }
    c.updated_notes += 1;
    if dry_run {
        return;
    }
    if let Some(a) = node.engrams.get_mut(eid) {
        a.content = body.to_string();
        a.tags = tags;
        a.aliases = aliases;
        a.vault_rel_path = Some(rel.to_string());
        a.last_activated_at = now_unix_secs();
        a.embedding = node.embedder.embed(&a.content);
        a.quantized = crate::embeddings::QuantizedVec::from_f32(&a.embedding);
        let cloned = a.clone();
        node.turbo_index.upsert(&cloned.id, &cloned.tenant_id, &cloned.content, &cloned.tags, &cloned.embedding);
        if let Some(store) = &node.store {
            let _ = store.upsert_engram(&cloned);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ingest_imported_note(
    node: &mut HiveNode,
    rel: &str,
    parsed: &ParsedMarkdownNote,
    body: &str,
    tags: Vec<String>,
    tenant_id: &str,
    default_privacy: PrivacyTier,
    dry_run: bool,
) -> HiveResult<String> {
    if dry_run {
        return Ok(format!("dryrun_{}", &sha256_hex_str(rel)[..12]));
    }
    let kind = parsed.owned_type.as_deref().map(MemoryKind::from_str_lossy).unwrap_or(MemoryKind::Fact);
    let tier = match parsed.owned_tier.as_deref().map(MemoryTier::from_str_lossy) {
        Some(MemoryTier::Medium) => MemoryTier::Medium,
        Some(MemoryTier::Temp) => MemoryTier::Temp,
        _ => MemoryTier::Short,
    };
    let privacy = parsed.owned_privacy.as_deref().map(PrivacyTier::from_str_lossy).unwrap_or(default_privacy);
    let imp = parsed.owned_importance.unwrap_or(5).clamp(1, 9);
    let created = node.ingest(IngestRequest {
        content: body.to_string(),
        kind,
        tier,
        privacy_tier: privacy,
        tags,
        importance: imp,
        provenance: Some(ProvenanceInput {
            source_id: Some(format!("vault:{rel}")),
            source_type: Some(SourceType::File),
            source_uri: Some(rel.to_string()),
            location: Some(rel.to_string()),
            author_agent: Some("hive-cortex-vault".into()),
            ..Default::default()
        }),
        tenant_id: Some(tenant_id.to_string()),
        ..Default::default()
    })?;
    if let Some(a) = node.engrams.get_mut(&created.id) {
        a.vault_rel_path = Some(rel.to_string());
        a.aliases = parsed.owned_aliases.clone();
        let cloned = a.clone();
        if let Some(store) = &node.store {
            let _ = store.upsert_engram(&cloned);
        }
    }
    Ok(created.id)
}

fn export_vault_notes(
    node: &HiveNode,
    vault_root: &Path,
    tenant_id: &str,
    req: &VaultSyncRequest,
    c: &mut SyncCounters,
) -> HiveResult<(Option<String>, Option<String>)> {
    let mut actors: Vec<EngramActor> = node
        .engrams
        .values()
        .filter(|a| a.tenant_id == tenant_id && a.deleted_at.is_none() && !a.provenance.revoked)
        .cloned()
        .collect();
    actors.sort_by(|a, b| a.id.cmp(&b.id));

    let id_to_rel: HashMap<String, String> = actors
        .iter()
        .map(|a| (a.id.clone(), canonical_engram_vault_rel_path(a)))
        .collect();
    let mut index_entries = Vec::with_capacity(actors.len());

    for actor in &actors {
        let rel = &id_to_rel[&actor.id];
        let full_path = vault_root.join(rel);
        assert_safe_regular_or_missing(&full_path, false)?;

        let (foreign_lines, foreign_css, prev_content) = if full_path.exists() {
            let raw_prev = fs::read_to_string(&full_path).unwrap_or_default();
            let p = if req.preserve_foreign_frontmatter { parse_markdown_note(&raw_prev) } else { ParsedMarkdownNote::default() };
            (p.foreign_lines, p.foreign_cssclasses, Some(raw_prev))
        } else {
            (Vec::new(), Vec::new(), None)
        };

        let mut mirrored = Vec::new();
        if req.mirror_typed_edges_as_wikilinks {
            for ed in &actor.edges {
                if let Some(target_rel) = id_to_rel.get(&ed.target_id) {
                    mirrored.push(target_rel.clone());
                }
            }
            mirrored.sort();
            mirrored.dedup();
            c.edges_mirrored += mirrored.len();
        }

        let (rendered, redacted_cnt) = render_engram_markdown(actor, &foreign_lines, &foreign_css, &mirrored);
        c.credentials_redacted += redacted_cnt;

        if prev_content.as_deref() == Some(rendered.as_str()) {
            c.skipped_unchanged += 1;
        } else {
            if !req.dry_run {
                if let Some(parent) = full_path.parent() {
                    assert_safe_dir_or_create(parent, false)?;
                }
                fs::write(&full_path, rendered.as_bytes())?;
                if let Some(store) = &node.store {
                    let _ = store.upsert_cortex_vault_link(tenant_id, &actor.id, rel, &sha256_hex_str(&rendered), now_unix_secs());
                }
            }
            c.exported_notes += 1;
        }
        index_entries.push((rel.trim_end_matches(".md").to_string(), actor.tier.as_str().to_string(), derive_title(&actor.content)));
    }

    let schema_path = vault_root.join(VAULT_SCHEMA_FILENAME);
    let index_path = vault_root.join(VAULT_INDEX_FILENAME);
    assert_safe_regular_or_missing(&schema_path, true)?;
    assert_safe_regular_or_missing(&index_path, true)?;
    if !req.dry_run {
        fs::write(&schema_path, hive_cortex_schema_markdown())?;
        fs::write(&index_path, render_vault_index_markdown(&index_entries))?;
    }

    let mut canvas_written = None;
    if req.emit_canvas {
        let p = vault_root.join(VAULT_CANVAS_FILENAME);
        assert_safe_regular_or_missing(&p, true)?;
        let env = export_json_canvas(node, Some(tenant_id), &VaultCanvasQuery::default());
        if !req.dry_run {
            fs::write(&p, serde_json::to_string_pretty(&env.canvas)?)?;
        }
        canvas_written = Some(VAULT_CANVAS_FILENAME.to_string());
    }

    let mut bases_written = None;
    if req.emit_bases {
        let p = vault_root.join(VAULT_BASES_FILENAME);
        assert_safe_regular_or_missing(&p, true)?;
        let env = generate_obsidian_bases(Some(tenant_id), &VaultBasesQuery::default());
        if !req.dry_run {
            fs::write(&p, env.yaml)?;
        }
        bases_written = Some(VAULT_BASES_FILENAME.to_string());
    }

    Ok((canvas_written, bases_written))
}

pub fn sync_vault(
    node: &mut HiveNode,
    tenant_id: &str,
    allowed_root: Option<&Path>,
    require_allowed_root: bool,
    req: &VaultSyncRequest,
) -> HiveResult<VaultSyncResponse> {
    let direction = req.direction.trim().to_ascii_lowercase();
    if !matches!(direction.as_str(), "export" | "import" | "bidirectional") {
        return Err(HiveError::InvalidTransition(format!("invalid vault sync direction '{direction}'")));
    }

    let vault_root = resolve_safe_vault_root(&req.vault_path, allowed_root, require_allowed_root)?;
    assert_safe_dir_or_create(&vault_root, req.dry_run)?;
    for d in ["notes", "wiki/entities", "wiki/concepts", "wiki/insights", "wiki/procedures"] {
        assert_safe_dir_or_create(&vault_root.join(d), req.dry_run)?;
    }

    let default_privacy = PrivacyTier::from_str_lossy(&req.default_privacy_tier);
    let mut c = SyncCounters::default();
    if direction == "import" || direction == "bidirectional" {
        import_vault_notes(node, &vault_root, tenant_id, default_privacy, req.dry_run, &mut c)?;
    }
    let (canvas_written, bases_written) = if direction == "export" || direction == "bidirectional" {
        export_vault_notes(node, &vault_root, tenant_id, req, &mut c)?
    } else {
        (None, None)
    };
    if !req.dry_run {
        node.events.push(HiveEvent::VaultSynced {
            direction: direction.clone(),
            imported: c.imported_notes,
            exported: c.exported_notes,
        });
    }

    Ok(VaultSyncResponse {
        direction,
        dry_run: req.dry_run,
        tenant_id: tenant_id.to_string(),
        vault_path: vault_root.to_string_lossy().to_string(),
        imported_notes: c.imported_notes,
        exported_notes: c.exported_notes,
        updated_notes: c.updated_notes,
        skipped_unchanged: c.skipped_unchanged,
        wikilinks_resolved: c.wikilinks_resolved,
        wikilinks_unresolved: c.wikilinks_unresolved,
        edges_mirrored: c.edges_mirrored,
        credentials_redacted: c.credentials_redacted,
        canvas_written,
        bases_written,
        warnings: c.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::bases::parse_and_evaluate_base;
    use crate::vault::engram_vault_rel_path;

    #[test]
    fn vault_sync_redacts_secrets_mirrors_wikilinks_and_preserves_foreign_frontmatter() {
        let dir = std::env::temp_dir().join(format!("hive_vault_test_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let mut node = HiveNode::new_in_memory("test-vault");
        let tok = format!("{}{}", "ghp_", "1234567890abcdefghij123456");
        let e1 = node.ingest(IngestRequest { content: format!("Arch note token {tok}"), kind: MemoryKind::Insight, tier: MemoryTier::Long, tags: vec!["arch".into()], ..Default::default() }).unwrap().id;
        let e2 = node.ingest(IngestRequest { content: "Related quadtree physics note".into(), kind: MemoryKind::Semantic, tier: MemoryTier::Long, tags: vec!["physics".into()], ..Default::default() }).unwrap().id;
        node.link_engrams(&e1, &e2, EdgeType::DerivedFrom, 0.9).unwrap();

        let req = VaultSyncRequest {
            vault_path: dir.to_string_lossy().to_string(), direction: "export".into(),
            tenant_id: Some("default".into()), dry_run: false, emit_canvas: true, emit_bases: true,
            mirror_typed_edges_as_wikilinks: true, default_privacy_tier: "local_only".into(), preserve_foreign_frontmatter: true,
        };
        let resp = sync_vault(&mut node, "default", Some(&dir), true, &req).unwrap();
        assert_eq!(resp.exported_notes, 2);
        assert!(resp.credentials_redacted >= 1 && resp.edges_mirrored >= 1);

        let rel1 = engram_vault_rel_path(node.engrams.get(&e1).unwrap());
        let written = fs::read_to_string(dir.join(&rel1)).unwrap();
        assert!(!written.contains(&tok) && written.contains("[REDACTED CREDENTIAL]") && written.contains("See also: [[") && written.contains("hive-cortex-trusted"));
        assert!(!written.to_ascii_lowercase().contains("mapme"));

        fs::write(dir.join(&rel1), written.replacen("---\n\n", "custom_plugin_prop: \"keep-me\"\n---\n\n", 1)).unwrap();
        let _ = sync_vault(&mut node, "default", Some(&dir), true, &req).unwrap();
        assert!(fs::read_to_string(dir.join(&rel1)).unwrap().contains("custom_plugin_prop: \"keep-me\""));

        let bases = generate_obsidian_bases(Some("default"), &VaultBasesQuery::default());
        assert_eq!(parse_and_evaluate_base(&node, Some("default"), &bases.yaml)[0].row_count, 2);
        assert!(sync_vault(&mut node, "default", Some(&dir), true, &VaultSyncRequest { vault_path: "../outside".into(), ..req }).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
