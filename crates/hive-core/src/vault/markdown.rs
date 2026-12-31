use std::collections::HashSet;

use chrono::{DateTime, Utc};

use crate::credential_guard::redact_credentials;
use crate::engram::EngramActor;
use crate::graph_layout::{derive_title, node_status_str};
use crate::types::MemoryKind;

use super::types::{ParsedWikilink, OWNED_CSS_CLASSES, VAULT_INDEX_HEADER};

#[derive(Debug, Clone, Default)]
pub(crate) struct ParsedMarkdownNote {
    pub owned_id: Option<String>,
    pub owned_type: Option<String>,
    pub owned_tier: Option<String>,
    pub owned_privacy: Option<String>,
    pub owned_tags: Vec<String>,
    pub owned_aliases: Vec<String>,
    pub owned_importance: Option<u8>,
    pub foreign_cssclasses: Vec<String>,
    pub foreign_lines: Vec<String>,
    pub body: String,
}

fn mask_inline_code(line: &str, out: &mut String) {
    let mut in_code = false;
    for ch in line.chars() {
        if ch == '`' {
            in_code = !in_code;
            out.push(' ');
        } else if in_code {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
}

fn mask_non_wikilink_regions(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_fence = false;
    for line in input.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            out.push_str(&" ".repeat(line.len().saturating_sub(1)));
            if line.ends_with('\n') {
                out.push('\n');
            }
            continue;
        }
        if in_fence {
            out.push_str(&" ".repeat(line.len().saturating_sub(1)));
            if line.ends_with('\n') {
                out.push('\n');
            }
            continue;
        }
        mask_inline_code(line, &mut out);
    }
    out
}

fn parse_wikilink_inner(embed: bool, inner: &str) -> Option<ParsedWikilink> {
    if inner.is_empty() || inner.contains('\n') || inner.contains('[') {
        return None;
    }
    let (href_part, alias) = match inner.find('|') {
        Some(p) => (&inner[..p], Some(inner[p + 1..].trim().to_string())),
        None => (inner, None),
    };
    let href_trimmed = href_part.trim();
    let (target, subpath) = match href_trimmed.find('#') {
        Some(h) => (href_trimmed[..h].to_string(), Some(href_trimmed[h..].to_string())),
        None => (href_trimmed.to_string(), None),
    };
    if target.is_empty() {
        return None;
    }
    Some(ParsedWikilink { embed, target, subpath, alias })
}

/// Parses Obsidian `[[target#subpath|alias]]` wikilinks while ignoring code fences & inline code.
pub fn parse_wikilinks(markdown: &str) -> Vec<ParsedWikilink> {
    let masked = mask_non_wikilink_regions(markdown);
    let bytes = masked.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;

    while i + 3 < bytes.len() {
        let embed = bytes[i] == b'!' && bytes[i + 1] == b'[' && bytes[i + 2] == b'[';
        let open_pos = if embed {
            i + 1
        } else if bytes[i] == b'[' && bytes[i + 1] == b'[' {
            i
        } else {
            i += 1;
            continue;
        };

        let inner_start = open_pos + 2;
        let Some(rel_end) = masked[inner_start..].find("]]") else {
            i = inner_start;
            continue;
        };
        if let Some(wl) = parse_wikilink_inner(embed, &masked[inner_start..inner_start + rel_end]) {
            out.push(wl);
        }
        i = inner_start + rel_end + 2;
    }
    out
}

pub(crate) fn unquote_yaml(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_inline_yaml_list(val: &str) -> Vec<String> {
    if !(val.starts_with('[') && val.ends_with(']')) {
        return Vec::new();
    }
    val[1..val.len() - 1]
        .split(',')
        .map(|p| unquote_yaml(p.trim()))
        .filter(|s| !s.is_empty())
        .collect()
}

fn apply_owned_fm_kv(note: &mut ParsedMarkdownNote, key: &str, val: &str) {
    match key {
        "id" => note.owned_id = Some(unquote_yaml(val)),
        "type" => note.owned_type = Some(unquote_yaml(val)),
        "tier" => note.owned_tier = Some(unquote_yaml(val)),
        "privacy_tier" => note.owned_privacy = Some(unquote_yaml(val)),
        "importance" => note.owned_importance = unquote_yaml(val).parse::<u8>().ok(),
        "tags" => note.owned_tags.extend(parse_inline_yaml_list(val)),
        "aliases" => note.owned_aliases.extend(parse_inline_yaml_list(val)),
        "cssclasses" => {
            for cls in parse_inline_yaml_list(val) {
                if !OWNED_CSS_CLASSES.contains(&cls.as_str()) {
                    note.foreign_cssclasses.push(cls);
                }
            }
        }
        _ => {}
    }
}

fn apply_fm_list_item(note: &mut ParsedMarkdownNote, list_key: Option<&str>, line: &str, item: &str) {
    let clean = unquote_yaml(item.trim());
    match list_key {
        Some("tags") if !clean.is_empty() => note.owned_tags.push(clean),
        Some("aliases") if !clean.is_empty() => note.owned_aliases.push(clean),
        Some("cssclasses") if !clean.is_empty() && !OWNED_CSS_CLASSES.contains(&clean.as_str()) => {
            note.foreign_cssclasses.push(clean);
        }
        Some(k) if k != "tags" && k != "aliases" && k != "cssclasses" => {
            note.foreign_lines.push(line.to_string())
        }
        _ => {}
    }
}

const OWNED_FM_KEYS: &[&str] = &[
    "id", "type", "tier", "status", "privacy_tier", "tags", "aliases", "q_value", "importance",
    "created", "updated", "provenance_source", "provenance_reason", "provenance_at", "cssclasses",
];

pub(crate) fn parse_markdown_note(raw: &str) -> ParsedMarkdownNote {
    let normalized = raw.replace("\r\n", "\n");
    let mut note = ParsedMarkdownNote::default();
    let Some(rest) = normalized.strip_prefix("---\n") else {
        note.body = normalized;
        return note;
    };
    let Some(end_idx) = rest.find("\n---\n").or_else(|| rest.find("\n---")) else {
        note.body = normalized;
        return note;
    };
    let fm_block = &rest[..end_idx];
    let body_start = if rest[end_idx..].starts_with("\n---\n") { end_idx + 5 } else { end_idx + 4 };
    note.body = rest[body_start..].trim_start_matches('\n').to_string();

    let mut current_list_key: Option<String> = None;
    for line in fm_block.lines() {
        if let Some(item) = line.trim_start().strip_prefix("- ") {
            apply_fm_list_item(&mut note, current_list_key.as_deref(), line, item);
            continue;
        }
        let Some((k, v)) = line.split_once(':') else { continue };
        let (key, val) = (k.trim(), v.trim());
        current_list_key = if val.is_empty() { Some(key.to_string()) } else { None };
        if OWNED_FM_KEYS.contains(&key) {
            apply_owned_fm_kv(&mut note, key, val);
        } else {
            note.foreign_lines.push(line.to_string());
        }
    }
    note
}

fn yaml_quote(s: &str) -> String {
    let escaped = s.replace(['\r', '\n'], " ").replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn slugify_filename(title: &str, id: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in title.chars().take(48) {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let slug = slug.trim_matches('-');
    let short_id: String = id.chars().filter(|c| c.is_ascii_alphanumeric()).rev().take(8).collect::<Vec<_>>().into_iter().rev().collect();
    if slug.is_empty() { format!("engram-{short_id}.md") } else { format!("{slug}-{short_id}.md") }
}

pub fn engram_vault_rel_path(actor: &EngramActor) -> String {
    let folder = match actor.kind {
        MemoryKind::Insight => "wiki/insights",
        MemoryKind::Procedural => "wiki/procedures",
        MemoryKind::Semantic | MemoryKind::Fact => "wiki/concepts",
        MemoryKind::Relationship => "wiki/entities",
        _ => "notes",
    };
    format!("{folder}/{}", slugify_filename(&derive_title(&actor.content), &actor.id))
}

pub fn canonical_engram_vault_rel_path(actor: &EngramActor) -> String {
    actor
        .vault_rel_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('/') && !s.contains(".."))
        .map(str::to_string)
        .unwrap_or_else(|| engram_vault_rel_path(actor))
}

fn format_unix_rfc3339(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0).unwrap_or_else(Utc::now).to_rfc3339()
}

pub(crate) fn render_engram_markdown(
    actor: &EngramActor,
    existing_foreign_lines: &[String],
    existing_foreign_css: &[String],
    mirrored_targets: &[String],
) -> (String, usize) {
    let status = node_status_str(actor);
    let owned_css = if actor.superseded_by.is_some() || actor.provenance.revoked {
        "hive-cortex-invalidated"
    } else {
        match status {
            "trusted" => "hive-cortex-trusted",
            "quarantined" => "hive-cortex-quarantined",
            _ => "hive-cortex-provisional",
        }
    };
    let mut css_list = existing_foreign_css.to_vec();
    if !css_list.iter().any(|c| c == owned_css) {
        css_list.push(owned_css.to_string());
    }

    let (redacted_body, mut redactions) = redact_credentials(&actor.content);
    let (redacted_source, src_r) = redact_credentials(&actor.provenance.source_id);
    redactions += src_r;

    let mut out = format!(
        "---\nid: {}\ntype: {}\ntier: {}\nstatus: {}\nprivacy_tier: {}\nq_value: {:.4}\nimportance: {}\ncreated: {}\nupdated: {}\nprovenance_source: {}\nprovenance_reason: {}\nprovenance_at: {}\n",
        yaml_quote(&actor.id),
        yaml_quote(actor.kind.as_str()),
        yaml_quote(actor.tier.as_str()),
        yaml_quote(status),
        yaml_quote(actor.privacy_tier.as_str()),
        actor.q_value,
        actor.importance,
        yaml_quote(&format_unix_rfc3339(actor.created_at)),
        yaml_quote(&format_unix_rfc3339(actor.last_activated_at)),
        yaml_quote(&redacted_source),
        yaml_quote(actor.provenance.source_type.as_str()),
        yaml_quote(&format_unix_rfc3339(actor.provenance.acquired_at)),
    );

    if actor.tags.is_empty() {
        out.push_str("tags: []\n");
    } else {
        out.push_str("tags:\n");
        for tag in &actor.tags {
            let clean = tag.trim().trim_start_matches('#');
            if !clean.is_empty() {
                out.push_str(&format!("  - {}\n", yaml_quote(clean)));
            }
        }
    }
    if !actor.aliases.is_empty() {
        out.push_str("aliases:\n");
        for alias in &actor.aliases {
            let clean = alias.trim();
            if !clean.is_empty() {
                out.push_str(&format!("  - {}\n", yaml_quote(clean)));
            }
        }
    }
    out.push_str("cssclasses:\n");
    for c in &css_list {
        out.push_str(&format!("  - {}\n", yaml_quote(c)));
    }
    for fline in existing_foreign_lines {
        let (clean_fl, fr) = redact_credentials(fline);
        redactions += fr;
        out.push_str(&clean_fl);
        out.push('\n');
    }
    out.push_str("---\n\n");
    out.push_str(&redacted_body);
    if !out.ends_with('\n') {
        out.push('\n');
    }

    if !mirrored_targets.is_empty() {
        let existing_links: HashSet<String> = parse_wikilinks(&redacted_body)
            .into_iter()
            .map(|w| w.target.trim_end_matches(".md").to_ascii_lowercase())
            .collect();
        let to_add: Vec<String> = mirrored_targets
            .iter()
            .map(|t| t.trim_end_matches(".md"))
            .filter(|e| !existing_links.contains(&e.to_ascii_lowercase()))
            .map(|e| format!("[[{e}]]"))
            .collect();
        if !to_add.is_empty() {
            out.push_str(&format!("\nSee also: {}\n", to_add.join(", ")));
        }
    }
    (out, redactions)
}

pub(crate) fn hive_cortex_schema_markdown() -> &'static str {
    "# HIVE MIND Cortex Vault Constitution\n\n\
This vault is synchronized with **HIVE MIND Cortex**.\n\n\
- All notes use flat Obsidian Properties frontmatter (`id`, `type`, `tier`, `status`, `privacy_tier`, `q_value`, `importance`, `provenance_source`, `provenance_reason`, `provenance_at`, `tags`, `cssclasses`).\n\
- Foreign Obsidian plugin properties and foreign `cssclasses` are preserved untouched.\n\
- HIVE MIND Cortex status classes: `hive-cortex-trusted`, `hive-cortex-provisional`, `hive-cortex-quarantined`, `hive-cortex-invalidated`.\n\
- Typed graph edges are mirrored as `See also: [[...]]` wikilinks so Obsidian Graph renders them natively.\n\
- Credentials and private keys are automatically redacted with `[REDACTED CREDENTIAL]` prior to export.\n"
}

pub(crate) fn render_vault_index_markdown(entries: &[(String, String, String)]) -> String {
    let mut out = format!("{VAULT_INDEX_HEADER}\n# HIVE MIND Cortex Vault Index\n\n");
    for (extless, tier, title) in entries {
        out.push_str(&format!("- [[{extless}|{title}]] (`{tier}`)\n"));
    }
    out
}
