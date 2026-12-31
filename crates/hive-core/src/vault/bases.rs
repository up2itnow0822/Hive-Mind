use chrono::Utc;

use crate::engram::EngramActor;
use crate::graph_layout::{derive_title, node_status_str};
use crate::node::HiveNode;

use super::markdown::{engram_vault_rel_path, unquote_yaml};
use super::types::{BaseEvaluatedView, VaultBasesEnvelope, VaultBasesQuery, VAULT_BASES_FILENAME};

pub fn generate_obsidian_bases(
    tenant_scope: Option<&str>,
    query: &VaultBasesQuery,
) -> VaultBasesEnvelope {
    let tenant_label = tenant_scope.unwrap_or("default").to_string();
    let preset = query.preset.as_deref().unwrap_or("all").trim().to_ascii_lowercase();

    let view_active = r#"  - type: table
    name: Active Engrams
    order:
      - file.name
      - note.tier
      - note.status
      - note.q_value
      - note.importance
      - note.tags
      - formula.age_days
    sort:
      - property: note.q_value
        direction: DESC"#;

    let view_kanban = r#"  - type: cards
    name: Memory Tiers Kanban
    groupBy:
      property: note.tier
      direction: DESC
    order:
      - file.name
      - note.status
      - note.q_value
      - note.tags"#;

    let view_high_q = r#"  - type: table
    name: High-Q Anchors
    filters:
      and:
        - 'note.q_value >= 0.70'
        - 'note.status == "trusted"'
    order:
      - file.name
      - note.tier
      - note.q_value
      - note.importance
    sort:
      - property: note.q_value
        direction: DESC"#;

    let view_review = r#"  - type: table
    name: Pending Review
    filters:
      or:
        - 'note.status == "provisional"'
        - 'note.status == "quarantined"'
    order:
      - file.name
      - note.tier
      - note.status
      - note.provenance_source
      - formula.age_days
    sort:
      - property: note.updated
        direction: DESC"#;

    let (views, blocks): (Vec<String>, Vec<&str>) = match preset.as_str() {
        "memory_table" => (vec!["Active Engrams".into()], vec![view_active]),
        "tier_kanban" => (vec!["Memory Tiers Kanban".into()], vec![view_kanban]),
        "high_q" => (vec!["High-Q Anchors".into()], vec![view_high_q]),
        "review_queue" => (vec!["Pending Review".into()], vec![view_review]),
        _ => (
            vec![
                "Active Engrams".into(),
                "Memory Tiers Kanban".into(),
                "High-Q Anchors".into(),
                "Pending Review".into(),
            ],
            vec![view_active, view_kanban, view_high_q, view_review],
        ),
    };

    let yaml = format!(
        "filters:\n  and:\n    - 'file.ext == \"md\"'\n    - 'note.id != \"\"'\nformulas:\n  age_days: '((now() - date(note.updated)).days).round(1)'\n  trust_badge: 'if(note.status == \"trusted\", \"Trusted\", if(note.status == \"quarantined\", \"Quarantined\", \"Provisional\"))'\nproperties:\n  note.tier:\n    displayName: Memory Tier\n  note.status:\n    displayName: Trust Status\n  note.q_value:\n    displayName: MemRL Q\n  note.importance:\n    displayName: Importance\n  note.provenance_source:\n    displayName: Source\n  formula.age_days:\n    displayName: Age (Days)\nviews:\n{}\n",
        blocks.join("\n")
    );

    VaultBasesEnvelope {
        spec: "obsidian-bases-1.0".to_string(),
        tenant_id: tenant_label,
        generated_at: Utc::now().to_rfc3339(),
        filename: VAULT_BASES_FILENAME.to_string(),
        views,
        yaml,
    }
}

struct ParsedBaseView {
    name: String,
    vtype: String,
    filters: Vec<String>,
    sort_prop: String,
    sort_desc: bool,
}

fn new_base_view(vtype: &str) -> ParsedBaseView {
    ParsedBaseView {
        name: String::new(),
        vtype: vtype.trim().to_string(),
        filters: Vec::new(),
        sort_prop: "note.q_value".into(),
        sort_desc: true,
    }
}

fn apply_view_line(trimmed: &str, cur: &mut ParsedBaseView, section: &mut &'static str) {
    if let Some(rest) = trimmed.strip_prefix("name:") {
        cur.name = unquote_yaml(rest);
    } else if trimmed == "filters:" {
        *section = "filters";
    } else if trimmed == "sort:" {
        *section = "sort";
    } else if trimmed.starts_with("order:") || trimmed.starts_with("groupBy:") {
        *section = "";
    } else if *section == "filters" {
        if let Some(expr) = trimmed.strip_prefix("- ") {
            cur.filters.push(unquote_yaml(expr));
        }
    } else if *section == "sort" {
        if let Some(prop) = trimmed.strip_prefix("- property:") {
            cur.sort_prop = prop.trim().to_string();
        } else if let Some(dir) = trimmed.strip_prefix("direction:") {
            cur.sort_desc = dir.trim().eq_ignore_ascii_case("DESC");
        }
    }
}

fn parse_base_views(base_yaml: &str) -> Vec<ParsedBaseView> {
    let mut views = Vec::new();
    let mut in_views = false;
    let mut cur = new_base_view("table");
    let mut section = "";

    for raw_line in base_yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with(' ') && trimmed == "views:" {
            in_views = true;
            continue;
        }
        if !in_views {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- type:") {
            if !cur.name.is_empty() {
                views.push(cur);
            }
            cur = new_base_view(rest);
            section = "";
        } else {
            apply_view_line(trimmed, &mut cur, &mut section);
        }
    }
    if !cur.name.is_empty() {
        views.push(cur);
    }
    views
}

fn matches_base_filters(actor: &EngramActor, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let status = node_status_str(actor);
    let mut status_targets = Vec::new();
    for f in filters {
        if let Some(rhs) = f.strip_prefix("note.q_value >= ") {
            if rhs.trim().parse::<f32>().is_ok_and(|t| actor.q_value < t) {
                return false;
            }
        } else if let Some(rhs) = f.strip_prefix("note.status == ") {
            status_targets.push(rhs.trim().trim_matches('"'));
        }
    }
    status_targets.is_empty() || status_targets.contains(&status)
}

pub fn parse_and_evaluate_base(
    node: &HiveNode,
    tenant_scope: Option<&str>,
    base_yaml: &str,
) -> Vec<BaseEvaluatedView> {
    let actors: Vec<&EngramActor> = node
        .engrams
        .values()
        .filter(|a| tenant_scope.is_none_or(|tid| a.tenant_id == tid))
        .filter(|a| a.deleted_at.is_none() && !a.provenance.revoked)
        .collect();

    parse_base_views(base_yaml)
        .into_iter()
        .map(|v| {
            let mut matched: Vec<&EngramActor> = actors
                .iter()
                .copied()
                .filter(|a| matches_base_filters(a, &v.filters))
                .collect();
            matched.sort_by(|a, b| {
                let ord = match v.sort_prop.as_str() {
                    "note.updated" => a.last_activated_at.cmp(&b.last_activated_at),
                    "note.importance" => a.importance.cmp(&b.importance),
                    "note.tier" => a.tier.cmp(&b.tier),
                    _ => a.q_value.total_cmp(&b.q_value),
                };
                let directed = if v.sort_desc { ord.reverse() } else { ord };
                directed.then_with(|| a.id.cmp(&b.id))
            });
            let rows: Vec<serde_json::Value> = matched
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "id": a.id,
                        "file": engram_vault_rel_path(a),
                        "title": derive_title(&a.content),
                        "tier": a.tier.as_str(),
                        "status": node_status_str(a),
                        "q_value": a.q_value,
                        "importance": a.importance,
                        "tags": a.tags,
                        "updated": a.last_activated_at,
                    })
                })
                .collect();
            BaseEvaluatedView {
                name: v.name,
                view_type: v.vtype,
                row_count: rows.len(),
                rows,
            }
        })
        .collect()
}
