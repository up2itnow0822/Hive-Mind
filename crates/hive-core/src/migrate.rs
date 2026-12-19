use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::engram::{sha256_hex_str, EngramActor};
use crate::types::{
    now_unix_secs, ContradictionResolution, HiveError, HiveResult, MemoryKind, MemoryProvenance,
    MemoryTier, MigrationExportResponse, MigrationFormat, MigrationLossyMapping, PortableBundleV1,
    PortableEngramV1, PrivacyTier, SourceType,
};

pub const PORTABLE_SCHEMA_VERSION: &str = "hive-portable-v1";

fn credential_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|hive_ent_[a-zA-Z0-9_-]{16,}|eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{20,}|sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|gho_[a-zA-Z0-9]{20,}|glpat-[a-zA-Z0-9_-]{16,}|xox[baprs]-[a-zA-Z0-9-]{16,}|AKIA[0-9A-Z]{16}|Bearer\s+[a-zA-Z0-9._-]{20,}|ed25519_secret_key|private_key_hex|api_secret\s*[:=]\s*\S+|secret_token\s*[:=]\s*\S+|client_secret\s*[:=]\s*\S+)",
        )
        .unwrap()
    })
}

/// Returns true if any text contains raw secret/credential/private-key material.
pub fn contains_credential_or_private_key(text: &str) -> bool {
    credential_re().is_match(text)
}

/// Sanitizes single-line header/frontmatter metadata values so embedded newlines,
/// quotes, `===MDC_BOUNDARY===` markers, or bracket/pipe delimiters cannot inject
/// forged keys or split blocks on export (CP3D/CP3E NEW-1).
fn sanitize_single_line_meta(val: &str, strip_brackets_pipes: bool) -> (String, bool) {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            '"' => out.push('\''),
            '|' | '[' | ']' if strip_brackets_pipes => out.push('_'),
            _ => out.push(ch),
        }
    }
    let mut clean = out.trim().to_string();
    let boundary_repl = if strip_brackets_pipes {
        "_MDC_BOUNDARY_"
    } else {
        "[MDC_BOUNDARY]"
    };
    while clean.contains("===MDC_BOUNDARY===") {
        clean = clean.replace("===MDC_BOUNDARY===", boundary_repl);
    }
    let changed = clean != val;
    (clean, changed)
}

/// Neutralizes block-boundary markers inside exported body text so raw content cannot
/// split into forged sections or YAML frontmatter blocks on re-import (CP3D/CP3E NEW-1).
fn sanitize_export_body(body: &str, format: MigrationFormat) -> (String, bool) {
    match format {
        MigrationFormat::ClaudeCode => {
            let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
            let mut changed = normalized != body;
            let lines: Vec<String> = normalized
                .split('\n')
                .map(|line| {
                    if line.trim_start().starts_with("## ") {
                        changed = true;
                        format!("> {line}")
                    } else {
                        line.to_string()
                    }
                })
                .collect();
            (lines.join("\n"), changed)
        }
        MigrationFormat::CursorRules => {
            if body.contains("===MDC_BOUNDARY===") {
                let mut clean = body.to_string();
                while clean.contains("===MDC_BOUNDARY===") {
                    clean = clean.replace("===MDC_BOUNDARY===", "[MDC_BOUNDARY]");
                }
                (clean, true)
            } else {
                (body.to_string(), false)
            }
        }
        _ => (body.to_string(), false),
    }
}

/// Scans the ENTIRE canonical serialized JSON of a `PortableEngramV1` (all textual fields,
/// abstract_form, tags, provenance URI/location/author/source_id, edges, histories) for credentials.
pub fn portable_engram_contains_credential(item: &PortableEngramV1) -> HiveResult<bool> {
    let serialized = serde_json::to_string(item)?;
    Ok(contains_credential_or_private_key(&serialized))
}

/// Scans the ENTIRE canonical serialized JSON of a `ContradictionResolution` (notes, history, ids)
/// for credentials or private-key material.
pub fn contradiction_contains_credential(c: &ContradictionResolution) -> HiveResult<bool> {
    let serialized = serde_json::to_string(c)?;
    Ok(contains_credential_or_private_key(&serialized))
}

/// Computes deterministic bundle SHA-256 over canonical serialized engrams + contradictions.
pub fn compute_portable_bundle_sha256(
    engrams: &[PortableEngramV1],
    contradictions: &[ContradictionResolution],
) -> HiveResult<String> {
    let mut hasher = Sha256::new();
    hasher.update(PORTABLE_SCHEMA_VERSION.as_bytes());
    hasher.update(serde_json::to_vec(engrams)?);
    hasher.update(serde_json::to_vec(contradictions)?);
    Ok(hex::encode(hasher.finalize()))
}

/// Converts a live `EngramActor` to a credential-free `PortableEngramV1` record.
pub fn engram_to_portable(actor: &EngramActor) -> PortableEngramV1 {
    let mut provenance = actor.provenance.clone();
    provenance.enforce_canonical_verification_status();
    PortableEngramV1 {
        id: actor.id.clone(),
        kind: actor.kind,
        tier: actor.tier,
        tier_locked: actor.tier_locked,
        privacy_tier: actor.privacy_tier,
        content: actor.content.clone(),
        abstract_form: actor.abstract_form.clone(),
        tags: actor.tags.clone(),
        importance: actor.importance,
        q_value: actor.q_value,
        access_count: actor.access_count,
        corroboration_count: actor.corroboration_count,
        quarantined: actor.quarantined,
        is_active: actor.is_active,
        deleted_at: actor.deleted_at,
        superseded_by: actor.superseded_by.clone(),
        created_at: actor.created_at,
        last_activated_at: actor.last_activated_at,
        last_tier_change_at: actor.last_tier_change_at,
        provenance,
        edges: actor.edges.clone(),
        reinforcement_history: actor.reinforcement_history.clone(),
        tier_history: actor.tier_history.clone(),
    }
}

/// Validates a `PortableBundleV1` deterministically: schema version, record count, SHA-256 integrity,
/// non-empty IDs/content, and explicit `credentials_excluded == true` plus secret scanning.
pub fn validate_portable_bundle(bundle: &PortableBundleV1) -> HiveResult<()> {
    if bundle.schema_version != PORTABLE_SCHEMA_VERSION {
        return Err(HiveError::InvalidTransition(format!(
            "unsupported portable schema_version '{}' (expected '{}')",
            bundle.schema_version, PORTABLE_SCHEMA_VERSION
        )));
    }
    if !bundle.credentials_excluded {
        return Err(HiveError::Security(
            "portable migration bundle must explicitly assert credentials_excluded=true".into(),
        ));
    }
    if bundle.record_count != bundle.engrams.len() {
        return Err(HiveError::InvalidTransition(format!(
            "portable bundle record_count ({}) != engrams.len() ({})",
            bundle.record_count,
            bundle.engrams.len()
        )));
    }
    let expected_sha = compute_portable_bundle_sha256(&bundle.engrams, &bundle.contradictions)?;
    if bundle.bundle_sha256 != expected_sha {
        return Err(HiveError::Security(format!(
            "portable bundle SHA-256 mismatch: expected {expected_sha}, got {}",
            bundle.bundle_sha256
        )));
    }
    let mut seen_ids = HashSet::with_capacity(bundle.engrams.len());
    for e in &bundle.engrams {
        if e.id.trim().is_empty() || e.content.trim().is_empty() {
            return Err(HiveError::InvalidTransition(
                "portable engram missing required id or content".into(),
            ));
        }
        if e.id != e.id.trim() {
            return Err(HiveError::InvalidTransition(format!(
                "portable engram id '{}' must not have leading or trailing whitespace",
                e.id
            )));
        }
        if !seen_ids.insert(e.id.as_str()) {
            return Err(HiveError::InvalidTransition(format!(
                "duplicate engram id '{}' inside portable bundle",
                e.id
            )));
        }
        if !(0.0..=1.0).contains(&e.q_value) || !e.q_value.is_finite() {
            return Err(HiveError::InvalidTransition(format!(
                "invalid q_value {} for engram '{}'",
                e.q_value, e.id
            )));
        }
        if !(1..=10).contains(&e.importance) {
            return Err(HiveError::InvalidTransition(format!(
                "invalid importance {} for engram '{}'",
                e.importance, e.id
            )));
        }
        if !e.provenance.has_canonical_verification_status() {
            return Err(HiveError::Security(format!(
                "engram '{}' carries non-canonical verification_status '{}'; only canonical recorded-origin semantics are permitted",
                e.id, e.provenance.verification_status
            )));
        }
        for ed in &e.edges {
            if ed.target_id.trim().is_empty()
                || ed.target_id != ed.target_id.trim()
                || !ed.weight.is_finite()
                || !(0.0..=2.0).contains(&ed.weight)
            {
                return Err(HiveError::InvalidTransition(format!(
                    "engram '{}' carries invalid edge to '{}' (weight={})",
                    e.id, ed.target_id, ed.weight
                )));
            }
        }
        if portable_engram_contains_credential(e)? {
            return Err(HiveError::Security(format!(
                "portable bundle declares credentials_excluded=true but engram '{}' contains serialized credential/private-key material",
                e.id
            )));
        }
    }
    for c in &bundle.contradictions {
        if contradiction_contains_credential(c)? {
            return Err(HiveError::Security(format!(
                "portable bundle declares credentials_excluded=true but contradiction '{}' contains serialized credential/private-key material",
                c.id
            )));
        }
    }
    Ok(())
}

/// Exports eligible memories (strictly excluding revoked, soft-deleted, or any record whose
/// complete serialized form contains credential/private-key material) into any of the 4 formats
/// with explicit lossy-mapping disclosures.
pub fn export_memories(
    node_id: &str,
    engrams: &[&EngramActor],
    contradictions: &[ContradictionResolution],
    format: MigrationFormat,
) -> HiveResult<MigrationExportResponse> {
    export_memories_with_ceiling(node_id, engrams, contradictions, format, None)
}

/// Exports eligible memories while optionally enforcing a non-widening `max_privacy_tier`
/// ceiling (clamping broader tiers downward and recording explicit `lossy_mappings`).
pub fn export_memories_with_ceiling(
    node_id: &str,
    engrams: &[&EngramActor],
    contradictions: &[ContradictionResolution],
    format: MigrationFormat,
    max_privacy_tier: Option<PrivacyTier>,
) -> HiveResult<MigrationExportResponse> {
    let mut eligible: Vec<(&EngramActor, PortableEngramV1)> = Vec::new();
    let mut excluded = 0usize;
    let mut lossy = Vec::new();

    for e in engrams {
        if e.provenance.revoked || e.deleted_at.is_some() {
            excluded += 1;
            continue;
        }
        let mut portable = engram_to_portable(e);
        if let Some(ceiling) = max_privacy_tier {
            if portable.privacy_tier > ceiling {
                lossy.push(MigrationLossyMapping {
                    source_ref: e.id.clone(),
                    field: "privacy_tier".into(),
                    reason: format!(
                        "clamped exported privacy_tier from '{}' down to ceiling '{}' (non-widening)",
                        portable.privacy_tier.as_str(),
                        ceiling.as_str()
                    ),
                });
                portable.privacy_tier = ceiling;
            }
        }
        if portable_engram_contains_credential(&portable)? {
            excluded += 1;
            lossy.push(MigrationLossyMapping {
                source_ref: e.id.clone(),
                field: "serialized_record".into(),
                reason: "excluded record containing credential or private-key material across serialized fields".into(),
            });
            continue;
        }
        eligible.push((*e, portable));
    }
    eligible.sort_by(|a, b| a.0.created_at.cmp(&b.0.created_at).then_with(|| a.0.id.cmp(&b.0.id)));
    let eligible_ids: HashSet<&str> = eligible.iter().map(|(e, _)| e.id.as_str()).collect();
    let mut eligible_contradictions: Vec<ContradictionResolution> = Vec::new();
    for c in contradictions {
        if !eligible_ids.contains(c.engram_a_id.as_str())
            || !eligible_ids.contains(c.engram_b_id.as_str())
        {
            continue;
        }
        if contradiction_contains_credential(c)? {
            lossy.push(MigrationLossyMapping {
                source_ref: c.id.clone(),
                field: "contradiction".into(),
                reason: "excluded contradiction containing credential or private-key material".into(),
            });
            continue;
        }
        eligible_contradictions.push(c.clone());
    }
    eligible_contradictions.sort_by(|a, b| a.id.cmp(&b.id));

    let payload = match format {
        MigrationFormat::HivePortableV1 => {
            let portable_engrams: Vec<PortableEngramV1> =
                eligible.iter().map(|(_, p)| p.clone()).collect();
            let bundle_sha256 =
                compute_portable_bundle_sha256(&portable_engrams, &eligible_contradictions)?;
            let bundle = PortableBundleV1 {
                schema_version: PORTABLE_SCHEMA_VERSION.to_string(),
                exported_at: now_unix_secs(),
                source_ecosystem: "hive_mind".to_string(),
                source_node_id: node_id.to_string(),
                record_count: portable_engrams.len(),
                bundle_sha256,
                credentials_excluded: true,
                engrams: portable_engrams,
                contradictions: eligible_contradictions,
            };
            serde_json::to_string_pretty(&bundle)?
        }
        MigrationFormat::ClaudeCode => {
            if !eligible_contradictions.is_empty() {
                lossy.push(MigrationLossyMapping {
                    source_ref: "bundle".into(),
                    field: "contradictions".into(),
                    reason: format!(
                        "Claude Code CLAUDE.md format does not natively represent {} contradiction resolution records",
                        eligible_contradictions.len()
                    ),
                });
            }
            let mut out = String::from("# CLAUDE.md — Exported HIVE MIND Project Memory\n\n");
            for (e, p) in &eligible {
                if !e.edges.is_empty() {
                    lossy.push(MigrationLossyMapping {
                        source_ref: e.id.clone(),
                        field: "edges".into(),
                        reason: "Claude Code markdown does not natively store typed associative graph edges".into(),
                    });
                }
                if !e.reinforcement_history.is_empty() {
                    lossy.push(MigrationLossyMapping {
                        source_ref: e.id.clone(),
                        field: "reinforcement_history".into(),
                        reason: "Claude Code markdown cannot retain per-event MemRL Q-value history".into(),
                    });
                }
                let (tag_clean, tag_ch) =
                    sanitize_single_line_meta(e.tags.first().map(|s| s.as_str()).unwrap_or("memory"), true);
                let (id_clean, id_ch) = sanitize_single_line_meta(&e.id, true);
                let (src_clean, src_ch) = sanitize_single_line_meta(&e.provenance.source_id, true);
                let (body_clean, body_ch) = sanitize_export_body(&e.content, MigrationFormat::ClaudeCode);
                if tag_ch || id_ch || src_ch {
                    lossy.push(MigrationLossyMapping {
                        source_ref: e.id.clone(),
                        field: "metadata_escaping".into(),
                        reason: "Sanitized newlines/delimiters in Claude Code header metadata to prevent delimiter injection".into(),
                    });
                }
                if body_ch {
                    lossy.push(MigrationLossyMapping {
                        source_ref: e.id.clone(),
                        field: "content_delimiter_escaping".into(),
                        reason: "Escaped embedded '## ' heading lines in Claude Code export body to prevent section-split injection".into(),
                    });
                }
                out.push_str(&format!(
                    "## {} [id:{} | kind:{} | tier:{} | privacy:{} | importance:{} | source:{}]\n{}\n\n",
                    tag_clean,
                    id_clean,
                    e.kind.as_str(),
                    e.tier.as_str(),
                    p.privacy_tier.as_str(),
                    e.importance,
                    src_clean,
                    body_clean
                ));
            }
            out
        }
        MigrationFormat::CursorRules => {
            if !eligible_contradictions.is_empty() {
                lossy.push(MigrationLossyMapping {
                    source_ref: "bundle".into(),
                    field: "contradictions".into(),
                    reason: format!(
                        "Cursor .mdc rules format does not natively store {} contradiction records",
                        eligible_contradictions.len()
                    ),
                });
            }
            let mut docs = Vec::with_capacity(eligible.len());
            for (e, p) in &eligible {
                if !e.edges.is_empty() {
                    lossy.push(MigrationLossyMapping {
                        source_ref: e.id.clone(),
                        field: "edges".into(),
                        reason: "Cursor .mdc rules do not natively represent graph edges".into(),
                    });
                }
                let always_apply = e.tier == MemoryTier::Perm || e.importance >= 8;
                let globs = if e.tags.is_empty() {
                    "**/*".to_string()
                } else {
                    e.tags.join(", ")
                };
                let (desc_clean, desc_ch) = sanitize_single_line_meta(
                    e.tags.first().map(|s| s.as_str()).unwrap_or("hive-rule"),
                    false,
                );
                let (globs_clean, globs_ch) = sanitize_single_line_meta(&globs, false);
                let (id_clean, id_ch) = sanitize_single_line_meta(&e.id, false);
                let (src_clean, src_ch) = sanitize_single_line_meta(&e.provenance.source_id, false);
                let (body_clean, body_ch) = sanitize_export_body(&e.content, MigrationFormat::CursorRules);
                if desc_ch || globs_ch || id_ch || src_ch {
                    lossy.push(MigrationLossyMapping {
                        source_ref: e.id.clone(),
                        field: "metadata_escaping".into(),
                        reason: "Sanitized newlines/quotes in Cursor .mdc frontmatter metadata to prevent frontmatter injection".into(),
                    });
                }
                if body_ch {
                    lossy.push(MigrationLossyMapping {
                        source_ref: e.id.clone(),
                        field: "content_delimiter_escaping".into(),
                        reason: "Neutralized embedded '===MDC_BOUNDARY===' marker in Cursor .mdc export body to prevent rule-split injection".into(),
                    });
                }
                docs.push(format!(
                    "---\ndescription: \"{}\"\nglobs: \"{}\"\nalwaysApply: {}\nhive_id: \"{}\"\nkind: \"{}\"\nprivacy_tier: \"{}\"\nsource_id: \"{}\"\n---\n{}\n",
                    desc_clean,
                    globs_clean,
                    always_apply,
                    id_clean,
                    e.kind.as_str(),
                    p.privacy_tier.as_str(),
                    src_clean,
                    body_clean
                ));
            }
            docs.join("\n===MDC_BOUNDARY===\n")
        }
        MigrationFormat::Mem0Jsonl => {
            if !eligible_contradictions.is_empty() {
                lossy.push(MigrationLossyMapping {
                    source_ref: "bundle".into(),
                    field: "contradictions".into(),
                    reason: format!(
                        "Mem0 JSONL format does not natively store {} contradiction resolution records",
                        eligible_contradictions.len()
                    ),
                });
            }
            let mut lines = Vec::with_capacity(eligible.len());
            for (e, p) in &eligible {
                if !e.edges.is_empty() {
                    lossy.push(MigrationLossyMapping {
                        source_ref: e.id.clone(),
                        field: "edges".into(),
                        reason: "Mem0 JSONL record schema stores flat metadata rather than native typed edges".into(),
                    });
                }
                let row = serde_json::json!({
                    "id": e.id,
                    "memory": e.content,
                    "agent_id": e.provenance.author_agent,
                    "categories": e.tags,
                    "created_at": e.created_at,
                    "updated_at": e.last_activated_at,
                    "metadata": {
                        "kind": e.kind.as_str(),
                        "tier": e.tier.as_str(),
                        "privacy_tier": p.privacy_tier.as_str(),
                        "importance": e.importance,
                        "source_id": e.provenance.source_id,
                        "content_digest": e.provenance.content_digest,
                    }
                });
                lines.push(serde_json::to_string(&row)?);
            }
            lines.join("\n")
        }
    };

    // Belt-and-suspenders fail-closed scan on the complete final serialized payload.
    if contains_credential_or_private_key(&payload) {
        return Err(HiveError::Security(
            "serialized migration export payload unexpectedly matched credential/private-key filter; refusing export".into(),
        ));
    }

    let payload_sha256 = sha256_hex_str(&payload);
    Ok(MigrationExportResponse {
        format,
        exported_count: eligible.len(),
        excluded_revoked_or_deleted: excluded,
        credentials_excluded: true,
        payload,
        payload_sha256,
        lossy_mappings: lossy,
    })
}

#[derive(Debug, Clone)]
pub struct ParsedMigrationPayload {
    pub engrams: Vec<PortableEngramV1>,
    pub contradictions: Vec<ContradictionResolution>,
    pub lossy_mappings: Vec<MigrationLossyMapping>,
    pub source_id_map: HashMap<String, String>,
}

/// Deterministically parses & validates any of the 4 supported ecosystems into canonical `PortableEngramV1` records,
/// reporting every lossy or defaulted mapping explicitly.
pub fn parse_migration_payload(
    format: MigrationFormat,
    payload: &str,
) -> HiveResult<ParsedMigrationPayload> {
    let now = now_unix_secs();
    match format {
        MigrationFormat::HivePortableV1 => {
            let bundle: PortableBundleV1 = serde_json::from_str(payload).map_err(|e| {
                HiveError::InvalidTransition(format!("invalid hive-portable-v1 JSON: {e}"))
            })?;
            validate_portable_bundle(&bundle)?;
            let mut id_map = HashMap::with_capacity(bundle.engrams.len());
            for e in &bundle.engrams {
                id_map.insert(e.id.clone(), e.id.clone());
            }
            Ok(ParsedMigrationPayload {
                engrams: bundle.engrams,
                contradictions: bundle.contradictions,
                lossy_mappings: Vec::new(),
                source_id_map: id_map,
            })
        }
        MigrationFormat::ClaudeCode => {
            let mut engrams = Vec::new();
            let mut lossy = Vec::new();
            let mut id_map = HashMap::new();
            let mut current_heading = String::new();
            let mut current_meta: HashMap<String, String> = HashMap::new();
            let mut current_body = Vec::new();
            let mut section_idx = 0usize;

            let flush = |heading: &str,
                         meta: &HashMap<String, String>,
                         body: &[String],
                         idx: usize,
                         engrams: &mut Vec<PortableEngramV1>,
                         lossy: &mut Vec<MigrationLossyMapping>,
                         id_map: &mut HashMap<String, String>| {
                let text = body.join("\n").trim().to_string();
                if text.is_empty() {
                    return;
                }
                let src_ref = format!("claude_code:section#{idx}");
                let digest = sha256_hex_str(&text);
                let id = meta
                    .get("id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("claude-{}", &digest[..16]));
                let kind = meta
                    .get("kind")
                    .map(|s| MemoryKind::from_str_lossy(s))
                    .unwrap_or(MemoryKind::Procedural);
                let tier = meta
                    .get("tier")
                    .map(|s| MemoryTier::from_str_lossy(s))
                    .unwrap_or(MemoryTier::Medium);
                let privacy_tier = meta
                    .get("privacy")
                    .map(|s| PrivacyTier::from_str_lossy(s))
                    .unwrap_or(PrivacyTier::LocalOnly);
                let importance = meta
                    .get("importance")
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(6)
                    .clamp(1, 10);
                let source_id = meta
                    .get("source")
                    .cloned()
                    .unwrap_or_else(|| format!("claude_code:CLAUDE.md#section-{idx}"));
                if !meta.contains_key("kind") {
                    lossy.push(MigrationLossyMapping {
                        source_ref: src_ref.clone(),
                        field: "kind".into(),
                        reason: "Claude Code markdown lacked explicit memory kind; defaulted to procedural".into(),
                    });
                }
                let mut tags = Vec::new();
                if !heading.trim().is_empty() {
                    tags.push(heading.trim().to_ascii_lowercase().replace(' ', "-"));
                }
                id_map.insert(src_ref.clone(), id.clone());
                engrams.push(PortableEngramV1 {
                    id,
                    kind,
                    tier,
                    tier_locked: tier == MemoryTier::Perm,
                    privacy_tier,
                    content: text,
                    abstract_form: None,
                    tags,
                    importance,
                    q_value: (0.35 + 0.05 * (importance as f32)).clamp(0.1, 0.9),
                    access_count: 0,
                    corroboration_count: 1,
                    quarantined: false,
                    is_active: true,
                    deleted_at: None,
                    superseded_by: None,
                    created_at: now,
                    last_activated_at: now,
                    last_tier_change_at: now,
                    provenance: MemoryProvenance {
                        source_id,
                        source_type: SourceType::Migration,
                        source_uri: Some("CLAUDE.md".into()),
                        content_digest: digest,
                        revision: None,
                        acquired_at: now,
                        location: Some(format!("section#{idx}: {heading}")),
                        author_agent: "claude_code".into(),
                        derived_from_ids: Vec::new(),
                        is_inferred: false,
                        revoked: false,
                        revoked_at: None,
                        revoked_reason: None,
                        verification_status: "recorded_origin_unverified_truth".into(),
                    },
                    edges: Vec::new(),
                    reinforcement_history: Vec::new(),
                    tier_history: Vec::new(),
                });
            };

            for line in payload.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("## ") {
                    flush(
                        &current_heading,
                        &current_meta,
                        &current_body,
                        section_idx,
                        &mut engrams,
                        &mut lossy,
                        &mut id_map,
                    );
                    section_idx += 1;
                    current_body.clear();
                    current_meta.clear();
                    if let (Some(lb), Some(rb)) = (rest.find('['), rest.rfind(']')) {
                        if lb < rb {
                            current_heading = rest[..lb].trim().to_string();
                            for part in rest[lb + 1..rb].split('|') {
                                if let Some((k, v)) = part.split_once(':') {
                                    let key = k.trim().to_ascii_lowercase();
                                    let val = v.trim().to_string();
                                    if key == "privacy" {
                                        current_meta
                                            .entry(key)
                                            .and_modify(|prev| {
                                                let strictest = PrivacyTier::from_str_lossy(prev)
                                                    .min(PrivacyTier::from_str_lossy(&val));
                                                *prev = strictest.as_str().to_string();
                                            })
                                            .or_insert(val);
                                    } else {
                                        current_meta.entry(key).or_insert(val);
                                    }
                                }
                            }
                        } else {
                            current_heading = rest.trim().to_string();
                        }
                    } else {
                        current_heading = rest.trim().to_string();
                    }
                } else if trimmed.starts_with("# ") && section_idx == 0 {
                    continue;
                } else {
                    current_body.push(line.to_string());
                }
            }
            flush(
                &current_heading,
                &current_meta,
                &current_body,
                section_idx.max(1),
                &mut engrams,
                &mut lossy,
                &mut id_map,
            );

            Ok(ParsedMigrationPayload {
                engrams,
                contradictions: Vec::new(),
                lossy_mappings: lossy,
                source_id_map: id_map,
            })
        }
        MigrationFormat::CursorRules => {
            let mut engrams = Vec::new();
            let mut lossy = Vec::new();
            let mut id_map = HashMap::new();

            for (idx, chunk) in payload.split("===MDC_BOUNDARY===").enumerate() {
                let trimmed = chunk.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let mut fm: HashMap<String, String> = HashMap::new();
                let body = if let Some(after_start) = trimmed
                    .strip_prefix("---\n")
                    .or_else(|| trimmed.strip_prefix("---\r\n"))
                {
                    let closing = after_start.match_indices("\n---").find_map(|(pos, _)| {
                        let rest = &after_start[pos + 4..];
                        if rest.is_empty() || rest.starts_with('\n') || rest.starts_with("\r\n") {
                            Some(pos)
                        } else {
                            None
                        }
                    });
                    if let Some(end_idx) = closing {
                        let header = &after_start[..end_idx];
                        for line in header.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                let key = k.trim().to_ascii_lowercase();
                                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                                if key == "privacy_tier" {
                                    fm.entry(key)
                                        .and_modify(|prev| {
                                            let strictest = PrivacyTier::from_str_lossy(prev)
                                                .min(PrivacyTier::from_str_lossy(&val));
                                            *prev = strictest.as_str().to_string();
                                        })
                                        .or_insert(val);
                                } else {
                                    fm.entry(key).or_insert(val);
                                }
                            }
                        }
                        after_start[end_idx + 4..].trim().to_string()
                    } else {
                        trimmed.to_string()
                    }
                } else {
                    trimmed.to_string()
                };
                if body.is_empty() {
                    continue;
                }
                let src_ref = format!("cursor_rules:rule#{}", idx + 1);
                let digest = sha256_hex_str(&body);
                let id = fm
                    .get("hive_id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("cursor-{}", &digest[..16]));
                let always_apply = fm
                    .get("alwaysapply")
                    .map(|s| s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                let tier = if always_apply {
                    MemoryTier::Long
                } else {
                    MemoryTier::Medium
                };
                let kind = fm
                    .get("kind")
                    .map(|s| MemoryKind::from_str_lossy(s))
                    .unwrap_or(MemoryKind::Procedural);
                let privacy_tier = fm
                    .get("privacy_tier")
                    .map(|s| PrivacyTier::from_str_lossy(s))
                    .unwrap_or(PrivacyTier::LocalOnly);
                let mut tags = Vec::new();
                if let Some(desc) = fm.get("description") {
                    if !desc.is_empty() {
                        tags.push(desc.to_ascii_lowercase().replace(' ', "-"));
                    }
                }
                if let Some(globs) = fm.get("globs") {
                    if !globs.is_empty() && globs != "**/*" {
                        for g in globs.split(',') {
                            let gt = g.trim();
                            if !gt.is_empty() {
                                tags.push(gt.to_string());
                            }
                        }
                    }
                }
                if !fm.contains_key("hive_id") {
                    lossy.push(MigrationLossyMapping {
                        source_ref: src_ref.clone(),
                        field: "id".into(),
                        reason: "Cursor .mdc file lacked stable ID; generated deterministic content-digest ID".into(),
                    });
                }
                id_map.insert(src_ref.clone(), id.clone());
                let source_id = fm
                    .get("source_id")
                    .cloned()
                    .unwrap_or_else(|| format!("cursor_rules:.cursor/rules/rule-{}.mdc", idx + 1));
                engrams.push(PortableEngramV1 {
                    id,
                    kind,
                    tier,
                    tier_locked: false,
                    privacy_tier,
                    content: body,
                    abstract_form: None,
                    tags,
                    importance: if always_apply { 8 } else { 6 },
                    q_value: if always_apply { 0.75 } else { 0.60 },
                    access_count: 0,
                    corroboration_count: 1,
                    quarantined: false,
                    is_active: true,
                    deleted_at: None,
                    superseded_by: None,
                    created_at: now,
                    last_activated_at: now,
                    last_tier_change_at: now,
                    provenance: MemoryProvenance {
                        source_id,
                        source_type: SourceType::Migration,
                        source_uri: Some(format!(".cursor/rules/rule-{}.mdc", idx + 1)),
                        content_digest: digest,
                        revision: None,
                        acquired_at: now,
                        location: fm.get("globs").cloned(),
                        author_agent: "cursor".into(),
                        derived_from_ids: Vec::new(),
                        is_inferred: false,
                        revoked: false,
                        revoked_at: None,
                        revoked_reason: None,
                        verification_status: "recorded_origin_unverified_truth".into(),
                    },
                    edges: Vec::new(),
                    reinforcement_history: Vec::new(),
                    tier_history: Vec::new(),
                });
            }

            Ok(ParsedMigrationPayload {
                engrams,
                contradictions: Vec::new(),
                lossy_mappings: lossy,
                source_id_map: id_map,
            })
        }
        MigrationFormat::Mem0Jsonl => {
            let mut engrams = Vec::new();
            let mut lossy = Vec::new();
            let mut id_map = HashMap::new();

            let trimmed = payload.trim();
            let raw_rows: Vec<serde_json::Value> = if trimmed.starts_with('[') {
                serde_json::from_str(trimmed).map_err(|e| {
                    HiveError::InvalidTransition(format!("invalid Mem0 JSON array: {e}"))
                })?
            } else {
                let mut rows = Vec::new();
                for (line_no, line) in trimmed.lines().enumerate() {
                    let l = line.trim();
                    if l.is_empty() {
                        continue;
                    }
                    let v: serde_json::Value = serde_json::from_str(l).map_err(|e| {
                        HiveError::InvalidTransition(format!(
                            "invalid Mem0 JSONL at line {}: {e}",
                            line_no + 1
                        ))
                    })?;
                    rows.push(v);
                }
                rows
            };

            for (idx, row) in raw_rows.into_iter().enumerate() {
                let content = row
                    .get("memory")
                    .or_else(|| row.get("content"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        HiveError::InvalidTransition(format!(
                            "Mem0 record #{idx} missing required non-empty 'memory' text"
                        ))
                    })?;
                let digest = sha256_hex_str(&content);
                let src_id = row
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("mem0-{}", &digest[..16]));
                let meta = row.get("metadata").and_then(|v| v.as_object());
                let kind = meta
                    .and_then(|m| m.get("kind"))
                    .and_then(|v| v.as_str())
                    .map(MemoryKind::from_str_lossy)
                    .unwrap_or_else(|| {
                        lossy.push(MigrationLossyMapping {
                            source_ref: src_id.clone(),
                            field: "kind".into(),
                            reason: "Mem0 record omitted metadata.kind; defaulted to fact".into(),
                        });
                        MemoryKind::Fact
                    });
                let tier = meta
                    .and_then(|m| m.get("tier"))
                    .and_then(|v| v.as_str())
                    .map(MemoryTier::from_str_lossy)
                    .unwrap_or(MemoryTier::Medium);
                let privacy_tier = meta
                    .and_then(|m| m.get("privacy_tier"))
                    .and_then(|v| v.as_str())
                    .map(PrivacyTier::from_str_lossy)
                    .unwrap_or(PrivacyTier::LocalOnly);
                let importance = meta
                    .and_then(|m| m.get("importance"))
                    .and_then(|v| v.as_u64())
                    .map(|u| u.clamp(1, 10) as u8)
                    .unwrap_or(6);
                let tags: Vec<String> = row
                    .get("categories")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let created_at = row
                    .get("created_at")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(now);
                let updated_at = row
                    .get("updated_at")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(created_at);
                let author = row
                    .get("agent_id")
                    .or_else(|| row.get("user_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("mem0_import")
                    .to_string();
                let source_id = meta
                    .and_then(|m| m.get("source_id"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("mem0:{src_id}"));

                id_map.insert(src_id.clone(), src_id.clone());
                engrams.push(PortableEngramV1 {
                    id: src_id,
                    kind,
                    tier,
                    tier_locked: tier == MemoryTier::Perm,
                    privacy_tier,
                    content,
                    abstract_form: None,
                    tags,
                    importance,
                    q_value: (0.35 + 0.05 * (importance as f32)).clamp(0.1, 0.9),
                    access_count: 0,
                    corroboration_count: 1,
                    quarantined: false,
                    is_active: true,
                    deleted_at: None,
                    superseded_by: None,
                    created_at,
                    last_activated_at: updated_at,
                    last_tier_change_at: updated_at,
                    provenance: MemoryProvenance {
                        source_id,
                        source_type: SourceType::Migration,
                        source_uri: Some("mem0://export".into()),
                        content_digest: digest,
                        revision: None,
                        acquired_at: created_at,
                        location: Some(format!("jsonl#{}", idx + 1)),
                        author_agent: author,
                        derived_from_ids: Vec::new(),
                        is_inferred: false,
                        revoked: false,
                        revoked_at: None,
                        revoked_reason: None,
                        verification_status: "recorded_origin_unverified_truth".into(),
                    },
                    edges: Vec::new(),
                    reinforcement_history: Vec::new(),
                    tier_history: Vec::new(),
                });
            }

            Ok(ParsedMigrationPayload {
                engrams,
                contradictions: Vec::new(),
                lossy_mappings: lossy,
                source_id_map: id_map,
            })
        }
    }
}
