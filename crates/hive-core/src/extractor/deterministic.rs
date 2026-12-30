use chrono::NaiveDate;
use regex::Regex;
use std::sync::OnceLock;

use crate::credential_guard::redact_credentials;
use crate::engram::sha256_hex_str;
use crate::types::MemoryKind;

use super::types::{ConversationTurn, ExtractedFactCandidate};

const FILLER_PREFIXES: &[&str] = &[
    "noted",
    "got it",
    "sure",
    "okay",
    "ok,",
    "ok.",
    "understood",
    "thanks",
    "thank you",
    "sounds good",
    "will do",
    "i'll update",
    "updating architecture",
];

fn iso_date_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(20\d{2})-(\d{2})-(\d{2})\b").unwrap())
}

pub fn parse_iso_date_to_unix(text: &str) -> Option<i64> {
    let caps = iso_date_regex().captures(text)?;
    let y: i32 = caps.get(1)?.as_str().parse().ok()?;
    let m: u32 = caps.get(2)?.as_str().parse().ok()?;
    let d: u32 = caps.get(3)?.as_str().parse().ok()?;
    let dt = NaiveDate::from_ymd_opt(y, m, d)?.and_hms_opt(0, 0, 0)?;
    Some(dt.and_utc().timestamp())
}

fn is_filler_statement(role: &str, sentence: &str) -> bool {
    let trimmed = sentence.trim();
    if trimmed.len() < 12 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if role.eq_ignore_ascii_case("assistant")
        && FILLER_PREFIXES.iter().any(|p| lower.starts_with(p))
        && trimmed.len() < 80
    {
        return true;
    }
    false
}

const PREF_CUES: &[&str] = &["prefer", "always use", "never use", "like to use"];
const PROC_CUES: &[&str] = &["step 1", "run ", "deploy ", "workflow", "procedure"];
const INSIGHT_CUES: &[&str] = &["decided", "architecture", "constraint", "rule:"];

fn classify_sentence_kind(lower: &str) -> MemoryKind {
    if PREF_CUES.iter().any(|c| lower.contains(c)) {
        MemoryKind::Preference
    } else if PROC_CUES.iter().any(|c| lower.contains(c)) {
        MemoryKind::Procedural
    } else if INSIGHT_CUES.iter().any(|c| lower.contains(c)) {
        MemoryKind::Insight
    } else {
        MemoryKind::Fact
    }
}

fn extract_inline_tags(sentence: &str, base_tags: &[String]) -> Vec<String> {
    let mut tags: Vec<String> = base_tags
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    for tok in sentence.split_whitespace() {
        if let Some(raw) = tok.strip_prefix('#') {
            let clean: String = raw
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            if clean.len() >= 2 {
                let lc = clean.to_ascii_lowercase();
                if !tags.contains(&lc) {
                    tags.push(lc);
                }
            }
        }
    }
    tags
}

fn is_sentence_boundary(chars: &[char], idx: usize) -> bool {
    let c = chars[idx];
    if !matches!(c, '.' | '!' | '?') {
        return false;
    }
    let next_space = chars.get(idx + 1).is_none_or(|n| n.is_whitespace());
    let decimal_dot = c == '.'
        && idx > 0
        && chars[idx - 1].is_ascii_digit()
        && chars.get(idx + 1).is_some_and(|n| n.is_ascii_digit());
    next_space && !decimal_dot
}

fn split_candidate_sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cleaned = line.trim().trim_start_matches(['-', '*', '•']).trim();
        if cleaned.is_empty() {
            continue;
        }
        let mut cur = String::new();
        let chars: Vec<char> = cleaned.chars().collect();
        for i in 0..chars.len() {
            cur.push(chars[i]);
            if is_sentence_boundary(&chars, i) {
                let seg = cur.trim();
                if !seg.is_empty() {
                    out.push(seg.to_string());
                }
                cur.clear();
            }
        }
        let rem = cur.trim();
        if !rem.is_empty() {
            out.push(rem.to_string());
        }
    }
    out
}

pub fn extract_deterministic_candidates(
    turns: &[ConversationTurn],
    base_tags: &[String],
) -> Vec<ExtractedFactCandidate> {
    let mut out = Vec::new();
    for (idx, turn) in turns.iter().enumerate() {
        let (redacted, _) = redact_credentials(&turn.content);
        let turn_sha = sha256_hex_str(&format!(
            "{}:{}:{}",
            turn.role,
            turn.timestamp.unwrap_or(0),
            redacted
        ));
        for sentence in split_candidate_sentences(&redacted) {
            if is_filler_statement(&turn.role, &sentence) {
                continue;
            }
            let lower = sentence.to_ascii_lowercase();
            let valid_from = parse_iso_date_to_unix(&sentence).or(turn.timestamp);
            out.push(ExtractedFactCandidate {
                content: sentence.clone(),
                kind: classify_sentence_kind(&lower),
                valid_from,
                valid_to: None,
                tags: extract_inline_tags(&sentence, base_tags),
                turn_index: idx,
                role: turn.role.clone(),
                turn_timestamp: turn.timestamp,
                turn_sha256: turn_sha.clone(),
            });
        }
    }
    out
}

pub fn parse_slm_json_candidates(
    raw_json: &str,
    turns: &[ConversationTurn],
    base_tags: &[String],
) -> Option<Vec<ExtractedFactCandidate>> {
    let trimmed = raw_json.trim();
    let json_slice = if let (Some(a), Some(b)) = (trimmed.find('['), trimmed.rfind(']')) {
        &trimmed[a..=b]
    } else {
        return None;
    };
    let arr: Vec<serde_json::Value> = serde_json::from_str(json_slice).ok()?;
    let mut out = Vec::new();
    for item in arr {
        let raw_content = item.get("content").and_then(|v| v.as_str())?.trim();
        if raw_content.len() < 8 {
            continue;
        }
        let (content, _) = redact_credentials(raw_content);
        let turn_index = item
            .get("turn_index")
            .and_then(|v| v.as_u64())
            .map(|u| (u as usize).min(turns.len().saturating_sub(1)))
            .unwrap_or(0);
        let turn = turns.get(turn_index);
        let role = turn.map(|t| t.role.clone()).unwrap_or_else(|| "user".into());
        let turn_ts = turn.and_then(|t| t.timestamp);
        let kind_str = item.get("kind").and_then(|v| v.as_str()).unwrap_or("fact");
        let kind = MemoryKind::from_str_lossy(kind_str);
        let valid_from = item
            .get("valid_from")
            .and_then(|v| v.as_i64())
            .or_else(|| parse_iso_date_to_unix(&content))
            .or(turn_ts);
        let turn_sha = sha256_hex_str(&format!("{role}:{}:{content}", turn_ts.unwrap_or(0)));
        out.push(ExtractedFactCandidate {
            tags: extract_inline_tags(&content, base_tags),
            content,
            kind,
            valid_from,
            valid_to: item.get("valid_to").and_then(|v| v.as_i64()),
            turn_index,
            role,
            turn_timestamp: turn_ts,
            turn_sha256: turn_sha,
        });
    }
    if out.is_empty() { None } else { Some(out) }
}
