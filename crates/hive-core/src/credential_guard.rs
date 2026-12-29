use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

pub const REDACTED_TOKEN: &str = "[REDACTED CREDENTIAL]";
pub const MAX_PERCENT_DECODE_DEPTH: usize = 4;

fn served_only_patterns() -> &'static [Regex] {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            Regex::new(
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            )
            .unwrap(),
            Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$").unwrap(),
            Regex::new(
                r"(?s)-----BEGIN PGP PRIVATE KEY BLOCK-----.*?-----END PGP PRIVATE KEY BLOCK-----",
            )
            .unwrap(),
            Regex::new(r"(?s)-----BEGIN PGP PRIVATE KEY BLOCK-----.*$").unwrap(),
            Regex::new(
                r"(?i)Authorization\s*:\s*(?:Bearer|Basic|Token|Bot)\s+[A-Za-z0-9._~+/=-]{8,}",
            )
            .unwrap(),
            Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}").unwrap(),
            Regex::new(
                r"(?i)(?:https?|ftp|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp)://[^/\s:@]{1,128}:[^/\s@]{4,256}@",
            )
            .unwrap(),
            Regex::new(
                r#"(?i)(?:\*\*)?(?:api[_-]?key|api[_-]?secret|access[_-]?token|refresh[_-]?token|client[_-]?secret|secret[_-]?key|secret[_-]?token|private[_-]?key|password|passwd|db[_-]?password|auth[_-]?token|webhook[_-]?secret|signing[_-]?secret|ed25519[_-]?secret[_-]?key)(?:\*\*)?\s*[:=]\s*["']?[A-Za-z0-9._~+/=-]{16,}["']?"#,
            )
            .unwrap(),
        ]
    })
}

fn credential_patterns() -> &'static [Regex] {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b").unwrap(),
            Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b").unwrap(),
            Regex::new(r"\bhive_ent_[A-Za-z0-9_-]{16,}\b").unwrap(),
            Regex::new(r"\bsk-(?:proj-|ant-|or-|live-|test-)?[A-Za-z0-9_-]{16,}\b").unwrap(),
            Regex::new(r"\bxai-[A-Za-z0-9_-]{16,}\b").unwrap(),
            Regex::new(r"\bwhsec_[A-Za-z0-9_-]{16,}\b").unwrap(),
            Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b").unwrap(),
            Regex::new(r"\bglpat-[A-Za-z0-9_-]{16,}\b").unwrap(),
            Regex::new(r"\bhf_[A-Za-z0-9]{20,}\b").unwrap(),
            Regex::new(r"\bnpm_[A-Za-z0-9]{20,}\b").unwrap(),
            Regex::new(r"\bgsk_[A-Za-z0-9]{20,}\b").unwrap(),
            Regex::new(r"\bya29\.[A-Za-z0-9._-]{20,}\b").unwrap(),
            Regex::new(r"\bAIza[0-9A-Za-z_-]{30,}\b").unwrap(),
            Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            Regex::new(
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\b",
            )
            .unwrap(),
            Regex::new(r"(?i)\b(?:ed25519_secret_key|private_key_hex)\s*[:=]\s*\S+").unwrap(),
        ]
    })
}

fn credential_key_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:x[-_])?(?:.*[-_])?(?:api[-_]?key|api[-_]?secret|access[-_]?token|refresh[-_]?token|auth[-_]?token|client[-_]?secret|secret[-_]?key|secret[-_]?access[-_]?key|private[-_]?key|password|passwd|webhook[-_]?secret|signing[-_]?secret|authorization|bearer[-_]?token)$",
        )
        .unwrap()
    })
}

fn is_hex_digit(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Decodes one layer of ASCII `%XX` percent-escapes, tracking for each output byte
/// the `[orig_start, orig_end)` byte span in the input string.
fn decode_percent_once(input: &str, input_spans: &[(usize, usize)]) -> (String, Vec<(usize, usize)>, bool) {
    let bytes = input.as_bytes();
    let mut out_bytes = Vec::with_capacity(bytes.len());
    let mut out_spans = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut decoded_any = false;

    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && is_hex_digit(bytes[i + 1])
            && is_hex_digit(bytes[i + 2])
        {
            let val = (hex_val(bytes[i + 1]) << 4) | hex_val(bytes[i + 2]);
            if val <= 0x7F {
                let start = input_spans[i].0;
                let end = input_spans[i + 2].1;
                out_bytes.push(val);
                out_spans.push((start, end));
                i += 3;
                decoded_any = true;
                continue;
            }
        }
        out_bytes.push(bytes[i]);
        out_spans.push(input_spans[i]);
        i += 1;
    }

    let decoded = String::from_utf8(out_bytes).unwrap_or_else(|_| input.to_string());
    (decoded, out_spans, decoded_any)
}

fn find_first_ascii_percent_escape(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' && is_hex_digit(bytes[i + 1]) && is_hex_digit(bytes[i + 2]) {
            let val = (hex_val(bytes[i + 1]) << 4) | hex_val(bytes[i + 2]);
            if val <= 0x7F {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn collect_spans_in_layer(text: &str, spans: &[(usize, usize)], out: &mut Vec<(usize, usize)>) {
    for re in served_only_patterns().iter().chain(credential_patterns().iter()) {
        for m in re.find_iter(text) {
            if m.start() < spans.len() && m.end() > m.start() && m.end() <= spans.len() {
                let orig_start = spans[m.start()].0;
                let orig_end = spans[m.end() - 1].1;
                out.push((orig_start, orig_end));
            }
        }
    }
}

fn merge_spans(mut spans: Vec<(usize, usize)>, len: usize) -> Vec<(usize, usize)> {
    if spans.is_empty() {
        return spans;
    }
    spans.sort_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (s, e) in spans {
        let s = s.min(len);
        let e = e.min(len);
        if s >= e {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

fn find_credential_spans(input: &str) -> Vec<(usize, usize)> {
    let len = input.len();
    if len == 0 {
        return Vec::new();
    }
    let mut current = input.to_string();
    let mut current_spans: Vec<(usize, usize)> = (0..len).map(|i| (i, i + 1)).collect();
    let mut raw_hits: Vec<(usize, usize)> = Vec::new();

    collect_spans_in_layer(&current, &current_spans, &mut raw_hits);

    let mut depth = 0;
    while depth < MAX_PERCENT_DECODE_DEPTH {
        let (next, next_spans, changed) = decode_percent_once(&current, &current_spans);
        if !changed {
            break;
        }
        current = next;
        current_spans = next_spans;
        depth += 1;
        collect_spans_in_layer(&current, &current_spans, &mut raw_hits);
    }

    // Fail-closed defense: if ASCII %XX escapes STILL remain after MAX_PERCENT_DECODE_DEPTH,
    // redact from the start of the offending line in the original source to EOF so nested
    // percent-encoding cannot smuggle credentials past the scanner.
    if depth == MAX_PERCENT_DECODE_DEPTH {
        if let Some(pos) = find_first_ascii_percent_escape(&current) {
            if pos < current_spans.len() {
                let orig_pos = current_spans[pos].0;
                let line_start = input[..orig_pos].rfind('\n').map(|idx| idx + 1).unwrap_or(0);
                raw_hits.push((line_start, len));
            }
        }
    }

    merge_spans(raw_hits, len)
}

/// Returns true if `text` contains any secret/credential (including percent-encoded payloads
/// or suspiciously deep >4-layer percent-encoding).
pub fn contains_secret(text: &str) -> bool {
    !find_credential_spans(text).is_empty()
}

/// Redacts all detected credentials in `text`, replacing each merged span with
/// `[REDACTED CREDENTIAL]`. Never mutates the original string.
/// Returns `(redacted_text, redaction_count)`.
pub fn redact_credentials(text: &str) -> (String, usize) {
    let spans = find_credential_spans(text);
    if spans.is_empty() {
        return (text.to_string(), 0);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut count = 0usize;
    for (s, e) in spans {
        let mut safe_s = s.min(text.len());
        while safe_s > cursor && !text.is_char_boundary(safe_s) {
            safe_s -= 1;
        }
        let mut safe_e = e.min(text.len());
        while safe_e < text.len() && !text.is_char_boundary(safe_e) {
            safe_e += 1;
        }
        if safe_s > cursor {
            out.push_str(&text[cursor..safe_s]);
        }
        out.push_str(REDACTED_TOKEN);
        cursor = safe_e;
        count += 1;
    }
    if cursor < text.len() {
        out.push_str(&text[cursor..]);
    }
    (out, count)
}

/// Convenience helper returning only the redacted string.
pub fn redact_for_serving(text: &str) -> String {
    redact_credentials(text).0
}

/// Recursively redacts credentials in JSON values, including sensitive key names.
pub fn redact_json_value(value: &Value) -> (Value, usize) {
    match value {
        Value::String(s) => {
            let (clean, count) = redact_credentials(s);
            (Value::String(clean), count)
        }
        Value::Array(items) => {
            let mut total = 0;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (v, c) = redact_json_value(item);
                total += c;
                out.push(v);
            }
            (Value::Array(out), total)
        }
        Value::Object(map) => {
            let mut total = 0;
            let mut out = Map::with_capacity(map.len());
            let mut redacted_key_counter = 0usize;
            for (k, v) in map {
                if credential_key_name_re().is_match(k) {
                    let is_non_empty = match v {
                        Value::String(s) => !s.trim().is_empty(),
                        Value::Null => false,
                        _ => true,
                    };
                    if is_non_empty {
                        redacted_key_counter += 1;
                        total += 1;
                        let new_key = if redacted_key_counter == 1 {
                            REDACTED_TOKEN.to_string()
                        } else {
                            format!("{REDACTED_TOKEN} ({redacted_key_counter})")
                        };
                        out.insert(new_key, Value::String(REDACTED_TOKEN.to_string()));
                        continue;
                    }
                }
                let (clean_val, c) = redact_json_value(v);
                total += c;
                out.insert(k.clone(), clean_val);
            }
            (Value::Object(out), total)
        }
        other => (other.clone(), 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_private_keys() {
        let input = "Use token ghp_1234567890abcdefghij123456 and key AKIAIOSFODNN7EXAMPLE here.";
        let (clean, count) = redact_credentials(input);
        assert_eq!(count, 2);
        assert!(!clean.contains("ghp_"));
        assert!(!clean.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(clean.contains(REDACTED_TOKEN));

        let pem = format!(
            "Header\n-----{} RSA {}-----\nMIIEpAIBAAKCAQEA...",
            "BEGIN", "PRIVATE KEY"
        );
        let (clean_pem, pem_count) = redact_credentials(&pem);
        assert_eq!(pem_count, 1);
        assert!(clean_pem.starts_with("Header\n[REDACTED CREDENTIAL]"));
    }

    #[test]
    fn defends_against_iterative_percent_encoding_and_fails_closed_past_depth_4() {
        // Double-encoded GitHub PAT: ghp_ -> %2567hp_...
        let single_enc = "token=%67%68%70%5F1234567890abcdefghij123456";
        assert!(contains_secret(single_enc));
        let (clean, count) = redact_credentials(single_enc);
        assert!(count >= 1);
        assert!(!clean.contains("1234567890abcdefghij123456"));

        // Depth-5 percent encoding must fail closed from the offending line to EOF.
        let deep = "safe line\n%252525252541 secret payload";
        assert!(contains_secret(deep));
        let (clean_deep, _) = redact_credentials(deep);
        assert!(clean_deep.starts_with("safe line\n"));
        assert!(!clean_deep.contains("secret payload"));
    }

    #[test]
    fn redacts_json_credential_keys_deterministically() {
        let payload = serde_json::json!({
            "api_key": "shortval",
            "password": "my-password",
            "safe_note": "hello world"
        });
        let (clean, count) = redact_json_value(&payload);
        assert_eq!(count, 2);
        assert_eq!(clean["safe_note"], "hello world");
        assert!(clean.get("api_key").is_none());
        assert!(clean.get("password").is_none());
    }
}
