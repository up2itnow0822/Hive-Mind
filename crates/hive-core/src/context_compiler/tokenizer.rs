use std::sync::OnceLock;

use tiktoken_rs::{cl100k_base, CoreBPE};

pub const TOKENIZER_NAME: &str = "tiktoken_cl100k_base";

fn bpe_encoder() -> Option<&'static CoreBPE> {
    static BPE: OnceLock<Option<CoreBPE>> = OnceLock::new();
    BPE.get_or_init(|| cl100k_base().ok()).as_ref()
}

/// Counts exact OpenAI `cl100k_base` BPE tokens (falling back to `ceil(chars/4)` only if BPE init fails).
pub fn count_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    if let Some(bpe) = bpe_encoder() {
        bpe.encode_ordinary(text).len()
    } else {
        text.chars().count().div_ceil(4)
    }
}

/// Truncates `text` cleanly at a sentence or token boundary so `count_tokens(&result) <= max_tokens`.
pub fn truncate_to_token_budget(text: &str, max_tokens: usize) -> String {
    if max_tokens == 0 || text.is_empty() {
        return String::new();
    }
    if count_tokens(text) <= max_tokens {
        return text.to_string();
    }
    if let Some(bpe) = bpe_encoder() {
        let mut tokens = bpe.encode_ordinary(text);
        if tokens.len() <= max_tokens {
            return text.to_string();
        }
        tokens.truncate(max_tokens);
        if let Ok(decoded) = bpe.decode(tokens) {
            return snap_to_sentence_or_word(&decoded);
        }
    }
    let char_cap = max_tokens.saturating_mul(4);
    let prefix: String = text.chars().take(char_cap).collect();
    snap_to_sentence_or_word(&prefix)
}

fn snap_to_sentence_or_word(s: &str) -> String {
    let trimmed = s.trim_end();
    if trimmed.len() <= 24 {
        return trimmed.to_string();
    }
    if let Some(idx) = trimmed.rfind(['.', '!', '?', '\n']) {
        if idx >= trimmed.len() / 2 {
            return trimmed[..=idx].trim_end().to_string();
        }
    }
    if let Some(idx) = trimmed.rfind(char::is_whitespace) {
        if idx >= trimmed.len() * 2 / 3 {
            return trimmed[..idx].trim_end().to_string();
        }
    }
    trimmed.to_string()
}
