use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::DEFAULT_EMBED_DIM;

/// Pluggable embedding interface (embedded ONNX neural default, local hash, or governed remote adapter).
pub trait Embedder: Send + Sync {
    fn dim(&self) -> usize;
    fn embed(&self, text: &str) -> Vec<f32>;

    /// Query-side embedding (applies official retrieval query prefix for asymmetric models like BGE/Nomic).
    fn embed_query(&self, text: &str) -> Vec<f32> {
        self.embed(text)
    }

    fn model_id(&self) -> &str {
        "local-hash"
    }

    fn embed_batch(&self, texts: &[&str]) -> Vec<Vec<f32>> {
        texts.iter().map(|t| self.embed(t)).collect()
    }
}

/// Optional local cross-encoder reranker fused over top-K recall candidates via RRF.
pub trait CrossEncoderReranker: Send + Sync {
    fn model_id(&self) -> &str;
    /// Returns `(doc_index, sigmoid_score_0_to_1)` sorted descending by relevance.
    fn rerank(&self, query: &str, documents: &[&str]) -> Vec<(usize, f32)>;
}

/// Scalar `int8`-quantized embedding for 4x smaller hot-arena memory and fast SIMD-friendly dot products.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantizedVec {
    pub values: Vec<i8>,
    pub scale: f32,
}

impl QuantizedVec {
    pub fn from_f32(v: &[f32]) -> Self {
        let max_abs = v
            .iter()
            .fold(0.0_f32, |acc, &x| acc.max(x.abs()))
            .max(1e-8);
        let scale = max_abs / 127.0;
        let inv = 1.0 / scale;
        let values = v
            .iter()
            .map(|&x| (x * inv).round().clamp(-127.0, 127.0) as i8)
            .collect();
        Self { values, scale }
    }

    pub fn dot(&self, other: &Self) -> f32 {
        let len = self.values.len().min(other.values.len());
        let mut acc: i32 = 0;
        for i in 0..len {
            acc += (self.values[i] as i32) * (other.values[i] as i32);
        }
        (acc as f32) * self.scale * other.scale
    }
}

/// Zero-dependency, deterministic feature-hashing embedder over tokens, bigrams, and char 3-grams.
/// Captures exact terms, multi-word phrases, and morphological variants in microseconds on CPU.
#[derive(Debug, Clone)]
pub struct LocalHashEmbedder {
    dim: usize,
}

impl Default for LocalHashEmbedder {
    fn default() -> Self {
        Self {
            dim: DEFAULT_EMBED_DIM,
        }
    }
}

impl LocalHashEmbedder {
    pub fn new(dim: usize) -> Self {
        Self { dim: dim.max(16) }
    }

    fn accumulate_feature(&self, vec: &mut [f32], feat: &str, weight: f32) {
        let mut hasher = Sha256::new();
        hasher.update(feat.as_bytes());
        let digest = hasher.finalize();
        let idx = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) as usize
            % self.dim;
        let sign = if digest[4] & 1 == 0 { 1.0_f32 } else { -1.0_f32 };
        vec[idx] += sign * weight;
    }
}

impl Embedder for LocalHashEmbedder {
    fn dim(&self) -> usize {
        self.dim
    }

    fn embed(&self, text: &str) -> Vec<f32> {
        let mut vec = vec![0.0_f32; self.dim];
        let tokens = tokenize(text);
        if tokens.is_empty() {
            return vec;
        }

        for (i, tok) in tokens.iter().enumerate() {
            // Unigram token gets strongest weight
            self.accumulate_feature(&mut vec, tok, 1.5);

            // Light morphological stem bridges inflections (retry/retrying/retries, fail/failures)
            let stem = light_stem(tok);
            if stem != *tok && stem.len() >= 3 {
                self.accumulate_feature(&mut vec, &format!("st:{stem}"), 1.1);
            } else {
                self.accumulate_feature(&mut vec, &format!("st:{tok}"), 0.7);
            }

            // Word bigrams preserve phrase semantics
            if i + 1 < tokens.len() {
                let bigram = format!("{}_{}", tok, tokens[i + 1]);
                self.accumulate_feature(&mut vec, &bigram, 0.95);
            }

            // Character 3-grams provide fuzzy / morphological matching
            let chars: Vec<char> = tok.chars().collect();
            if chars.len() >= 3 {
                for win in chars.windows(3) {
                    let gram: String = win.iter().collect();
                    self.accumulate_feature(&mut vec, &format!("c3:{gram}"), 0.32);
                }
            }
        }

        normalize_l2(&mut vec);
        vec
    }
}

/// Deterministic lightweight English suffix stemmer (zero external deps, O(len)).
pub fn light_stem(tok: &str) -> String {
    let s = tok;
    if s.len() <= 3 {
        return s.to_string();
    }
    for suffix in ["ation", "ition"] {
        if let Some(base) = s.strip_suffix(suffix) {
            if base.len() >= 3 {
                return base.to_string();
            }
        }
    }
    if let Some(base) = s.strip_suffix("ying") {
        if base.len() >= 3 {
            return format!("{base}y");
        }
    }
    if let Some(base) = s.strip_suffix("ing") {
        if base.len() >= 3 {
            return base.to_string();
        }
    }
    for suffix in ["ied", "ies"] {
        if let Some(base) = s.strip_suffix(suffix) {
            if base.len() >= 3 {
                return format!("{base}y");
            }
        }
    }
    if let Some(base) = s.strip_suffix("ed") {
        if base.len() >= 3 {
            return base.to_string();
        }
    }
    if let Some(base) = s.strip_suffix("ly") {
        if base.len() >= 4 {
            return base.to_string();
        }
    }
    if let Some(base) = s.strip_suffix("es") {
        if base.len() >= 3 {
            return base.to_string();
        }
    }
    if let Some(base) = s.strip_suffix('s') {
        if base.len() >= 3 && !base.ends_with('s') {
            return base.to_string();
        }
    }
    s.to_string()
}

fn split_camel_case(ident: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = ident.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        let prev = idx.checked_sub(1).map(|i| chars[i]);
        let next = chars.get(idx + 1).copied();
        let boundary = if let Some(p) = prev {
            (p.is_lowercase() && ch.is_uppercase())
                || (p.is_uppercase()
                    && ch.is_uppercase()
                    && next.map(|n| n.is_lowercase()).unwrap_or(false))
                || (p.is_alphabetic() && ch.is_ascii_digit())
                || (p.is_ascii_digit() && ch.is_alphabetic())
        } else {
            false
        };
        if boundary && !cur.is_empty() {
            parts.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        parts.push(cur.to_ascii_lowercase());
    }
    parts
}

pub fn tokenize(text: &str) -> Vec<String> {
    const STOPWORDS: &[&str] = &[
        "the", "and", "for", "that", "this", "with", "from", "are", "was", "were", "have", "has",
        "had", "not", "but", "you", "your", "our", "its", "into", "about", "when", "what", "where",
        "which", "will", "can", "could", "should", "would", "how", "why", "does", "did",
    ];
    let mut out = Vec::new();
    for raw in text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-') {
        let trimmed = raw.trim_matches(|c| c == '_' || c == '-');
        if trimmed.len() < 2 {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !STOPWORDS.contains(&lower.as_str()) {
            out.push(lower.clone());
        }
        if trimmed.contains('_') || trimmed.contains('-') {
            for seg in trimmed.split(|c| c == '_' || c == '-') {
                if seg.len() >= 2 {
                    for sub in split_camel_case(seg) {
                        if sub.len() >= 2 && sub != lower && !STOPWORDS.contains(&sub.as_str()) {
                            out.push(sub);
                        }
                    }
                }
            }
        } else {
            let camel_parts = split_camel_case(trimmed);
            if camel_parts.len() > 1 {
                for sub in camel_parts {
                    if sub.len() >= 2 && sub != lower && !STOPWORDS.contains(&sub.as_str()) {
                        out.push(sub);
                    }
                }
            }
        }
    }
    out
}

pub fn lexical_overlap(a: &str, b: &str) -> f32 {
    let expand = |s: &str| -> std::collections::HashSet<String> {
        let mut set = std::collections::HashSet::new();
        for tok in tokenize(s) {
            set.insert(light_stem(&tok));
        }
        set
    };
    let ta = expand(a);
    let tb = expand(b);
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count() as f32;
    let denom = (ta.len().min(tb.len()) as f32).max(1.0);
    (inter / denom).clamp(0.0, 1.0)
}

pub fn normalize_l2(v: &mut [f32]) {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-8 {
        let inv = 1.0 / norm;
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

pub fn cosine_f32(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len().min(b.len());
    if len == 0 {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut na = 0.0_f32;
    let mut nb = 0.0_f32;
    for i in 0..len {
        let x = a[i];
        let y = b[i];
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = (na * nb).sqrt();
    if denom < 1e-8 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similar_texts_score_higher_than_unrelated() {
        let emb = LocalHashEmbedder::default();
        let a = emb.embed("Kubernetes pod OOMKilled increase container memory limit");
        let b = emb.embed("Fix OOMKilled error in Kubernetes pod by raising memory limits");
        let c = emb.embed("Sourdough bread fermentation hydration recipe");
        assert!(cosine_f32(&a, &b) > cosine_f32(&a, &c) + 0.25);
    }

    #[test]
    fn int8_quantization_approximates_f32_cosine() {
        let emb = LocalHashEmbedder::default();
        let a = emb.embed("Rust async tokio actor message mailbox");
        let b = emb.embed("Rust tokio actor mailbox concurrency");
        let exact = cosine_f32(&a, &b);
        let qa = QuantizedVec::from_f32(&a);
        let qb = QuantizedVec::from_f32(&b);
        let approx = qa.dot(&qb);
        assert!((exact - approx).abs() < 0.06, "exact={exact} approx={approx}");
    }

    #[test]
    fn subtokenization_and_light_stemming_bridge_identifiers_and_inflections() {
        let toks = tokenize("HalfOpenCircuitBreaker proxy_read_timeout SQLITE_BUSY");
        assert!(toks.contains(&"circuit".to_string()));
        assert!(toks.contains(&"breaker".to_string()));
        assert!(toks.contains(&"timeout".to_string()));
        assert!(toks.contains(&"busy".to_string()));

        assert_eq!(light_stem("retries"), "retry");
        assert_eq!(light_stem("retrying"), "retry");
        assert_eq!(light_stem("errors"), "error");
        assert!(lexical_overlap("retrying serialized errors", "serialization error retries") >= 0.6);
    }
}
