use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fastembed::{
    EmbeddingModel, RerankInitOptions, RerankerModel, TextEmbedding, TextInitOptions, TextRerank,
};

use crate::embeddings::{normalize_l2, CrossEncoderReranker, Embedder};
use crate::engram::sha256_hex_str;
use crate::neural_cache::LruVecCache;
use crate::store::HiveStore;
use crate::types::{HiveError, HiveResult};

const DEFAULT_LRU_CAPACITY: usize = 16_384;

pub fn default_model_cache_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("HIVE_MODEL_CACHE_DIR") {
        let t = env_dir.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".hive-mind").join("models");
    }
    PathBuf::from(".hive-mind-models")
}

/// Embedded local ONNX Runtime neural text embedder (Apache 2.0 / MIT weights, zero external API calls).
pub struct OnnxNeuralEmbedder {
    model_id: String,
    dim: usize,
    model: Mutex<TextEmbedding>,
    lru: Mutex<LruVecCache>,
    store: Mutex<Option<Arc<HiveStore>>>,
}

pub fn parse_onnx_embedding_spec(spec: &str) -> Option<(EmbeddingModel, &'static str, usize)> {
    let norm = spec.trim().to_ascii_lowercase();
    let name = norm.strip_prefix("onnx:").unwrap_or(&norm);
    match name {
        "" | "default" | "bge-small" | "bge-small-en-v1.5" | "bge-small-en-v1.5-q" => {
            Some((EmbeddingModel::BGESmallENV15Q, "onnx:bge-small-en-v1.5", 384))
        }
        "bge-small-en-v1.5-fp32" => {
            Some((EmbeddingModel::BGESmallENV15, "onnx:bge-small-en-v1.5-fp32", 384))
        }
        "bge-base" | "bge-base-en-v1.5" | "bge-base-en-v1.5-q" => {
            Some((EmbeddingModel::BGEBaseENV15Q, "onnx:bge-base-en-v1.5", 768))
        }
        "nomic" | "nomic-embed-text-v1.5" | "nomic-embed-text-v1.5-q" => {
            Some((EmbeddingModel::NomicEmbedTextV15Q, "onnx:nomic-embed-text-v1.5", 768))
        }
        "all-minilm" | "all-minilm-l6-v2" | "minilm" => {
            Some((EmbeddingModel::AllMiniLML6V2Q, "onnx:all-minilm-l6-v2", 384))
        }
        "bge-m3" => Some((EmbeddingModel::BGEM3, "onnx:bge-m3", 1024)),
        _ => None,
    }
}

impl OnnxNeuralEmbedder {
    pub fn from_spec(spec: &str, cache_dir: Option<PathBuf>) -> HiveResult<Self> {
        let (variant, canonical, dim) = parse_onnx_embedding_spec(spec).ok_or_else(|| {
            HiveError::InvalidTransition(format!(
                "unsupported onnx embedding model '{spec}'; expected bge-small-en-v1.5, nomic-embed-text-v1.5, all-minilm-l6-v2, or bge-m3"
            ))
        })?;
        let dir = cache_dir.unwrap_or_else(default_model_cache_dir);
        let opts = TextInitOptions::new(variant)
            .with_cache_dir(dir)
            .with_max_length(256)
            .with_show_download_progress(false);
        let model = TextEmbedding::try_new(opts)
            .map_err(|e| HiveError::Storage(format!("failed to initialize {canonical}: {e}")))?;
        Ok(Self {
            model_id: canonical.to_string(),
            dim,
            model: Mutex::new(model),
            lru: Mutex::new(LruVecCache::new(DEFAULT_LRU_CAPACITY)),
            store: Mutex::new(None),
        })
    }

    pub fn default_bge_small() -> HiveResult<Self> {
        Self::from_spec("onnx:bge-small-en-v1.5", None)
    }

    pub fn attach_store(&self, store: Arc<HiveStore>) {
        if let Ok(mut guard) = self.store.lock() {
            *guard = Some(store);
        }
    }

    fn cache_key(&self, text: &str) -> String {
        sha256_hex_str(&format!("{}\x1f{}", self.model_id, text))
    }

    fn lookup_cached(&self, key: &str) -> Option<Vec<f32>> {
        if let Ok(lru) = self.lru.lock() {
            if let Some(v) = lru.get(key) {
                return Some(v);
            }
        }
        let store_opt = self.store.lock().ok().and_then(|g| g.clone());
        if let Some(store) = store_opt {
            if let Ok(Some(v)) = store.get_cached_embedding(&self.model_id, key) {
                if let Ok(mut lru) = self.lru.lock() {
                    lru.insert(key.to_string(), v.clone());
                }
                return Some(v);
            }
        }
        None
    }

    fn store_cached(&self, key: String, vec: &[f32]) {
        if let Ok(mut lru) = self.lru.lock() {
            lru.insert(key.clone(), vec.to_vec());
        }
        let store_opt = self.store.lock().ok().and_then(|g| g.clone());
        if let Some(store) = store_opt {
            let _ = store.put_cached_embedding(&self.model_id, &key, vec);
        }
    }

    fn format_document(&self, text: &str) -> String {
        if self.model_id.contains("nomic-embed") && !text.starts_with("search_document:") && !text.starts_with("search_query:") {
            format!("search_document: {text}")
        } else {
            text.to_string()
        }
    }

    fn run_onnx_batch(&self, texts: &[&str]) -> Vec<Vec<f32>> {
        let owned: Vec<String> = texts.iter().map(|t| (*t).to_string()).collect();
        let Ok(mut guard) = self.model.lock() else {
            return texts.iter().map(|_| vec![0.0_f32; self.dim]).collect();
        };
        match guard.embed(owned, None) {
            Ok(mut vecs) => {
                for v in &mut vecs {
                    normalize_l2(v);
                }
                vecs
            }
            Err(e) => {
                tracing::warn!(model = %self.model_id, error = %e, "ONNX embed inference failed");
                texts.iter().map(|_| vec![0.0_f32; self.dim]).collect()
            }
        }
    }
}

impl Embedder for OnnxNeuralEmbedder {
    fn dim(&self) -> usize {
        self.dim
    }

    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn embed(&self, text: &str) -> Vec<f32> {
        let formatted = self.format_document(text);
        let key = self.cache_key(&formatted);
        if let Some(hit) = self.lookup_cached(&key) {
            return hit;
        }
        let vec = self
            .run_onnx_batch(&[formatted.as_str()])
            .into_iter()
            .next()
            .unwrap_or_else(|| vec![0.0_f32; self.dim]);
        self.store_cached(key, &vec);
        vec
    }

    fn embed_query(&self, text: &str) -> Vec<f32> {
        let prefixed = if self.model_id.contains("bge-small") {
            format!("Represent this sentence for searching relevant passages: {text}")
        } else if self.model_id.contains("nomic-embed") {
            format!("search_query: {text}")
        } else {
            return self.embed(text);
        };
        let key = self.cache_key(&prefixed);
        if let Some(hit) = self.lookup_cached(&key) {
            return hit;
        }
        let vec = self
            .run_onnx_batch(&[prefixed.as_str()])
            .into_iter()
            .next()
            .unwrap_or_else(|| vec![0.0_f32; self.dim]);
        self.store_cached(key, &vec);
        vec
    }

    fn embed_batch(&self, texts: &[&str]) -> Vec<Vec<f32>> {
        let formatted: Vec<String> = texts.iter().map(|t| self.format_document(t)).collect();
        let mut out: Vec<Option<Vec<f32>>> = vec![None; texts.len()];
        let mut misses: Vec<(usize, String, &str)> = Vec::new();
        for (i, ft) in formatted.iter().enumerate() {
            let key = self.cache_key(ft);
            if let Some(hit) = self.lookup_cached(&key) {
                out[i] = Some(hit);
            } else {
                misses.push((i, key, ft.as_str()));
            }
        }
        if !misses.is_empty() {
            let miss_texts: Vec<&str> = misses.iter().map(|(_, _, t)| *t).collect();
            let computed = self.run_onnx_batch(&miss_texts);
            for ((idx, key, _), vec) in misses.into_iter().zip(computed.into_iter()) {
                self.store_cached(key, &vec);
                out[idx] = Some(vec);
            }
        }
        out.into_iter()
            .map(|opt| opt.unwrap_or_else(|| vec![0.0_f32; self.dim]))
            .collect()
    }
}

/// Optional embedded ONNX cross-encoder reranker (`bge-reranker-base` / `jina-reranker-v1-turbo-en`).
pub struct OnnxCrossEncoder {
    model_id: String,
    model: Mutex<TextRerank>,
}

impl OnnxCrossEncoder {
    pub fn from_spec(spec: &str, cache_dir: Option<PathBuf>) -> HiveResult<Self> {
        let norm = spec.trim().to_ascii_lowercase();
        let name = norm.strip_prefix("onnx:").unwrap_or(&norm);
        let (variant, canonical) = match name {
            "" | "default" | "bge-reranker-base" | "bge-reranker-small" => {
                (RerankerModel::BGERerankerBase, "onnx:bge-reranker-base")
            }
            "jina-reranker-v1-turbo-en" | "jina-turbo" => (
                RerankerModel::JINARerankerV1TurboEn,
                "onnx:jina-reranker-v1-turbo-en",
            ),
            "bge-reranker-v2-m3" => (RerankerModel::BGERerankerV2M3, "onnx:bge-reranker-v2-m3"),
            _ => {
                return Err(HiveError::InvalidTransition(format!(
                    "unsupported onnx reranker '{spec}'; expected bge-reranker-base, jina-reranker-v1-turbo-en, or bge-reranker-v2-m3"
                )));
            }
        };
        let dir = cache_dir.unwrap_or_else(default_model_cache_dir);
        let opts = RerankInitOptions::new(variant)
            .with_cache_dir(dir)
            .with_show_download_progress(false);
        let model = TextRerank::try_new(opts)
            .map_err(|e| HiveError::Storage(format!("failed to initialize {canonical}: {e}")))?;
        Ok(Self {
            model_id: canonical.to_string(),
            model: Mutex::new(model),
        })
    }
}

impl CrossEncoderReranker for OnnxCrossEncoder {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn rerank(&self, query: &str, documents: &[&str]) -> Vec<(usize, f32)> {
        if documents.is_empty() {
            return Vec::new();
        }
        let Ok(mut guard) = self.model.lock() else {
            return Vec::new();
        };
        let docs: Vec<String> = documents.iter().map(|d| (*d).to_string()).collect();
        match guard.rerank(query.to_string(), docs, false, None) {
            Ok(results) => {
                let mut out: Vec<(usize, f32)> = results
                    .into_iter()
                    .map(|r| {
                        let prob = 1.0 / (1.0 + (-r.score).exp());
                        (r.index, prob.clamp(0.0, 1.0))
                    })
                    .collect();
                out.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                out
            }
            Err(e) => {
                tracing::warn!(model = %self.model_id, error = %e, "ONNX cross-encoder rerank failed");
                Vec::new()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embeddings::cosine_f32;

    #[test]
    fn onnx_bge_small_ranks_zero_overlap_paraphrase_first() {
        let emb = OnnxNeuralEmbedder::default_bge_small().expect("bge-small-en-v1.5 must load");
        let q = emb.embed("dog running over green grass after a rabbit");
        let target = emb.embed("The canine bolted across the verdant meadow chasing a swift lagomorph.");
        let d1 = emb.embed("SQLite write-ahead log checkpoint configuration for durability.");
        let d2 = emb.embed("Kubernetes rolling deployment pod disruption budget specification.");
        let d3 = emb.embed("Quarterly revenue forecast for cloud infrastructure hardware.");
        let s_target = cosine_f32(&q, &target);
        let s1 = cosine_f32(&q, &d1);
        let s2 = cosine_f32(&q, &d2);
        let s3 = cosine_f32(&q, &d3);
        eprintln!("bge-small paraphrase={s_target:.4} d1={s1:.4} d2={s2:.4} d3={s3:.4}");
        assert!(
            s_target > s1 && s_target > s2 && s_target > s3,
            "zero-overlap paraphrase must rank #1: target={s_target} vs [{s1}, {s2}, {s3}]"
        );
    }
}
