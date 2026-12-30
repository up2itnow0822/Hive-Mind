mod egress_guard;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::Arc;

use hive_core::{
    CachedEmbedder, CrossEncoderReranker, Embedder, HiveStore, LocalHashEmbedder,
    OnnxCrossEncoder, OnnxNeuralEmbedder,
};
use serde::Deserialize;

pub use egress_guard::ModelEgressGuard;
pub(crate) use egress_guard::{build_pooled_http_client, is_loopback_endpoint, run_pooled_async};

#[derive(Deserialize)]
struct OpenAiEmbedResponse {
    data: Vec<OpenAiEmbedItem>,
}

#[derive(Deserialize)]
struct OpenAiEmbedItem {
    embedding: Vec<f32>,
}

/// Pooled, governed OpenAI-compatible Embeddings adapter (`text-embedding-3-small`, `qwen3-embedding`, etc.).
pub struct OpenAiEmbedder {
    api_key: String,
    model: String,
    model_id: String,
    base_url: String,
    dim: usize,
    client: reqwest::Client,
    egress: ModelEgressGuard,
    fallback: LocalHashEmbedder,
}

impl OpenAiEmbedder {
    #[cfg(test)]
    pub fn new(
        api_key: impl Into<String>,
        model: impl Into<String>,
        base_url: impl Into<String>,
        dim: usize,
    ) -> Self {
        Self::with_egress(
            api_key,
            model,
            base_url,
            dim,
            ModelEgressGuard::new(hive_core::FederationPolicy::local_only(), None, false),
        )
    }

    pub fn with_egress(
        api_key: impl Into<String>,
        model: impl Into<String>,
        base_url: impl Into<String>,
        dim: usize,
        egress: ModelEgressGuard,
    ) -> Self {
        let d = dim.max(16);
        let m = model.into();
        let model_id = format!("openai:{m}:{d}");
        Self {
            api_key: api_key.into(),
            model: m,
            model_id,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            dim: d,
            client: build_pooled_http_client(10),
            egress,
            fallback: LocalHashEmbedder::new(d),
        }
    }

    fn fetch_batch(&self, texts: &[&str]) -> Option<Vec<Vec<f32>>> {
        let url = format!("{}/v1/embeddings", self.base_url);
        let body = if texts.len() == 1 {
            serde_json::json!({ "model": self.model, "input": texts[0], "dimensions": self.dim })
        } else {
            serde_json::json!({ "model": self.model, "input": texts, "dimensions": self.dim })
        };
        let resp = run_pooled_async(self.egress.post_json(
            &self.client,
            &url,
            "remote_embed_openai",
            &self.model,
            Some(&self.api_key),
            &body,
        ))?;
        if !resp.status().is_success() {
            return None;
        }
        let parsed: OpenAiEmbedResponse = run_pooled_async(resp.json()).ok()?;
        if parsed.data.len() != texts.len() {
            return None;
        }
        let mut out = Vec::with_capacity(parsed.data.len());
        for item in parsed.data {
            let mut vec = item.embedding;
            normalize(&mut vec);
            out.push(vec);
        }
        Some(out)
    }
}

impl Embedder for OpenAiEmbedder {
    fn dim(&self) -> usize { self.dim }
    fn model_id(&self) -> &str { &self.model_id }

    fn embed(&self, text: &str) -> Vec<f32> {
        self.fetch_batch(&[text])
            .and_then(|mut v| v.pop())
            .unwrap_or_else(|| self.fallback.embed(text))
    }

    fn embed_batch(&self, texts: &[&str]) -> Vec<Vec<f32>> {
        if texts.is_empty() {
            return Vec::new();
        }
        self.fetch_batch(texts)
            .unwrap_or_else(|| texts.iter().map(|t| self.fallback.embed(t)).collect())
    }
}

#[derive(Deserialize)]
struct OllamaEmbedLegacyResp {
    embedding: Vec<f32>,
}

#[derive(Deserialize)]
struct OllamaEmbedBatchResp {
    embeddings: Vec<Vec<f32>>,
}

/// Pooled, governed Ollama Embeddings adapter (`nomic-embed-text`, `all-minilm`, `qwen3-embedding`).
pub struct OllamaEmbedder {
    base_url: String,
    model: String,
    model_id: String,
    dim: usize,
    client: reqwest::Client,
    egress: ModelEgressGuard,
    fallback: LocalHashEmbedder,
}

impl OllamaEmbedder {
    #[cfg(test)]
    pub fn new(base_url: impl Into<String>, model: impl Into<String>, dim: usize) -> Self {
        Self::with_egress(
            base_url,
            model,
            dim,
            ModelEgressGuard::new(hive_core::FederationPolicy::local_only(), None, false),
        )
    }

    pub fn with_egress(
        base_url: impl Into<String>,
        model: impl Into<String>,
        dim: usize,
        egress: ModelEgressGuard,
    ) -> Self {
        let d = dim.max(16);
        let m = model.into();
        let model_id = format!("ollama:{m}:{d}");
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            model: m,
            model_id,
            dim: d,
            client: build_pooled_http_client(15),
            egress,
            fallback: LocalHashEmbedder::new(d),
        }
    }

    fn fetch_batch(&self, texts: &[&str]) -> Option<Vec<Vec<f32>>> {
        let batch_url = format!("{}/api/embed", self.base_url);
        let body = serde_json::json!({ "model": self.model, "input": texts });
        if let Some(parsed) = self.request_batch_response(&batch_url, &body, texts.len()) {
            return Some(parsed);
        }
        if texts.len() == 1 {
            return self.fetch_legacy_single(texts[0]).map(|v| vec![v]);
        }
        None
    }

    fn request_batch_response(
        &self,
        batch_url: &str,
        body: &serde_json::Value,
        expected: usize,
    ) -> Option<Vec<Vec<f32>>> {
        let resp = run_pooled_async(self.egress.post_json(
            &self.client,
            batch_url,
            "remote_embed_ollama",
            &self.model,
            None,
            body,
        ))?;
        if !resp.status().is_success() {
            return None;
        }
        let parsed: OllamaEmbedBatchResp = run_pooled_async(resp.json()).ok()?;
        if parsed.embeddings.len() != expected {
            return None;
        }
        let mut out = Vec::with_capacity(parsed.embeddings.len());
        for mut v in parsed.embeddings {
            if v.is_empty() {
                return None;
            }
            normalize(&mut v);
            out.push(v);
        }
        Some(out)
    }

    fn fetch_legacy_single(&self, text: &str) -> Option<Vec<f32>> {
        let url = format!("{}/api/embeddings", self.base_url);
        let body = serde_json::json!({ "model": self.model, "prompt": text });
        let resp = run_pooled_async(self.egress.post_json(
            &self.client,
            &url,
            "remote_embed_ollama",
            &self.model,
            None,
            &body,
        ))?;
        if !resp.status().is_success() {
            return None;
        }
        let parsed: OllamaEmbedLegacyResp = run_pooled_async(resp.json()).ok()?;
        let mut vec = parsed.embedding;
        if vec.is_empty() {
            return None;
        }
        normalize(&mut vec);
        Some(vec)
    }
}

impl Embedder for OllamaEmbedder {
    fn dim(&self) -> usize { self.dim }
    fn model_id(&self) -> &str { &self.model_id }

    fn embed(&self, text: &str) -> Vec<f32> {
        self.fetch_batch(&[text])
            .and_then(|mut v| v.pop())
            .unwrap_or_else(|| self.fallback.embed(text))
    }

    fn embed_batch(&self, texts: &[&str]) -> Vec<Vec<f32>> {
        if texts.is_empty() {
            return Vec::new();
        }
        self.fetch_batch(texts)
            .unwrap_or_else(|| texts.iter().map(|t| self.fallback.embed(t)).collect())
    }
}

fn infer_ollama_dim(model: &str) -> usize {
    let lower = model.to_ascii_lowercase();
    if lower.contains("minilm") || lower.contains("bge-small") {
        384
    } else if lower.contains("bge-m3") || lower.contains("bge-large") || lower.contains("qwen3") {
        1024
    } else {
        768
    }
}

/// Resolves `--embedder` spec (`onnx:<model>`, `ollama:<model>`, `openai:<model>`, `local`, `hash`).
pub fn build_embedder(
    spec: &str,
    openai_base_url: &str,
    ollama_base_url: &str,
    db_path: Option<&Path>,
    egress: ModelEgressGuard,
) -> Arc<dyn Embedder> {
    let cache_store = db_path.and_then(|p| HiveStore::open(p).ok()).map(Arc::new);
    let trimmed = spec.trim();

    if trimmed.eq_ignore_ascii_case("onnx") || trimmed.starts_with("onnx:") {
        match OnnxNeuralEmbedder::from_spec(trimmed, None) {
            Ok(onnx) => {
                if let Some(s) = cache_store { onnx.attach_store(s); }
                tracing::info!(model = %onnx.model_id(), dim = onnx.dim(), "using embedded OnnxNeuralEmbedder");
                return Arc::new(onnx);
            }
            Err(e) => {
                tracing::warn!(spec = %trimmed, error = %e, "ONNX embedder init failed; falling back to LocalHashEmbedder");
            }
        }
    } else if trimmed.eq_ignore_ascii_case("openai") || trimmed.starts_with("openai:") {
        let model = trimmed.strip_prefix("openai:").filter(|m| !m.is_empty()).unwrap_or("text-embedding-3-small");
        if let Ok(key) = std::env::var("OPENAI_API_KEY") {
            if !key.trim().is_empty() {
                tracing::info!(model = %model, "using governed pooled OpenAiEmbedder");
                let cached = CachedEmbedder::new(
                    OpenAiEmbedder::with_egress(key, model, openai_base_url, 1536, egress),
                    16_384,
                );
                if let Some(s) = cache_store { cached.attach_store(s); }
                return Arc::new(cached);
            }
        }
        tracing::warn!("OPENAI_API_KEY not set; falling back to LocalHashEmbedder");
    } else if trimmed.eq_ignore_ascii_case("ollama") || trimmed.starts_with("ollama:") {
        let model = trimmed.strip_prefix("ollama:").filter(|m| !m.is_empty()).unwrap_or("nomic-embed-text");
        let dim = infer_ollama_dim(model);
        tracing::info!(model = %model, url = %ollama_base_url, dim, "using pooled OllamaEmbedder");
        let cached = CachedEmbedder::new(
            OllamaEmbedder::with_egress(ollama_base_url, model, dim, egress),
            16_384,
        );
        if let Some(s) = cache_store { cached.attach_store(s); }
        return Arc::new(cached);
    }
    Arc::new(LocalHashEmbedder::default())
}

pub fn build_reranker(spec: &str) -> Option<Arc<dyn CrossEncoderReranker>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("off") {
        return None;
    }
    match OnnxCrossEncoder::from_spec(trimmed, None) {
        Ok(ce) => {
            tracing::info!(model = %ce.model_id(), "using embedded OnnxCrossEncoder");
            Some(Arc::new(ce))
        }
        Err(e) => {
            tracing::warn!(spec = %trimmed, error = %e, "ONNX cross-encoder init failed; disabled");
            None
        }
    }
}

fn normalize(v: &mut [f32]) {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-8 {
        let inv = 1.0 / norm;
        for x in v.iter_mut() { *x *= inv; }
    }
}
