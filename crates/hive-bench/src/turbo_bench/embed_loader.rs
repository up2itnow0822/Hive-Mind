use std::sync::Arc;
use std::time::Duration;

use hive_core::{
    default_model_cache_dir, CachedEmbedder, Embedder, HiveStore, LocalHashEmbedder,
    OnnxNeuralEmbedder,
};
use serde::Deserialize;

struct LoopbackOllamaEmbedder {
    model: String,
    model_id: String,
    dim: usize,
    client: reqwest::blocking::Client,
    fallback: LocalHashEmbedder,
}

#[derive(Deserialize)]
struct OllamaBatchResp {
    embeddings: Vec<Vec<f32>>,
}

impl LoopbackOllamaEmbedder {
    fn try_connect(model: &str, dim: usize) -> Option<Self> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()?;
        let resp = client
            .post("http://127.0.0.1:11434/api/embed")
            .json(&serde_json::json!({
                "model": model,
                "input": ["search_query: health probe"]
            }))
            .send()
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let parsed: OllamaBatchResp = resp.json().ok()?;
        let actual_dim = parsed.embeddings.first()?.len();
        if actual_dim < 16 {
            return None;
        }
        Some(Self {
            model: model.to_string(),
            model_id: format!("ollama:{model}"),
            dim: actual_dim.max(dim.min(actual_dim)),
            client,
            fallback: LocalHashEmbedder::new(actual_dim),
        })
    }

    fn format_doc(&self, text: &str) -> String {
        if self.model.contains("nomic")
            && !text.starts_with("search_document:")
            && !text.starts_with("search_query:")
        {
            format!("search_document: {text}")
        } else {
            text.to_string()
        }
    }

    fn fetch_batch(&self, inputs: &[String]) -> Option<Vec<Vec<f32>>> {
        let resp = self
            .client
            .post("http://127.0.0.1:11434/api/embed")
            .json(&serde_json::json!({
                "model": self.model,
                "input": inputs,
            }))
            .send()
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let mut parsed: OllamaBatchResp = resp.json().ok()?;
        if parsed.embeddings.len() != inputs.len() {
            return None;
        }
        for v in &mut parsed.embeddings {
            let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            if norm > 1e-8 {
                let inv = 1.0 / norm;
                for x in v.iter_mut() {
                    *x *= inv;
                }
            }
        }
        Some(parsed.embeddings)
    }
}

impl Embedder for LoopbackOllamaEmbedder {
    fn dim(&self) -> usize {
        self.dim
    }

    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn embed(&self, text: &str) -> Vec<f32> {
        let formatted = self.format_doc(text);
        self.fetch_batch(&[formatted])
            .and_then(|mut v| v.pop())
            .unwrap_or_else(|| self.fallback.embed(text))
    }

    fn embed_query(&self, text: &str) -> Vec<f32> {
        let prefixed = if self.model.contains("nomic") {
            format!("search_query: {text}")
        } else {
            text.to_string()
        };
        self.fetch_batch(&[prefixed])
            .and_then(|mut v| v.pop())
            .unwrap_or_else(|| self.fallback.embed(text))
    }

    fn embed_batch(&self, texts: &[&str]) -> Vec<Vec<f32>> {
        if texts.is_empty() {
            return Vec::new();
        }
        let formatted: Vec<String> = texts.iter().map(|t| self.format_doc(t)).collect();
        self.fetch_batch(&formatted)
            .unwrap_or_else(|| texts.iter().map(|t| self.fallback.embed(t)).collect())
    }
}

fn open_cache_store() -> Option<Arc<HiveStore>> {
    let cache_dir = default_model_cache_dir();
    let _ = std::fs::create_dir_all(&cache_dir);
    HiveStore::open(cache_dir.join("bench-embed-cache.db"))
        .ok()
        .map(Arc::new)
}

pub fn build_bench_neural_embedder() -> Arc<dyn Embedder> {
    let spec = std::env::var("HIVE_BENCH_EMBEDDER")
        .unwrap_or_else(|_| "onnx:all-minilm-l6-v2".to_string());
    let store = open_cache_store();

    if let Some(model) = spec.strip_prefix("ollama:") {
        if let Some(ol) = LoopbackOllamaEmbedder::try_connect(model, 768) {
            let cached = CachedEmbedder::new(ol, 16_384);
            if let Some(s) = store {
                cached.attach_store(s);
            }
            return Arc::new(cached);
        }
    }

    let onnx_spec = if spec.starts_with("onnx:") {
        spec.as_str()
    } else {
        "onnx:bge-small-en-v1.5"
    };
    match OnnxNeuralEmbedder::from_spec(onnx_spec, None)
        .or_else(|_| OnnxNeuralEmbedder::default_bge_small())
    {
        Ok(onnx) => {
            if let Some(s) = store {
                onnx.attach_store(s);
            }
            Arc::new(onnx)
        }
        Err(e) => {
            eprintln!("[turbo-bench] warning: neural embedder unavailable ({e}); falling back to LocalHashEmbedder");
            Arc::new(LocalHashEmbedder::default())
        }
    }
}
