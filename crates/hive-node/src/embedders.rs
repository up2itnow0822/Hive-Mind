use std::sync::Arc;
use std::time::Duration;

use hive_core::{Embedder, LocalHashEmbedder};
use serde::Deserialize;

/// OpenAI Embeddings adapter (`text-embedding-3-small` / `3-large`) compatible with `memory-system`.
/// Gracefully falls back to deterministic `LocalHashEmbedder` if the remote API is unreachable.
pub struct OpenAiEmbedder {
    api_key: String,
    model: String,
    base_url: String,
    dim: usize,
    fallback: LocalHashEmbedder,
}

#[derive(Deserialize)]
struct OpenAiEmbedResponse {
    data: Vec<OpenAiEmbedItem>,
}

#[derive(Deserialize)]
struct OpenAiEmbedItem {
    embedding: Vec<f32>,
}

impl OpenAiEmbedder {
    pub fn new(
        api_key: impl Into<String>,
        model: impl Into<String>,
        base_url: impl Into<String>,
        dim: usize,
    ) -> Self {
        let d = dim.max(16);
        Self {
            api_key: api_key.into(),
            model: model.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            dim: d,
            fallback: LocalHashEmbedder::new(d),
        }
    }

    fn fetch_remote(&self, text: &str) -> Option<Vec<f32>> {
        let url = format!("{}/v1/embeddings", self.base_url);
        let api_key = self.api_key.clone();
        let model = self.model.clone();
        let dim = self.dim;
        let input = text.to_string();

        // Run blocking HTTP on an isolated OS thread so callers inside Tokio never deadlock.
        let handle = std::thread::spawn(move || -> Option<Vec<f32>> {
            let client = reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .ok()?;
            let body = serde_json::json!({
                "model": model,
                "input": input,
                "dimensions": dim
            });
            let resp = client
                .post(&url)
                .bearer_auth(api_key)
                .json(&body)
                .send()
                .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let parsed: OpenAiEmbedResponse = resp.json().ok()?;
            let mut vec = parsed.data.into_iter().next()?.embedding;
            normalize(&mut vec);
            Some(vec)
        });

        handle.join().ok().flatten()
    }
}

impl Embedder for OpenAiEmbedder {
    fn dim(&self) -> usize {
        self.dim
    }

    fn embed(&self, text: &str) -> Vec<f32> {
        self.fetch_remote(text)
            .unwrap_or_else(|| self.fallback.embed(text))
    }
}

/// Local Ollama Embeddings adapter (e.g., `nomic-embed-text`, `mxbai-embed-large`) for 100% local semantics.
pub struct OllamaEmbedder {
    base_url: String,
    model: String,
    dim: usize,
    fallback: LocalHashEmbedder,
}

#[derive(Deserialize)]
struct OllamaEmbedResponse {
    embedding: Vec<f32>,
}

impl OllamaEmbedder {
    pub fn new(base_url: impl Into<String>, model: impl Into<String>, dim: usize) -> Self {
        let d = dim.max(16);
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            model: model.into(),
            dim: d,
            fallback: LocalHashEmbedder::new(d),
        }
    }

    fn fetch_remote(&self, text: &str) -> Option<Vec<f32>> {
        let url = format!("{}/api/embeddings", self.base_url);
        let model = self.model.clone();
        let prompt = text.to_string();

        let handle = std::thread::spawn(move || -> Option<Vec<f32>> {
            let client = reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .ok()?;
            let resp = client
                .post(&url)
                .json(&serde_json::json!({ "model": model, "prompt": prompt }))
                .send()
                .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let parsed: OllamaEmbedResponse = resp.json().ok()?;
            let mut vec = parsed.embedding;
            if vec.is_empty() {
                return None;
            }
            normalize(&mut vec);
            Some(vec)
        });

        handle.join().ok().flatten()
    }
}

impl Embedder for OllamaEmbedder {
    fn dim(&self) -> usize {
        self.dim
    }

    fn embed(&self, text: &str) -> Vec<f32> {
        self.fetch_remote(text)
            .unwrap_or_else(|| self.fallback.embed(text))
    }
}

/// Resolves `--embedder` spec (`local`, `openai`, `openai:<model>`, `ollama:<model>`).
pub fn build_embedder(
    spec: &str,
    openai_base_url: &str,
    ollama_base_url: &str,
) -> Arc<dyn Embedder> {
    let trimmed = spec.trim();
    if trimmed.eq_ignore_ascii_case("openai") || trimmed.starts_with("openai:") {
        let model = trimmed
            .strip_prefix("openai:")
            .filter(|m| !m.is_empty())
            .unwrap_or("text-embedding-3-small");
        if let Ok(key) = std::env::var("OPENAI_API_KEY") {
            if !key.trim().is_empty() {
                tracing::info!(model = %model, "using OpenAiEmbedder");
                return Arc::new(OpenAiEmbedder::new(key, model, openai_base_url, 1536));
            }
        }
        tracing::warn!("OPENAI_API_KEY not set; falling back to LocalHashEmbedder");
    } else if trimmed.eq_ignore_ascii_case("ollama") || trimmed.starts_with("ollama:") {
        let model = trimmed
            .strip_prefix("ollama:")
            .filter(|m| !m.is_empty())
            .unwrap_or("nomic-embed-text");
        tracing::info!(model = %model, url = %ollama_base_url, "using OllamaEmbedder");
        return Arc::new(OllamaEmbedder::new(ollama_base_url, model, 768));
    }
    Arc::new(LocalHashEmbedder::default())
}

fn normalize(v: &mut [f32]) {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-8 {
        let inv = 1.0 / norm;
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::post, Json, Router};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn openai_and_ollama_embedders_parse_live_http_responses() {
        let app = Router::new()
            .route(
                "/v1/embeddings",
                post(|| async {
                    Json(serde_json::json!({
                        "data": [{ "embedding": [3.0, 4.0, 0.0, 0.0] }]
                    }))
                }),
            )
            .route(
                "/api/embeddings",
                post(|| async {
                    Json(serde_json::json!({
                        "embedding": [0.0, 6.0, 8.0, 0.0]
                    }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let base = format!("http://{addr}");
        let oa = OpenAiEmbedder::new("test-key", "text-embedding-3-small", &base, 4);
        let v1 = oa.embed("hello hive");
        assert!((v1[0] - 0.6).abs() < 1e-4);
        assert!((v1[1] - 0.8).abs() < 1e-4);

        let ol = OllamaEmbedder::new(&base, "nomic-embed-text", 4);
        let v2 = ol.embed("hello ollama");
        assert!((v2[1] - 0.6).abs() < 1e-4);
        assert!((v2[2] - 0.8).abs() < 1e-4);

        server.abort();
    }
}
