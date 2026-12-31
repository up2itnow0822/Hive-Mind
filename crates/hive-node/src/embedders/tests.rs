use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::{routing::post, Json, Router};
use hive_core::{CachedEmbedder, Embedder, FederationMode, FederationPolicy, HiveStore};

use super::{ModelEgressGuard, OllamaEmbedder, OpenAiEmbedder};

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_embedder_fails_closed_in_local_only_and_audits_when_allowed() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();
    let app = Router::new().route(
        "/v1/embeddings",
        post(move || {
            let h = hits_srv.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                Json(serde_json::json!({
                    "data": [{ "embedding": [0.6, 0.8, 0.0, 0.0] }]
                }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let dir = std::env::temp_dir().join(format!("hive_emb_egress_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("egress.db");
    let store = Arc::new(HiveStore::open(&db).unwrap());

    let guard = ModelEgressGuard::new(
        FederationPolicy::local_only(),
        Some(store.clone()),
        true,
    )
    .with_force_governed(true);
    let base = format!("http://{addr}");
    let oa = OpenAiEmbedder::with_egress(
        "test-key",
        "text-embedding-3-small",
        &base,
        4,
        guard.clone(),
    );

    let _ = oa.embed("sensitive local-only text");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "local_only must send 0 HTTP requests");
    let stats_lo = store.load_egress_lifetime_stats().unwrap();
    assert_eq!(stats_lo.confirmed_bytes_sent, 0);
    assert_eq!(stats_lo.blocked_events, 1);

    guard.set_policy(FederationPolicy::for_mode(
        FederationMode::ExplicitOptIn,
        "test-operator",
    ));
    let cached = CachedEmbedder::new(oa, 64);
    cached.attach_store(store.clone());

    let v_first = cached.embed("consented remote embed");
    assert!((v_first[0] - 0.6).abs() < 1e-4);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let stats_ok = store.load_egress_lifetime_stats().unwrap();
    assert!(stats_ok.confirmed_bytes_sent > 0);
    assert_eq!(stats_ok.allowed_events, 1);

    let v_second = cached.embed("consented remote embed");
    assert_eq!(v_first, v_second);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
