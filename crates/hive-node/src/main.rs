mod api;
mod embedders;
mod ui;

use clap::Parser;
use hive_core::HiveNode;
use tracing_subscriber::EnvFilter;

use crate::api::{build_router, AppState};
use crate::embedders::build_embedder;

#[derive(Parser, Debug)]
#[command(name = "hived", about = "HIVE MIND sovereign federated agent-memory daemon")]
struct Args {
    /// Unique sovereign node identifier
    #[arg(long, default_value = "hive-alpha")]
    node_id: String,

    /// Bind host address
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// TCP port to listen on
    #[arg(long, default_value_t = 7701)]
    port: u16,

    /// Optional SQLite database path for persistent storage (in-memory if omitted)
    #[arg(long)]
    db: Option<String>,

    /// Comma-separated peer daemon base URLs (e.g., http://127.0.0.1:7702,http://127.0.0.1:7703)
    #[arg(long, default_value = "")]
    peers: String,

    /// Embedding backend: `local`, `openai`, `openai:<model>`, or `ollama:<model>`
    #[arg(long, default_value = "local")]
    embedder: String,

    /// Base URL for OpenAI-compatible embeddings endpoint
    #[arg(long, default_value = "https://api.openai.com")]
    openai_base_url: String,

    /// Base URL for local Ollama embeddings server
    #[arg(long, default_value = "http://127.0.0.1:11434")]
    ollama_url: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let args = Args::parse();
    let embedder = build_embedder(&args.embedder, &args.openai_base_url, &args.ollama_url);
    let node = match &args.db {
        Some(path) => HiveNode::open_persistent_with_embedder(&args.node_id, path, embedder)?,
        None => HiveNode::with_embedder(&args.node_id, embedder),
    };
    let pub_key = node.signer.public_key_hex().to_string();
    let self_endpoint = format!("http://{}:{}", args.host, args.port);
    let state = AppState::new(node, self_endpoint.clone());

    // Best-effort initial peer discovery if --peers provided
    let peer_list: Vec<String> = args
        .peers
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !peer_list.is_empty() {
        let bg = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            for peer_url in peer_list {
                let url = format!("{}/v1/federation/manifest", peer_url.trim_end_matches('/'));
                if let Ok(resp) = bg.http.get(&url).send().await {
                    if let Ok(manifest) = resp.json::<hive_core::CoarseRoutingManifest>().await {
                        bg.peer_endpoints
                            .write()
                            .await
                            .insert(manifest.node_id.clone(), peer_url.clone());
                        bg.node.write().await.register_peer_manifest(manifest);
                        tracing::info!("registered peer manifest from {peer_url}");
                    }
                }
            }
        });
    }

    let app = build_router(state);
    let bind_addr = format!("{}:{}", args.host, args.port);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!(
        node_id = %args.node_id,
        ed25519_pub = %&pub_key[..16],
        endpoint = %self_endpoint,
        ui = %format!("{self_endpoint}/ui"),
        "hived listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}
