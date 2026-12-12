mod api;
mod consolidator;
mod embedders;
mod gossip;
mod ui;

use clap::Parser;
use hive_core::{HiveNode, ProvenanceSigner};
use tracing_subscriber::EnvFilter;

use crate::api::{build_router, AppState};
use crate::consolidator::build_consolidator;
use crate::embedders::build_embedder;
use crate::gossip::spawn_gossip_loop;

#[derive(Parser, Debug)]
#[command(name = "hived", version, about = "HIVE MIND sovereign federated agent-memory daemon")]
struct Args {
    /// Unique sovereign node identifier
    #[arg(long, default_value = "hive-alpha")]
    node_id: String,

    /// Bind host address (use 0.0.0.0 for Tailscale / LAN / Docker)
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// TCP port to listen on
    #[arg(long, default_value_t = 7701)]
    port: u16,

    /// Optional advertised base URL for peers (e.g. http://100.98.179.54:7701 or http://hive-alpha:7701)
    #[arg(long)]
    advertise_url: Option<String>,

    /// Optional SQLite database path for persistent storage (in-memory if omitted)
    #[arg(long)]
    db: Option<String>,

    /// Optional explicit Ed25519 keyfile path (defaults to <db>.ed25519.key when --db is set)
    #[arg(long)]
    key_file: Option<String>,

    /// Comma-separated peer daemon base URLs (e.g., http://127.0.0.1:7702,http://127.0.0.1:7703)
    #[arg(long, default_value = "")]
    peers: String,

    /// Embedding backend: `local`, `openai`, `openai:<model>`, or `ollama:<model>`
    #[arg(long, default_value = "local")]
    embedder: String,

    /// Nurse-Bee sleep consolidator: `heuristic` or `ollama:<model>` (e.g. `ollama:llama3.2:3b`)
    #[arg(long, default_value = "heuristic")]
    consolidator: String,

    /// Base URL for OpenAI-compatible embeddings endpoint
    #[arg(long, default_value = "https://api.openai.com")]
    openai_base_url: String,

    /// Base URL for local Ollama server
    #[arg(long, default_value = "http://127.0.0.1:11434")]
    ollama_url: String,

    /// Background serverless P2P gossip interval in seconds (0 disables)
    #[arg(long, default_value_t = 15)]
    gossip_interval_secs: u64,

    /// Enforce mutual Ed25519 signatures on inbound peer federation/immune endpoints
    #[arg(long, default_value_t = false)]
    require_peer_auth: bool,

    /// Allow private/LAN/loopback outbound peer URLs (cloud metadata IPs are always blocked)
    #[arg(long, default_value_t = true)]
    allow_private_net: bool,

    /// Allow TAXII/MISP threat-intel pushes to private/LAN endpoints (defaults to false for SSRF safety)
    #[arg(long, default_value_t = false)]
    allow_private_intel_push: bool,

    /// Optional bearer token protecting local/admin API routes and WebSocket stream (env: HIVE_API_TOKEN)
    #[arg(long)]
    api_token: Option<String>,

    /// Optional directory allowlist confining `/v1/bridge/import-memory-db` (defaults to ~/.hive-mind)
    #[arg(long)]
    import_dir: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let args = Args::parse();
    let embedder = build_embedder(&args.embedder, &args.openai_base_url, &args.ollama_url);
    let consolidator = build_consolidator(&args.consolidator, &args.ollama_url);

    let node = match (&args.db, &args.key_file) {
        (Some(db_path), kf) => {
            HiveNode::open_persistent_full(&args.node_id, db_path, kf.as_deref(), embedder, consolidator)?
        }
        (None, Some(kf)) => {
            let signer = ProvenanceSigner::load_or_generate(&args.node_id, kf)?;
            HiveNode::from_parts(args.node_id.clone(), embedder, consolidator, signer)
        }
        (None, None) => {
            let mut n = HiveNode::with_embedder(&args.node_id, embedder);
            n.set_consolidator(consolidator);
            n
        }
    };

    let pub_key = node.signer.public_key_hex().to_string();
    let self_endpoint = args
        .advertise_url
        .clone()
        .unwrap_or_else(|| format!("http://{}:{}", args.host, args.port));
    let api_token = args
        .api_token
        .or_else(|| std::env::var("HIVE_API_TOKEN").ok())
        .filter(|s| !s.trim().is_empty());
    let is_loopback_bind = matches!(args.host.as_str(), "127.0.0.1" | "::1" | "localhost");
    if !is_loopback_bind && api_token.is_none() {
        tracing::warn!(
            host = %args.host,
            "hived bound to non-loopback interface without --api-token / HIVE_API_TOKEN; set a token for production networks"
        );
    }
    let import_dir = args.import_dir.map(std::path::PathBuf::from).or_else(|| {
        std::env::var("HOME")
            .ok()
            .map(|h| std::path::PathBuf::from(h).join(".hive-mind"))
    });
    let state = AppState::new_with_config(
        node,
        self_endpoint.clone(),
        args.require_peer_auth,
        args.allow_private_net,
        args.allow_private_intel_push,
        api_token,
        import_dir,
    );

    // Best-effort initial peer discovery + key pinning if --peers provided
    let peer_list: Vec<String> = args
        .peers
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !peer_list.is_empty() {
        let bg = state.clone();
        tokio::spawn(async move {
            // Retry initial mesh discovery up to 5 times for multi-container startup ordering
            for attempt in 0..5 {
                tokio::time::sleep(std::time::Duration::from_millis(500 * (attempt + 1))).await;
                let mut connected = 0usize;
                for peer_url in &peer_list {
                    if hive_core::validate_outbound_url(peer_url, bg.allow_private_net).is_err() {
                        tracing::warn!(peer = %peer_url, "skipping bootstrap peer blocked by SSRF policy");
                        continue;
                    }
                    let url = format!("{}/v1/federation/manifest", peer_url.trim_end_matches('/'));
                    if let Ok(resp) = bg.http.get(&url).send().await {
                        if let Ok(manifest) = resp.json::<hive_core::CoarseRoutingManifest>().await {
                            let pid = manifest.node_id.clone();
                            let pk = manifest.public_key_hex.clone();
                            let mut n = bg.node.write().await;
                            if n.register_peer_manifest(manifest).is_ok() {
                                if !pk.is_empty() {
                                    let _ = n.pin_trusted_peer(pid.clone(), pk);
                                }
                                drop(n);
                                bg.peer_endpoints
                                    .write()
                                    .await
                                    .insert(pid, peer_url.clone());
                                connected += 1;
                            }
                        }
                    }
                }
                if connected == peer_list.len() {
                    tracing::info!(peers = connected, "connected & pinned all bootstrap peers");
                    break;
                }
            }
        });
    }

    spawn_gossip_loop(state.clone(), args.gossip_interval_secs);

    let app = build_router(state);
    let bind_addr = format!("{}:{}", args.host, args.port);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!(
        node_id = %args.node_id,
        ed25519_pub = %&pub_key[..16],
        endpoint = %self_endpoint,
        ui = %format!("{self_endpoint}/ui"),
        require_peer_auth = args.require_peer_auth,
        "hived listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}
