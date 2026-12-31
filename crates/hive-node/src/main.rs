mod api;
mod consolidator;
mod cortex_api;
mod egress;
mod embedders;
mod enterprise_api;
mod gossip;
mod preflight_api;
mod sota_api;
mod ui;
mod vault_watcher;

use clap::{Parser, Subcommand};
use hive_core::{
    create_verified_backup_from_path, restore_backup_anchored, verify_backup_anchored,
    FederationMode, FederationPolicy, HiveNode, ProvenanceSigner,
};
use tracing_subscriber::EnvFilter;

use crate::api::{build_router, AppState};
use crate::consolidator::build_consolidator;
use crate::egress::OutboundGate;
use crate::embedders::{build_embedder, build_reranker, ModelEgressGuard};
use crate::gossip::spawn_gossip_loop;
use crate::vault_watcher::spawn_vault_watcher;

#[derive(Subcommand, Debug)]
enum Command {
    /// Create, verify, or restore cryptographically signed SQLite snapshots
    Backup {
        #[command(subcommand)]
        action: BackupCommand,
    },
}

#[derive(Subcommand, Debug)]
enum BackupCommand {
    /// Create an online WAL-safe snapshot with Ed25519 manifest + immediate isolated verification
    Create {
        /// Node identifier stored in manifest
        #[arg(long, default_value = "hive-alpha")]
        node_id: String,
        /// Source SQLite database path
        #[arg(long)]
        db: String,
        /// Optional explicit Ed25519 keyfile path
        #[arg(long)]
        key_file: Option<String>,
        /// Output directory where the timestamped snapshot folder is created (e.g. ~/.hive-mind/backups or NAS mount)
        #[arg(long)]
        out: String,
        /// Include the 0600 Ed25519 identity keyfile in the snapshot bundle
        #[arg(long, default_value_t = false)]
        include_key: bool,
    },
    /// Verify Ed25519 signature, SHA-256 digests, undeclared artifacts, SQLite integrity, counts, and live recall
    Verify {
        /// Path to the snapshot directory containing manifest.json and state.db
        #[arg(long)]
        snapshot: String,
        /// Expected Ed25519 signer public key hex to cryptographically anchor backup authenticity
        #[arg(long)]
        expected_pubkey: Option<String>,
    },
    /// Verify and rollback-safely restore a snapshot to a target SQLite database path
    Restore {
        /// Path to the verified snapshot directory
        #[arg(long)]
        snapshot: String,
        /// Target SQLite database path to restore into
        #[arg(long)]
        db: String,
        /// Optional target Ed25519 keyfile path (defaults to <db>.ed25519.key when bundled)
        #[arg(long)]
        key_file: Option<String>,
        /// Expected Ed25519 signer public key hex to anchor authenticity before restoring
        #[arg(long)]
        expected_pubkey: Option<String>,
        /// Overwrite an existing target database or identity key file
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[derive(Parser, Debug)]
#[command(name = "hived", version, about = "HIVE MIND sovereign federated agent-memory daemon")]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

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

    /// Embedding backend: `onnx:bge-small-en-v1.5`, `onnx:nomic-embed-text-v1.5`, `onnx:all-minilm-l6-v2`, `onnx:bge-m3`, `ollama:<model>`, `openai:<model>`, `local`, or `hash`
    #[arg(long, default_value = "local")]
    embedder: String,

    /// Optional local cross-encoder reranker: `none`, `onnx:bge-reranker-base`, or `onnx:jina-reranker-v1-turbo-en`
    #[arg(long, default_value = "none")]
    reranker: String,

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

    /// Allow private/LAN/loopback outbound peer URLs (defaults to true locally, false under --enterprise-auth; cloud metadata IPs are always blocked)
    #[arg(long)]
    allow_private_net: Option<bool>,

    /// Allow TAXII/MISP threat-intel pushes to private/LAN endpoints (defaults to false for SSRF safety)
    #[arg(long, default_value_t = false)]
    allow_private_intel_push: bool,

    /// Optional bearer token protecting local/admin API routes and WebSocket stream (env: HIVE_API_TOKEN)
    #[arg(long)]
    api_token: Option<String>,

    /// Enable strict Enterprise RBAC authentication (scoped API keys + EdDSA OIDC JWTs, deny-by-default; automatically forces --require-peer-auth)
    #[arg(long, default_value_t = false)]
    enterprise_auth: bool,

    /// Optional hex-encoded Ed25519 public key for external OIDC JWT verification (required to accept OIDC JWTs; env: HIVE_OIDC_ISSUER_PUBKEY)
    #[arg(long)]
    oidc_issuer_pubkey: Option<String>,

    /// Optional expected OIDC JWT `iss` claim (enforced strictly when set; env: HIVE_OIDC_EXPECTED_ISS)
    #[arg(long)]
    oidc_expected_iss: Option<String>,

    /// Optional expected OIDC JWT `aud` claim (enforced strictly when set; env: HIVE_OIDC_EXPECTED_AUD)
    #[arg(long)]
    oidc_expected_aud: Option<String>,

    #[arg(
        long = "marketplace-publisher-pubkey",
        help = "Optional hex-encoded Ed25519 publisher root key for marketplace manifest verification (--marketplace-publisher-pubkey; env: HIVE_MARKETPLACE_PUBLISHER_PUBKEY)"
    )]
    marketplace_publisher_pubkey: Option<String>,

    /// Optional directory allowlist confining `/v1/bridge/import-memory-db` (defaults to ~/.hive-mind)
    #[arg(long)]
    import_dir: Option<String>,

    /// Directory where verified online backups are stored for `/v1/admin/backup*` (defaults to ~/.hive-mind/backups)
    #[arg(long)]
    backup_dir: Option<String>,

    /// Explicit federation consent mode: `local-only` (default), `explicit-opt-in`, or `mesh`
    #[arg(long)]
    federation_mode: Option<String>,

    /// Forward query tags/kind/session_id to peers when federation is enabled (defaults to false: metadata stripped)
    #[arg(long, default_value_t = false)]
    forward_query_metadata: bool,

    /// Optional explicit path to native Blood accelerator binary `hive-blood-engine` (env: HIVE_BLOOD_BIN)
    #[arg(long)]
    blood_bin: Option<String>,

    /// Disable in-process Blood staticlib FFI (`--no-blood-ffi`) and fall back to NDJSON daemon or Rust
    #[arg(long = "no-blood-ffi", default_value_t = false)]
    no_blood_ffi: bool,

    /// Optional Markdown vault directory to watch live for `.md` changes (`--watch-vault <dir>`)
    #[arg(long)]
    watch_vault: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    if let Some(Command::Backup { action }) = args.command {
        match action {
            BackupCommand::Create {
                node_id,
                db,
                key_file,
                out,
                include_key,
            } => {
                let rep = create_verified_backup_from_path(
                    &node_id,
                    &db,
                    key_file.as_deref().map(std::path::Path::new),
                    &out,
                    include_key,
                )?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
                if !rep.verification.passed {
                    std::process::exit(2);
                }
            }
            BackupCommand::Verify {
                snapshot,
                expected_pubkey,
            } => {
                let rep = verify_backup_anchored(&snapshot, expected_pubkey.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
                if !rep.passed {
                    std::process::exit(2);
                }
            }
            BackupCommand::Restore {
                snapshot,
                db,
                key_file,
                expected_pubkey,
                force,
            } => {
                let rep = restore_backup_anchored(
                    &snapshot,
                    &db,
                    key_file.as_deref().map(std::path::Path::new),
                    expected_pubkey.as_deref(),
                    force,
                )?;
                println!("{}", serde_json::to_string_pretty(&rep)?);
            }
        }
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let initial_enterprise = args.enterprise_auth
        || std::env::var("HIVE_ENTERPRISE_AUTH")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let initial_allow_private = args.allow_private_net.unwrap_or(!initial_enterprise);
    let model_cache_store = args
        .db
        .as_deref()
        .and_then(|p| hive_core::HiveStore::open(p).ok())
        .map(std::sync::Arc::new);
    let model_egress = ModelEgressGuard::new(
        FederationPolicy::local_only(),
        model_cache_store,
        initial_allow_private,
    );

    let embedder = build_embedder(
        &args.embedder,
        &args.openai_base_url,
        &args.ollama_url,
        args.db.as_deref().map(std::path::Path::new),
        model_egress.clone(),
    );
    let consolidator = build_consolidator(&args.consolidator, &args.ollama_url, model_egress.clone());
    let reranker = build_reranker(&args.reranker);

    let mut node = match (&args.db, &args.key_file) {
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
    node.reranker = reranker;

    // Apply explicit CLI federation consent policy if specified; otherwise preserve persisted policy or safe local_only default
    if let Some(raw_mode) = &args.federation_mode {
        let mode = FederationMode::from_str_strict(raw_mode).ok_or_else(|| {
            format!(
                "invalid --federation-mode '{raw_mode}' (expected: local-only, explicit-opt-in, or mesh)"
            )
        })?;
        let mut pol = FederationPolicy::for_mode(mode, "cli-flag");
        pol.strip_query_metadata = !args.forward_query_metadata;
        node.set_federation_policy(pol)?;
    } else if args.forward_query_metadata {
        let mut pol = node.federation_policy.clone();
        pol.strip_query_metadata = false;
        pol.updated_by = "cli-flag".to_string();
        node.set_federation_policy(pol)?;
    }
    let active_fed_mode = node.federation_policy.mode.as_str().to_string();
    model_egress.set_policy(node.federation_policy.clone());

    let oidc_pk = args
        .oidc_issuer_pubkey
        .or_else(|| std::env::var("HIVE_OIDC_ISSUER_PUBKEY").ok())
        .filter(|s| !s.trim().is_empty());
    if oidc_pk.is_some() {
        node.set_oidc_issuer_pubkey(oidc_pk);
    }
    let oidc_iss = args
        .oidc_expected_iss
        .or_else(|| std::env::var("HIVE_OIDC_EXPECTED_ISS").ok())
        .filter(|s| !s.trim().is_empty());
    if oidc_iss.is_some() {
        node.set_oidc_expected_iss(oidc_iss);
    }
    let oidc_aud = args
        .oidc_expected_aud
        .or_else(|| std::env::var("HIVE_OIDC_EXPECTED_AUD").ok())
        .filter(|s| !s.trim().is_empty());
    if oidc_aud.is_some() {
        node.set_oidc_expected_aud(oidc_aud);
    }
    let mkt_pk = args
        .marketplace_publisher_pubkey
        .or_else(|| std::env::var("HIVE_MARKETPLACE_PUBLISHER_PUBKEY").ok())
        .filter(|s| !s.trim().is_empty());
    if mkt_pk.is_some() {
        node.set_marketplace_publisher_pubkey(mkt_pk);
    }

    let pub_key = node.signer.public_key_hex().to_string();
    let self_endpoint = args
        .advertise_url
        .clone()
        .unwrap_or_else(|| format!("http://{}:{}", args.host, args.port));
    let api_token = args
        .api_token
        .or_else(|| std::env::var("HIVE_API_TOKEN").ok())
        .filter(|s| !s.trim().is_empty());
    let enterprise_auth = args.enterprise_auth
        || std::env::var("HIVE_ENTERPRISE_AUTH")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    // Fail-closed Enterprise posture: force require_peer_auth=true and default allow_private_net=false (C1/C-02/M-04)
    let require_peer_auth = args.require_peer_auth || enterprise_auth;
    let allow_private_net = args.allow_private_net.unwrap_or(!enterprise_auth);
    let is_loopback_bind = matches!(args.host.as_str(), "127.0.0.1" | "::1" | "localhost");
    if !is_loopback_bind && api_token.is_none() && !enterprise_auth {
        tracing::warn!(
            host = %args.host,
            "hived bound to non-loopback interface without --api-token or --enterprise-auth; enable authentication for production networks"
        );
    }
    let import_dir = args.import_dir.map(std::path::PathBuf::from).or_else(|| {
        if enterprise_auth {
            None
        } else {
            std::env::var("HOME")
                .ok()
                .map(|h| std::path::PathBuf::from(h).join(".hive-mind"))
        }
    });
    let backup_dir = args.backup_dir.map(std::path::PathBuf::from).or_else(|| {
        std::env::var("HOME")
            .ok()
            .map(|h| std::path::PathBuf::from(h).join(".hive-mind").join("backups"))
    });
    let mut state = AppState::new_with_config(
        node,
        self_endpoint.clone(),
        require_peer_auth,
        allow_private_net,
        args.allow_private_intel_push,
        api_token,
        import_dir,
    );
    state.backup_dir = backup_dir;
    state.enterprise_auth = enterprise_auth;
    state.model_egress = Some(model_egress);
    if args.no_blood_ffi {
        std::env::set_var("HIVE_NO_BLOOD_FFI", "1");
    }
    if let Some(bin_str) = args.blood_bin.as_deref() {
        state.blood = std::sync::Arc::new(hive_core::BloodBridge::discover(Some(
            std::path::Path::new(bin_str),
        )));
    }
    if let Some(watch_dir) = args.watch_vault.as_deref() {
        spawn_vault_watcher(state.clone(), std::path::PathBuf::from(watch_dir));
    }

    // Best-effort initial peer discovery + key pinning if --peers provided.
    // Strictly routed through GovernedHttpClient so local_only mode and missing durable store
    // block bootstrap discovery with zero wire requests and auditable denial records.
    let peer_list: Vec<String> = args
        .peers
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if !peer_list.is_empty() {
        let bg = state.clone();
        tokio::spawn(async move {
            bootstrap_peers_once(&bg, &peer_list, 5).await;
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
        federation_mode = %active_fed_mode,
        require_peer_auth = require_peer_auth,
        allow_private_net = allow_private_net,
        enterprise_auth = enterprise_auth,
        "hived listening"
    );
    axum::serve(listener, app).await?;
    Ok(())
}

/// Governed bootstrap peer discovery routine used at startup and verified by negative tests.
/// Routes every outbound GET exclusively through `state.egress.governed_get(OutboundGate::PeerDiscovery)`.
pub(crate) async fn bootstrap_peers_once(state: &AppState, peer_list: &[String], max_attempts: usize) -> usize {
    let mut connected_total = 0usize;
    for attempt in 0..max_attempts {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(500 * (attempt as u64 + 1))).await;
        }
        let mut connected = 0usize;
        for peer_url in peer_list {
            let url = format!("{}/v1/federation/manifest", peer_url.trim_end_matches('/'));
            match state
                .egress
                .governed_signed_get(
                    state,
                    OutboundGate::PeerDiscovery,
                    "bootstrap_peer_discovery",
                    peer_url,
                    &url,
                    &format!("bootstrap GET {url}"),
                    state.allow_private_net,
                )
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(manifest) = resp.json::<hive_core::CoarseRoutingManifest>().await {
                        let pid = manifest.node_id.clone();
                        let pk = manifest.public_key_hex.clone();
                        let mut n = state.node.write().await;
                        if n.register_peer_manifest(manifest).is_ok() {
                            if !pk.is_empty() {
                                let _ = n.pin_trusted_peer(pid.clone(), pk);
                            }
                            drop(n);
                            state
                                .peer_endpoints
                                .write()
                                .await
                                .insert(pid, peer_url.clone());
                            connected += 1;
                        }
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(peer = %peer_url, reason = %err.message(), "bootstrap peer discovery blocked/failed");
                }
            }
        }
        connected_total = connected;
        if connected == peer_list.len() {
            tracing::info!(peers = connected, "connected & pinned all bootstrap peers");
            break;
        }
    }
    connected_total
}
