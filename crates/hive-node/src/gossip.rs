use std::time::Duration;

use hive_core::{now_unix_secs, CoarseRoutingManifest, DefensiveAntibody, FederatedLearningAggregator};

use crate::api::AppState;

/// Signs an outbound peer-to-peer POST request with Ed25519 mutual-auth headers.
pub async fn signed_post_json<T: serde::Serialize>(
    state: &AppState,
    endpoint_base: &str,
    path: &str,
    payload: &T,
) -> Result<reqwest::Response, reqwest::Error> {
    let body_bytes = serde_json::to_vec(payload).unwrap_or_default();
    let ts = now_unix_secs();
    let (node_id, pub_key, sig) = {
        let node = state.node.read().await;
        let s = node.signer.sign_http_request("POST", path, ts, &body_bytes);
        (
            node.node_id.clone(),
            node.signer.public_key_hex().to_string(),
            s,
        )
    };
    let url = format!("{}{}", endpoint_base.trim_end_matches('/'), path);
    state
        .http
        .post(&url)
        .header("content-type", "application/json")
        .header("x-hive-node-id", node_id)
        .header("x-hive-pubkey", pub_key)
        .header("x-hive-timestamp", ts.to_string())
        .header("x-hive-signature", sig)
        .body(body_bytes)
        .send()
        .await
}

/// Spawns a serverless background P2P gossip loop synchronizing:
/// 1. Coarse DP routing manifests + Ed25519 peer identities
/// 2. Serverless Gossip FL micro-policy averaging
/// 3. Verified defensive antibodies & signed Vaccine Revocations
pub fn spawn_gossip_loop(state: AppState, interval_secs: u64) {
    if interval_secs == 0 {
        return;
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs.max(3)));
        ticker.tick().await; // skip immediate tick at boot
        loop {
            ticker.tick().await;
            gossip_once(&state).await;
        }
    });
}

pub async fn gossip_once(state: &AppState) {
    let peers: Vec<(String, String)> = state
        .peer_endpoints
        .read()
        .await
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if peers.is_empty() {
        return;
    }

    let (local_antibodies, local_revocations) = {
        let node = state.node.read().await;
        (
            node.immune.antibodies.values().cloned().collect::<Vec<DefensiveAntibody>>(),
            node.revocations.values().cloned().collect::<Vec<_>>(),
        )
    };

    for (_peer_id, ep) in peers {
        // 1. Refresh DP coarse routing manifest
        let manifest_url = format!("{}/v1/federation/manifest", ep.trim_end_matches('/'));
        if let Ok(resp) = state.http.get(&manifest_url).send().await {
            if let Ok(m) = resp.json::<CoarseRoutingManifest>().await {
                let mut node = state.node.write().await;
                if m.node_id != node.node_id {
                    node.register_peer_manifest(m);
                }
            }
        }

        // 2. Serverless Gossip FL policy merge from peer status
        let status_url = format!("{}/v1/status", ep.trim_end_matches('/'));
        if let Ok(resp) = state.http.get(&status_url).send().await {
            if let Ok(st) = resp.json::<hive_core::NodeStatus>().await {
                let mut node = state.node.write().await;
                if st.node_id != node.node_id && !node.immune.is_peer_shunned(&st.node_id) {
                    let merged = FederatedLearningAggregator::gossip_merge(
                        &node.theta_fed,
                        &st.theta_fed,
                        0.15,
                    );
                    let next_round = node.fl_round.max(st.fl_round);
                    let _ = node.apply_global_policy(next_round, merged, 1.0);
                }
            }
        }

        // 3. Gossip verified antibodies & signed revocations
        for ab in &local_antibodies {
            let _ = signed_post_json(state, &ep, "/v1/immune/antibodies", ab).await;
        }
        for rev in &local_revocations {
            let _ = signed_post_json(state, &ep, "/v1/immune/revocations", rev).await;
        }
    }
}
