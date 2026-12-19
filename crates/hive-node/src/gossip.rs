use std::time::Duration;

use hive_core::{CoarseRoutingManifest, DefensiveAntibody, FederatedLearningAggregator};

use crate::api::AppState;
use crate::egress::OutboundGate;

/// Spawns a serverless background P2P gossip loop synchronizing:
/// 1. Coarse DP routing manifests + Ed25519 peer identities (enforcing expected peer ID & pinned key)
/// 2. Serverless Gossip FL micro-policy averaging (gated on BOTH `allow_gossip` & `allow_fl_updates`)
/// 3. Verified defensive antibodies & signed Vaccine Revocations
///
/// Every outbound HTTP request routes exclusively through `state.egress` (GovernedHttpClient).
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
    let allow_gossip = {
        let node = state.node.read().await;
        node.federation_policy.allow_gossip
    };
    if !allow_gossip {
        return;
    }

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

    let (local_antibodies, local_revocations, allow_fl) = {
        let node = state.node.read().await;
        let abs: Vec<DefensiveAntibody> = node
            .immune
            .antibodies
            .values()
            .filter(|ab| {
                let linked = ab.antibody_id.strip_prefix("ab-").unwrap_or(&ab.antibody_id);
                !node.immune.is_vaccine_revoked(linked)
                    && !node.immune.is_vaccine_revoked(&ab.fingerprint)
            })
            .cloned()
            .collect();
        (
            abs,
            node.revocations.values().cloned().collect::<Vec<_>>(),
            node.federation_policy.allow_fl_updates,
        )
    };

    for (expected_peer_id, ep) in peers {
        // 1. Refresh DP coarse routing manifest through centralized governed transport
        let manifest_url = format!("{}/v1/federation/manifest", ep.trim_end_matches('/'));
        match state
            .egress
            .governed_signed_get(
                state,
                OutboundGate::Gossip,
                "gossip_manifest_fetch",
                &expected_peer_id,
                &manifest_url,
                &format!("gossip GET {manifest_url}"),
                state.allow_private_net,
            )
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(m) = resp.json::<CoarseRoutingManifest>().await {
                    if m.node_id == expected_peer_id {
                        let mut node = state.node.write().await;
                        if m.node_id != node.node_id {
                            if let Err(err) = node.register_peer_manifest(m) {
                                tracing::warn!(peer = %expected_peer_id, error = %err, "rejected suspicious peer manifest");
                            }
                        }
                    } else {
                        tracing::warn!(
                            expected = %expected_peer_id,
                            got = %m.node_id,
                            "gossip manifest node_id mismatch; ignoring"
                        );
                    }
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::debug!(peer = %expected_peer_id, reason = %err.message(), "gossip manifest fetch skipped/failed");
            }
        }

        // 2. Serverless Gossip FL policy merge (strictly gated on BOTH allow_gossip & allow_fl_updates)
        if allow_fl {
            let status_url = format!("{}/v1/status", ep.trim_end_matches('/'));
            if let Ok(resp) = state
                .egress
                .governed_signed_get(
                    state,
                    OutboundGate::GossipFl,
                    "gossip_fl_status_fetch",
                    &expected_peer_id,
                    &status_url,
                    &format!("gossip FL GET {status_url}"),
                    state.allow_private_net,
                )
                .await
            {
                if resp.status().is_success() {
                    if let Ok(st) = resp.json::<hive_core::NodeStatus>().await {
                        if st.node_id == expected_peer_id
                            && st.theta_fed.iter().all(|v| v.is_finite())
                        {
                            let mut node = state.node.write().await;
                            let allowed = st.node_id != node.node_id
                                && !node.immune.is_peer_shunned(&st.node_id)
                                && (!state.require_peer_auth
                                    || node.immune.trusted_peer_keys.contains_key(&st.node_id));
                            if allowed {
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
                }
            }
        }

        // 3. Gossip verified antibodies & signed revocations (all wire fields derived mechanically)
        for ab in &local_antibodies {
            let _ = state
                .egress
                .governed_signed_post_json(
                    state,
                    OutboundGate::Gossip,
                    "gossip_antibody",
                    &expected_peer_id,
                    &ep,
                    "/v1/immune/antibodies",
                    ab,
                    &format!("antibody {} ({})", ab.antibody_id, ab.threat_category),
                    false,
                    true,
                    state.allow_private_net,
                )
                .await;
        }
        for rev in &local_revocations {
            let _ = state
                .egress
                .governed_signed_post_json(
                    state,
                    OutboundGate::Gossip,
                    "gossip_revocation",
                    &expected_peer_id,
                    &ep,
                    "/v1/immune/revocations",
                    rev,
                    &format!("revocation {} ({})", rev.vaccine_id, rev.reason),
                    false,
                    true,
                    state.allow_private_net,
                )
                .await;
        }
        state.flush_events().await;
    }
}
