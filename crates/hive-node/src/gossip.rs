use std::time::Duration;

use hive_core::{
    now_unix_secs, validate_outbound_url, CoarseRoutingManifest, DefensiveAntibody,
    EgressAuditEntry, FederatedLearningAggregator,
};

use crate::api::AppState;

/// Signs an outbound peer-to-peer POST request with replay-resistant Ed25519 mutual-auth headers.
pub async fn signed_post_json<T: serde::Serialize>(
    state: &AppState,
    endpoint_base: &str,
    path: &str,
    payload: &T,
) -> Result<reqwest::Response, reqwest::Error> {
    let body_bytes = serde_json::to_vec(payload).unwrap_or_default();
    let ts = now_unix_secs();
    let nonce = uuid::Uuid::new_v4().to_string();
    let (node_id, pub_key, sig) = {
        let node = state.node.read().await;
        let s = node
            .signer
            .sign_http_request_with_nonce("POST", path, ts, &nonce, &body_bytes);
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
        .header("x-hive-nonce", nonce)
        .header("x-hive-signature", sig)
        .body(body_bytes)
        .send()
        .await
}

/// Spawns a serverless background P2P gossip loop synchronizing:
/// 1. Coarse DP routing manifests + Ed25519 peer identities (enforcing expected peer ID & pinned key)
/// 2. Serverless Gossip FL micro-policy averaging (finite-checked & trust-gated)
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
        if validate_outbound_url(&ep, state.allow_private_net).is_err() {
            continue;
        }
        // 1. Refresh DP coarse routing manifest (durable pre-send audit; must match expected_peer_id)
        let manifest_url = format!("{}/v1/federation/manifest", ep.trim_end_matches('/'));
        let manifest_audit = {
            let mut node = state.node.write().await;
            node.record_egress(EgressAuditEntry {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: now_unix_secs(),
                direction: "outbound".into(),
                kind: "gossip_manifest_fetch".into(),
                target_peer: expected_peer_id.clone(),
                endpoint: manifest_url.clone(),
                bytes_sent: manifest_url.len(),
                fields_sent: vec!["http_get_manifest".into()],
                payload_preview: format!("gossip GET {manifest_url}"),
                metadata_stripped: true,
                allowed: true,
                outcome: "pending".into(),
                http_status: None,
                reason: None,
            })
        };
        if let Ok(audit_id) = manifest_audit {
            let (outcome, status, manifest_opt) = match state.http.get(&manifest_url).send().await {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    if resp.status().is_success() {
                        ("sent", Some(code), resp.json::<CoarseRoutingManifest>().await.ok())
                    } else {
                        ("http_error", Some(code), None)
                    }
                }
                Err(_) => ("network_error", None, None),
            };
            let _ = state.node.write().await.update_egress_outcome(&audit_id, outcome, status);
            if let Some(m) = manifest_opt {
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
        } else {
            tracing::error!(peer = %expected_peer_id, "aborting gossip manifest fetch: durable egress audit failed");
            continue;
        }

        // 2. Serverless Gossip FL policy merge (strictly gated on allow_fl_updates + durable pre-send audit)
        if allow_fl {
            let status_url = format!("{}/v1/status", ep.trim_end_matches('/'));
            let status_audit = {
                let mut node = state.node.write().await;
                node.record_egress(EgressAuditEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now_unix_secs(),
                    direction: "outbound".into(),
                    kind: "gossip_fl_status_fetch".into(),
                    target_peer: expected_peer_id.clone(),
                    endpoint: status_url.clone(),
                    bytes_sent: status_url.len(),
                    fields_sent: vec!["http_get_status".into()],
                    payload_preview: format!("gossip FL GET {status_url}"),
                    metadata_stripped: true,
                    allowed: true,
                    outcome: "pending".into(),
                    http_status: None,
                    reason: None,
                })
            };
            if let Ok(audit_id) = status_audit {
                let (outcome, status, st_opt) = match state.http.get(&status_url).send().await {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        if resp.status().is_success() {
                            ("sent", Some(code), resp.json::<hive_core::NodeStatus>().await.ok())
                        } else {
                            ("http_error", Some(code), None)
                        }
                    }
                    Err(_) => ("network_error", None, None),
                };
                let _ = state.node.write().await.update_egress_outcome(&audit_id, outcome, status);
                if let Some(st) = st_opt {
                    if st.node_id == expected_peer_id && st.theta_fed.iter().all(|v| v.is_finite()) {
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
            } else {
                tracing::error!(peer = %expected_peer_id, "aborting gossip FL status fetch: durable egress audit failed");
            }
        }

        // 3. Gossip verified antibodies & signed revocations (fail-closed durable pre-send audit)
        for ab in &local_antibodies {
            let bytes_sent = serde_json::to_vec(ab).map(|v| v.len()).unwrap_or(0);
            let endpoint = format!("{}/v1/immune/antibodies", ep.trim_end_matches('/'));
            let audit_id = {
                let mut node = state.node.write().await;
                node.record_egress(EgressAuditEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now_unix_secs(),
                    direction: "outbound".into(),
                    kind: "gossip_antibody".into(),
                    target_peer: expected_peer_id.clone(),
                    endpoint,
                    bytes_sent,
                    fields_sent: vec![
                        "antibody_id".into(),
                        "attesting_nodes".into(),
                        "created_at".into(),
                        "fingerprint".into(),
                        "origin_node".into(),
                        "pattern_regex".into(),
                        "severity".into(),
                        "signature".into(),
                        "threat_category".into(),
                        "tlp".into(),
                    ],
                    payload_preview: format!("antibody {} ({})", ab.antibody_id, ab.threat_category),
                    metadata_stripped: true,
                    allowed: true,
                    outcome: "pending".into(),
                    http_status: None,
                    reason: None,
                })
            };
            let Ok(audit_id) = audit_id else {
                tracing::error!(peer = %expected_peer_id, "aborting gossip antibody push: durable egress audit failed");
                continue;
            };
            let (outcome, status) = match signed_post_json(state, &ep, "/v1/immune/antibodies", ab).await {
                Ok(r) if r.status().is_success() => ("sent", Some(r.status().as_u16())),
                Ok(r) => ("http_error", Some(r.status().as_u16())),
                Err(_) => ("network_error", None),
            };
            let _ = state.node.write().await.update_egress_outcome(&audit_id, outcome, status);
        }
        for rev in &local_revocations {
            let bytes_sent = serde_json::to_vec(rev).map(|v| v.len()).unwrap_or(0);
            let endpoint = format!("{}/v1/immune/revocations", ep.trim_end_matches('/'));
            let audit_id = {
                let mut node = state.node.write().await;
                node.record_egress(EgressAuditEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now_unix_secs(),
                    direction: "outbound".into(),
                    kind: "gossip_revocation".into(),
                    target_peer: expected_peer_id.clone(),
                    endpoint,
                    bytes_sent,
                    fields_sent: vec![
                        "origin_node".into(),
                        "public_key_hex".into(),
                        "reason".into(),
                        "revoked_at".into(),
                        "signature_hex".into(),
                        "vaccine_id".into(),
                    ],
                    payload_preview: format!("revocation {} ({})", rev.vaccine_id, rev.reason),
                    metadata_stripped: true,
                    allowed: true,
                    outcome: "pending".into(),
                    http_status: None,
                    reason: None,
                })
            };
            let Ok(audit_id) = audit_id else {
                tracing::error!(peer = %expected_peer_id, "aborting gossip revocation push: durable egress audit failed");
                continue;
            };
            let (outcome, status) = match signed_post_json(state, &ep, "/v1/immune/revocations", rev).await {
                Ok(r) if r.status().is_success() => ("sent", Some(r.status().as_u16())),
                Ok(r) => ("http_error", Some(r.status().as_u16())),
                Err(_) => ("network_error", None),
            };
            let _ = state.node.write().await.update_egress_outcome(&audit_id, outcome, status);
        }
        state.flush_events().await;
    }
}
