use std::time::Duration;

use axum::http::StatusCode;
use hive_core::{
    extract_wire_json_fields, now_unix_secs, validate_outbound_url, EgressAuditEntry,
    FederationPolicy,
};

use crate::api::AppState;

/// Centralized consent gate checked immediately before EVERY governed outbound HTTP call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundGate {
    PeerDiscovery,
    PeerRecall,
    FlUpdates,
    Gossip,
    GossipFl,
    /// Operator-invoked threat-intel export (STIX/TAXII/MISP) already gated on
    /// `dry_run_passed && human_approved_for_public_export`, still requiring SSRF + durable SQLite audit.
    PublicThreatIntel,
}

impl OutboundGate {
    pub fn check(&self, policy: &FederationPolicy) -> Result<(), String> {
        match self {
            Self::PeerDiscovery => {
                if policy.allow_peer_discovery {
                    Ok(())
                } else {
                    Err(format!(
                        "Outbound peer discovery blocked: federation mode is '{}' (allow_peer_discovery=false). Grant consent via POST /v1/federation/consent.",
                        policy.mode.as_str()
                    ))
                }
            }
            Self::PeerRecall => {
                if policy.allow_peer_recall {
                    Ok(())
                } else {
                    Err(format!(
                        "Outbound peer recall blocked: federation mode is '{}' (allow_peer_recall=false). Grant consent via POST /v1/federation/consent.",
                        policy.mode.as_str()
                    ))
                }
            }
            Self::FlUpdates => {
                if policy.allow_fl_updates {
                    Ok(())
                } else {
                    Err(format!(
                        "Outbound FL update blocked: federation mode is '{}' (allow_fl_updates=false).",
                        policy.mode.as_str()
                    ))
                }
            }
            Self::Gossip => {
                if policy.allow_gossip {
                    Ok(())
                } else {
                    Err(format!(
                        "Outbound gossip/immune broadcast blocked: federation mode is '{}' (allow_gossip=false).",
                        policy.mode.as_str()
                    ))
                }
            }
            Self::GossipFl => {
                if policy.allow_gossip && policy.allow_fl_updates {
                    Ok(())
                } else {
                    Err(format!(
                        "Outbound gossip FL fetch blocked: federation mode is '{}' (allow_gossip={}, allow_fl_updates={}).",
                        policy.mode.as_str(),
                        policy.allow_gossip,
                        policy.allow_fl_updates
                    ))
                }
            }
            Self::PublicThreatIntel => Ok(()),
        }
    }
}

#[derive(Debug, Clone)]
pub enum EgressError {
    InvalidUrl(String),
    ConsentDenied(String),
    AuditUnavailable(String),
    Serialization(String),
    Network(String),
}

impl EgressError {
    pub fn into_http(self) -> (StatusCode, String) {
        match self {
            Self::InvalidUrl(m) => (StatusCode::BAD_REQUEST, m),
            Self::ConsentDenied(m) => (StatusCode::FORBIDDEN, m),
            Self::AuditUnavailable(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
            Self::Serialization(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
            Self::Network(m) => (StatusCode::BAD_GATEWAY, m),
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::InvalidUrl(m)
            | Self::ConsentDenied(m)
            | Self::AuditUnavailable(m)
            | Self::Serialization(m)
            | Self::Network(m) => m,
        }
    }
}

/// Single encapsulated outbound HTTP transport for `hive-node`.
///
/// The inner `reqwest::Client` is private to this module so NO route, startup task, or gossip loop
/// can initiate a governed outbound HTTP request without passing through:
/// 1. SSRF URL validation (`validate_outbound_url`),
/// 2. Just-in-time granular `OutboundGate` consent enforcement (honoring instant revocation),
/// 3. Mandatory fail-closed durable SQLite pre-send audit logging (`record_egress_durable`),
/// 4. Mechanical wire-field & exact byte-count derivation from the serialized payload, and
/// 5. Post-send delivery `outcome` + `http_status` + `confirmed_bytes_sent` reconciliation.
#[derive(Clone)]
pub struct GovernedHttpClient {
    client: reqwest::Client,
}

impl GovernedHttpClient {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(2500))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("governed http client builds");
        Self { client }
    }

    /// Executes a governed outbound HTTP GET (e.g., peer manifest discovery or gossip status fetch).
    pub async fn governed_get(
        &self,
        state: &AppState,
        gate: OutboundGate,
        kind: &str,
        target_peer: &str,
        url: &str,
        payload_preview: &str,
        allow_private: bool,
    ) -> Result<reqwest::Response, EgressError> {
        validate_outbound_url(url, allow_private).map_err(EgressError::InvalidUrl)?;

        let audit_id = {
            let mut node = state.node.write().await;
            if let Err(reason) = gate.check(&node.federation_policy) {
                if let Err(audit_err) = node.record_egress(EgressAuditEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now_unix_secs(),
                    direction: "outbound".into(),
                    kind: kind.to_string(),
                    target_peer: target_peer.to_string(),
                    endpoint: url.to_string(),
                    bytes_sent: 0,
                    fields_sent: Vec::new(),
                    payload_preview: format!("blocked GET {payload_preview}"),
                    metadata_stripped: true,
                    allowed: false,
                    outcome: "blocked".into(),
                    http_status: None,
                    reason: Some(reason.clone()),
                }) {
                    tracing::error!(error = %audit_err, kind, "failed to persist blocked GET egress audit");
                }
                drop(node);
                state.flush_events().await;
                return Err(EgressError::ConsentDenied(reason));
            }

            node.record_egress_durable(EgressAuditEntry {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: now_unix_secs(),
                direction: "outbound".into(),
                kind: kind.to_string(),
                target_peer: target_peer.to_string(),
                endpoint: url.to_string(),
                bytes_sent: url.len(),
                fields_sent: vec!["http_get_url".into()],
                payload_preview: payload_preview.to_string(),
                metadata_stripped: true,
                allowed: true,
                outcome: "pending".into(),
                http_status: None,
                reason: None,
            })
            .map_err(|e| EgressError::AuditUnavailable(e.to_string()))?
        };
        state.flush_events().await;

        let resp = match self.client.get(url).send().await {
            Ok(r) => r,
            Err(e) => {
                let _ = state
                    .node
                    .write()
                    .await
                    .update_egress_outcome(&audit_id, "network_error", None);
                return Err(EgressError::Network(e.to_string()));
            }
        };
        let code = resp.status().as_u16();
        let outcome = if resp.status().is_success() {
            "sent"
        } else {
            "http_error"
        };
        let _ = state
            .node
            .write()
            .await
            .update_egress_outcome(&audit_id, outcome, Some(code));
        Ok(resp)
    }

    /// Executes a governed, Ed25519-signed peer-to-peer HTTP POST with mechanically derived wire fields.
    #[allow(clippy::too_many_arguments)]
    pub async fn governed_signed_post_json<T: serde::Serialize>(
        &self,
        state: &AppState,
        gate: OutboundGate,
        kind: &str,
        target_peer: &str,
        endpoint_base: &str,
        path: &str,
        payload: &T,
        payload_preview: &str,
        is_query_packet: bool,
        strip_meta: bool,
        allow_private: bool,
    ) -> Result<reqwest::Response, EgressError> {
        let url = format!("{}{}", endpoint_base.trim_end_matches('/'), path);
        validate_outbound_url(&url, allow_private).map_err(EgressError::InvalidUrl)?;

        let wire_val = serde_json::to_value(payload)
            .map_err(|e| EgressError::Serialization(e.to_string()))?;
        let body_bytes = serde_json::to_vec(&wire_val)
            .map_err(|e| EgressError::Serialization(e.to_string()))?;
        let fields_sent = extract_wire_json_fields(&wire_val, is_query_packet, strip_meta);

        let ts = now_unix_secs();
        let nonce = uuid::Uuid::new_v4().to_string();

        let (audit_id, node_id, pub_key, sig) = {
            let mut node = state.node.write().await;
            if let Err(reason) = gate.check(&node.federation_policy) {
                if let Err(audit_err) = node.record_egress(EgressAuditEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now_unix_secs(),
                    direction: "outbound".into(),
                    kind: kind.to_string(),
                    target_peer: target_peer.to_string(),
                    endpoint: url.clone(),
                    bytes_sent: 0,
                    fields_sent: Vec::new(),
                    payload_preview: format!("blocked POST {payload_preview}"),
                    metadata_stripped: strip_meta,
                    allowed: false,
                    outcome: "blocked".into(),
                    http_status: None,
                    reason: Some(reason.clone()),
                }) {
                    tracing::error!(error = %audit_err, kind, "failed to persist blocked POST egress audit");
                }
                drop(node);
                state.flush_events().await;
                return Err(EgressError::ConsentDenied(reason));
            }

            let audit_id = node
                .record_egress_durable(EgressAuditEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: ts,
                    direction: "outbound".into(),
                    kind: kind.to_string(),
                    target_peer: target_peer.to_string(),
                    endpoint: url.clone(),
                    bytes_sent: body_bytes.len(),
                    fields_sent,
                    payload_preview: payload_preview.to_string(),
                    metadata_stripped: strip_meta,
                    allowed: true,
                    outcome: "pending".into(),
                    http_status: None,
                    reason: None,
                })
                .map_err(|e| EgressError::AuditUnavailable(e.to_string()))?;

            let s = node
                .signer
                .sign_http_request_with_nonce("POST", path, ts, &nonce, &body_bytes);
            (
                audit_id,
                node.node_id.clone(),
                node.signer.public_key_hex().to_string(),
                s,
            )
        };
        state.flush_events().await;

        let resp = match self
            .client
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
        {
            Ok(r) => r,
            Err(e) => {
                let _ = state
                    .node
                    .write()
                    .await
                    .update_egress_outcome(&audit_id, "network_error", None);
                return Err(EgressError::Network(e.to_string()));
            }
        };

        let code = resp.status().as_u16();
        let outcome = if resp.status().is_success() {
            "sent"
        } else {
            "http_error"
        };
        let _ = state
            .node
            .write()
            .await
            .update_egress_outcome(&audit_id, outcome, Some(code));
        Ok(resp)
    }

    /// Executes a governed outbound HTTP POST with custom headers/auth (e.g., TAXII 2.1, MISP)
    /// using mechanically derived wire fields and fail-closed durable pre-send SQLite audit.
    #[allow(clippy::too_many_arguments)]
    pub async fn governed_post_json_custom<T: serde::Serialize>(
        &self,
        state: &AppState,
        gate: OutboundGate,
        kind: &str,
        target_peer: &str,
        url: &str,
        payload: &T,
        payload_preview: &str,
        extra_headers: Vec<(String, String)>,
        bearer_token: Option<&str>,
        basic_auth: Option<(&str, Option<&str>)>,
        allow_private: bool,
    ) -> Result<reqwest::Response, EgressError> {
        validate_outbound_url(url, allow_private).map_err(EgressError::InvalidUrl)?;

        let wire_val = serde_json::to_value(payload)
            .map_err(|e| EgressError::Serialization(e.to_string()))?;
        let body_bytes = serde_json::to_vec(&wire_val)
            .map_err(|e| EgressError::Serialization(e.to_string()))?;
        let fields_sent = extract_wire_json_fields(&wire_val, false, true);

        let audit_id = {
            let mut node = state.node.write().await;
            if let Err(reason) = gate.check(&node.federation_policy) {
                let _ = node.record_egress(EgressAuditEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    timestamp: now_unix_secs(),
                    direction: "outbound".into(),
                    kind: kind.to_string(),
                    target_peer: target_peer.to_string(),
                    endpoint: url.to_string(),
                    bytes_sent: 0,
                    fields_sent: Vec::new(),
                    payload_preview: format!("blocked POST {payload_preview}"),
                    metadata_stripped: true,
                    allowed: false,
                    outcome: "blocked".into(),
                    http_status: None,
                    reason: Some(reason.clone()),
                });
                drop(node);
                state.flush_events().await;
                return Err(EgressError::ConsentDenied(reason));
            }

            node.record_egress_durable(EgressAuditEntry {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: now_unix_secs(),
                direction: "outbound".into(),
                kind: kind.to_string(),
                target_peer: target_peer.to_string(),
                endpoint: url.to_string(),
                bytes_sent: body_bytes.len(),
                fields_sent,
                payload_preview: payload_preview.to_string(),
                metadata_stripped: true,
                allowed: true,
                outcome: "pending".into(),
                http_status: None,
                reason: None,
            })
            .map_err(|e| EgressError::AuditUnavailable(e.to_string()))?
        };
        state.flush_events().await;

        let mut req = self.client.post(url).body(body_bytes);
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        if let Some(tok) = bearer_token {
            req = req.bearer_auth(tok);
        } else if let Some((user, pass)) = basic_auth {
            req = req.basic_auth(user, pass);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let _ = state
                    .node
                    .write()
                    .await
                    .update_egress_outcome(&audit_id, "network_error", None);
                return Err(EgressError::Network(e.to_string()));
            }
        };
        let code = resp.status().as_u16();
        let outcome = if resp.status().is_success() {
            "sent"
        } else {
            "http_error"
        };
        let _ = state
            .node
            .write()
            .await
            .update_egress_outcome(&audit_id, outcome, Some(code));
        Ok(resp)
    }
}
