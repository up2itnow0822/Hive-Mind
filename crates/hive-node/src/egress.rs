use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use hive_core::{
    extract_wire_json_fields, now_unix_secs, resolve_and_validate_outbound_url,
    validate_outbound_url, EgressAuditEntry, FederationPolicy, HiveNode,
};
use tokio::sync::{watch, RwLock};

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
    /// Non-loopback remote embedding or sleep-consolidation model endpoint (blocked in `local_only`).
    RemoteModel,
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
            Self::RemoteModel => {
                if policy.mode == hive_core::FederationMode::LocalOnly {
                    Err(
                        "Outbound remote model call blocked: federation mode is 'local_only' (0 bytes sent). Switch to 'explicit_opt_in' or use a local ONNX/loopback embedder."
                            .to_string(),
                    )
                } else {
                    Ok(())
                }
            }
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
            Self::AuditUnavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, m),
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

#[cfg(test)]
type PreSendHook = Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

/// Single encapsulated outbound HTTP transport for `hive-node`.
///
/// The inner `reqwest::Client` is private to this module so NO route, startup task, or gossip loop
/// can initiate a governed outbound HTTP request without passing through:
/// 1. SSRF URL validation (`validate_outbound_url`),
/// 2. Atomic consent/dispatch admission barrier (`dispatch_gate` + `consent_epoch` watch channel),
/// 3. Just-in-time granular `OutboundGate` enforcement,
/// 4. Mandatory fail-closed durable file-backed SQLite pre-send audit (`record_egress_durable`),
/// 5. Mechanical wire-field & exact byte-count derivation from the serialized payload, and
/// 6. Explicit post-send `outcome` + `http_status` + `confirmed_bytes_sent` reconciliation (zero silent discards).
#[derive(Clone)]
pub struct GovernedHttpClient {
    dispatch_gate: Arc<RwLock<()>>,
    consent_epoch: Arc<AtomicU64>,
    revoke_tx: Arc<watch::Sender<u64>>,
    _revoke_keepalive: Arc<watch::Receiver<u64>>,
    #[cfg(test)]
    pre_send_hook: Arc<std::sync::Mutex<Option<PreSendHook>>>,
}

/// Fail-closed custom DNS resolver that ONLY resolves the exact pre-validated hostname
/// (normalizing trailing FQDN dots) to its pre-validated SocketAddrs, with ZERO fallback to
/// system `GaiResolver` — eliminating trailing-dot & DNS-rebinding TOCTOU SSRF (NEW-M2).
struct PinnedOnlyResolver {
    allowed_host: String,
    addrs: Vec<std::net::SocketAddr>,
}

impl reqwest::dns::Resolve for PinnedOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let req_host = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        if req_host == self.allowed_host {
            let addrs = self.addrs.clone();
            Box::pin(async move {
                let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                Ok(iter)
            })
        } else {
            Box::pin(async move {
                Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("PinnedOnlyResolver rejected unpinned DNS lookup for '{req_host}'"),
                )) as Box<dyn std::error::Error + Send + Sync>)
            })
        }
    }
}

impl GovernedHttpClient {
    pub fn new() -> Self {
        let (revoke_tx, revoke_rx) = watch::channel(0u64);
        Self {
            dispatch_gate: Arc::new(RwLock::new(())),
            consent_epoch: Arc::new(AtomicU64::new(0)),
            revoke_tx: Arc::new(revoke_tx),
            _revoke_keepalive: Arc::new(revoke_rx),
            #[cfg(test)]
            pre_send_hook: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    fn pinned_client(host: &str, addrs: &[std::net::SocketAddr]) -> Result<reqwest::Client, EgressError> {
        let resolver = Arc::new(PinnedOnlyResolver {
            allowed_host: host.trim_end_matches('.').to_ascii_lowercase(),
            addrs: addrs.to_vec(),
        });
        reqwest::Client::builder()
            .timeout(Duration::from_millis(2500))
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(resolver)
            .build()
            .map_err(|e| EgressError::Network(e.to_string()))
    }

    #[cfg(test)]
    pub fn set_pre_send_hook(&self, hook: Option<PreSendHook>) {
        *self.pre_send_hook.lock().unwrap() = hook;
    }

    #[cfg(test)]
    pub fn subscribe_consent_epoch(&self) -> watch::Receiver<u64> {
        self.revoke_tx.subscribe()
    }

    #[cfg(test)]
    async fn run_pre_send_hook(&self) {
        let hook = self.pre_send_hook.lock().unwrap().clone();
        if let Some(h) = hook {
            h().await;
        }
    }

    /// Atomically applies a federation consent policy transition relative to all outbound requests:
    /// 1. Immediately bumps `consent_epoch` and signals `revoke_tx`, aborting any pending/in-flight
    ///    outbound dispatch select arm before/during socket transmission.
    /// 2. Acquires the exclusive `dispatch_gate` write barrier (lock order: `dispatch_gate` -> `node`,
    ///    identical to outbound paths so deadlock is impossible) so NO previously-admitted request
    ///    remains in the pre-send window when consent revocation returns to the caller.
    /// 3. Persists the updated `FederationPolicy` under `state.node.write()`.
    pub async fn apply_consent_update_atomically<F>(
        &self,
        state: &AppState,
        mutate_fn: F,
    ) -> Result<FederationPolicy, (StatusCode, String)>
    where
        F: FnOnce(&mut HiveNode) -> Result<FederationPolicy, (StatusCode, String)>,
    {
        let next_epoch = self.consent_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.revoke_tx.send_replace(next_epoch);
        let _barrier = self.dispatch_gate.write().await;
        let mut node = state.node.write().await;
        mutate_fn(&mut node)
    }

    async fn record_outcome_strict(
        state: &AppState,
        audit_id: &str,
        outcome: &str,
        http_status: Option<u16>,
    ) -> Result<(), String> {
        let res = state
            .node
            .write()
            .await
            .update_egress_outcome(audit_id, outcome, http_status);
        if let Err(e) = res {
            tracing::error!(
                audit_id,
                outcome,
                ?http_status,
                error = %e,
                "post-send egress audit outcome persistence failed (audit state marked degraded)"
            );
            return Err(e.to_string());
        }
        Ok(())
    }

    async fn execute_with_revocation_guard(
        &self,
        state: &AppState,
        audit_id: &str,
        admitted_epoch: u64,
        revoke_rx: &mut watch::Receiver<u64>,
        send_fut: impl std::future::Future<Output = Result<reqwest::Response, reqwest::Error>>,
    ) -> Result<reqwest::Response, EgressError> {
        #[cfg(test)]
        self.run_pre_send_hook().await;

        // Hard pre-dispatch atomic re-check BEFORE opening/sending on any socket!
        if self.consent_epoch.load(Ordering::Acquire) != admitted_epoch {
            if let Err(audit_err) =
                Self::record_outcome_strict(state, audit_id, "revoked_before_dispatch", None).await
            {
                return Err(EgressError::AuditUnavailable(format!(
                    "Outbound request aborted due to concurrent consent revocation AND audit update failed: {audit_err}"
                )));
            }
            return Err(EgressError::ConsentDenied(
                "Outbound request cancelled atomically: federation consent changed before socket dispatch".into(),
            ));
        }

        let resp = tokio::select! {
            biased;
            _ = revoke_rx.changed() => {
                if let Err(audit_err) =
                    Self::record_outcome_strict(state, audit_id, "revoked_in_flight", None).await
                {
                    return Err(EgressError::AuditUnavailable(format!(
                        "Outbound request cancelled on concurrent consent revocation AND audit update failed: {audit_err}"
                    )));
                }
                return Err(EgressError::ConsentDenied(
                    "Outbound request cancelled atomically: federation consent changed during dispatch".into(),
                ));
            }
            res = send_fut => match res {
                Ok(r) => r,
                Err(e) => {
                    if let Err(audit_err) =
                        Self::record_outcome_strict(state, audit_id, "network_error", None).await
                    {
                        return Err(EgressError::AuditUnavailable(format!(
                            "Outbound network error ({e}) AND post-send audit update failed: {audit_err}"
                        )));
                    }
                    return Err(EgressError::Network(e.to_string()));
                }
            }
        };

        let code = resp.status().as_u16();
        let outcome = if resp.status().is_success() {
            "sent"
        } else {
            "http_error"
        };
        if let Err(audit_err) =
            Self::record_outcome_strict(state, audit_id, outcome, Some(code)).await
        {
            return Err(EgressError::AuditUnavailable(format!(
                "Outbound HTTP request completed (status {code}, outcome={outcome}) but post-send audit update failed: {audit_err}"
            )));
        }
        Ok(resp)
    }

    /// Executes a governed, Ed25519-signed peer-to-peer HTTP GET (enables `--enterprise-auth`
    /// federation bootstrap, peer discovery, manifest refresh & gossip FL status sync, N5).
    #[allow(clippy::too_many_arguments)]
    pub async fn governed_signed_get(
        &self,
        state: &AppState,
        gate: OutboundGate,
        kind: &str,
        target_peer: &str,
        url: &str,
        payload_preview: &str,
        allow_private: bool,
    ) -> Result<reqwest::Response, EgressError> {
        self.governed_get_inner(state, gate, kind, target_peer, url, payload_preview, allow_private, true)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn governed_get_inner(
        &self,
        state: &AppState,
        gate: OutboundGate,
        kind: &str,
        target_peer: &str,
        url: &str,
        payload_preview: &str,
        allow_private: bool,
        sign_peer_headers: bool,
    ) -> Result<reqwest::Response, EgressError> {
        validate_outbound_url(url, allow_private).map_err(EgressError::InvalidUrl)?;

        let _dispatch_guard = self.dispatch_gate.read().await;
        let mut revoke_rx = self.revoke_tx.subscribe();
        let admitted_epoch = *revoke_rx.borrow_and_update();

        let (audit_id, pinned_host, pinned_addrs, signed_headers) = {
            let mut node = state.node.write().await;
            if let Err(reason) = gate.check(&node.federation_policy) {
                let audit_res = node.record_egress_blocked(EgressAuditEntry {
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
                    tenant_id: None,
                });
                drop(node);
                state.flush_events().await;
                if let Err(audit_err) = audit_res {
                    tracing::error!(error = %audit_err, kind, "failed to persist blocked GET egress audit");
                    return Err(EgressError::AuditUnavailable(format!(
                        "{reason} (AND blocked egress audit persistence failed: {audit_err})"
                    )));
                }
                return Err(EgressError::ConsentDenied(reason));
            }
            let signed_headers = if sign_peer_headers {
                let ts = now_unix_secs();
                let nonce = uuid::Uuid::new_v4().to_string();
                let parsed_path = reqwest::Url::parse(url)
                    .map(|u| u.path().to_string())
                    .unwrap_or_else(|_| "/".to_string());
                let sig = node
                    .signer
                    .sign_http_request_with_nonce("GET", &parsed_path, ts, &nonce, b"");
                Some((
                    node.node_id.clone(),
                    node.signer.public_key_hex().to_string(),
                    ts.to_string(),
                    nonce,
                    sig,
                ))
            } else {
                None
            };
            drop(node);
            // Fail-closed DNS resolution & IP pinning eliminates DNS-rebinding TOCTOU (M-04/NEW-M2)
            let (pinned_host, pinned_addrs) =
                resolve_and_validate_outbound_url(url, allow_private).map_err(EgressError::InvalidUrl)?;
            let mut node = state.node.write().await;
            let audit_id = node
                .record_egress_durable(EgressAuditEntry {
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
                    tenant_id: None,
                })
                .map_err(|e| EgressError::AuditUnavailable(e.to_string()))?;
            (audit_id, pinned_host, pinned_addrs, signed_headers)
        };
        state.flush_events().await;

        let pinned_client = Self::pinned_client(&pinned_host, &pinned_addrs)?;
        let mut req = pinned_client.get(url);
        if let Some((nid, pk, ts, nonce, sig)) = signed_headers {
            req = req
                .header("X-Hive-Node-Id", nid)
                .header("X-Hive-PubKey", pk)
                .header("X-Hive-Timestamp", ts)
                .header("X-Hive-Nonce", nonce)
                .header("X-Hive-Signature", sig);
        }
        self.execute_with_revocation_guard(state, &audit_id, admitted_epoch, &mut revoke_rx, req.send())
            .await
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

        let _dispatch_guard = self.dispatch_gate.read().await;
        let mut revoke_rx = self.revoke_tx.subscribe();
        let admitted_epoch = *revoke_rx.borrow_and_update();

        let payload_tenant_id = wire_val
            .get("tenant_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let (audit_id, node_id, pub_key, sig, pinned_host, pinned_addrs) = {
            let mut node = state.node.write().await;
            if let Err(reason) = gate.check(&node.federation_policy) {
                let audit_res = node.record_egress_blocked(EgressAuditEntry {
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
                    tenant_id: payload_tenant_id.clone(),
                });
                drop(node);
                state.flush_events().await;
                if let Err(audit_err) = audit_res {
                    tracing::error!(error = %audit_err, kind, "failed to persist blocked POST egress audit");
                    return Err(EgressError::AuditUnavailable(format!(
                        "{reason} (AND blocked egress audit persistence failed: {audit_err})"
                    )));
                }
                return Err(EgressError::ConsentDenied(reason));
            }
            drop(node);
            // Fail-closed DNS resolution & IP pinning eliminates DNS-rebinding TOCTOU (M-04)
            let (pinned_host, pinned_addrs) =
                resolve_and_validate_outbound_url(&url, allow_private).map_err(EgressError::InvalidUrl)?;
            let mut node = state.node.write().await;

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
                    tenant_id: payload_tenant_id,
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
                pinned_host,
                pinned_addrs,
            )
        };
        state.flush_events().await;

        let pinned_client = Self::pinned_client(&pinned_host, &pinned_addrs)?;
        let req = pinned_client
            .post(&url)
            .header("content-type", "application/json")
            .header("x-hive-node-id", node_id)
            .header("x-hive-pubkey", pub_key)
            .header("x-hive-timestamp", ts.to_string())
            .header("x-hive-nonce", nonce)
            .header("x-hive-signature", sig)
            .body(body_bytes);

        self.execute_with_revocation_guard(state, &audit_id, admitted_epoch, &mut revoke_rx, req.send())
            .await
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

        let _dispatch_guard = self.dispatch_gate.read().await;
        let mut revoke_rx = self.revoke_tx.subscribe();
        let admitted_epoch = *revoke_rx.borrow_and_update();

        let (audit_id, pinned_host, pinned_addrs) = {
            let mut node = state.node.write().await;
            if let Err(reason) = gate.check(&node.federation_policy) {
                let audit_res = node.record_egress_blocked(EgressAuditEntry {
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
                    tenant_id: None,
                });
                drop(node);
                state.flush_events().await;
                if let Err(audit_err) = audit_res {
                    tracing::error!(error = %audit_err, kind, "failed to persist blocked custom POST egress audit");
                    return Err(EgressError::AuditUnavailable(format!(
                        "{reason} (AND blocked egress audit persistence failed: {audit_err})"
                    )));
                }
                return Err(EgressError::ConsentDenied(reason));
            }
            drop(node);
            // Fail-closed DNS resolution & IP pinning eliminates DNS-rebinding TOCTOU (M-04)
            let (pinned_host, pinned_addrs) =
                resolve_and_validate_outbound_url(url, allow_private).map_err(EgressError::InvalidUrl)?;
            let mut node = state.node.write().await;

            let audit_id = node
                .record_egress_durable(EgressAuditEntry {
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
                    tenant_id: None,
                })
                .map_err(|e| EgressError::AuditUnavailable(e.to_string()))?;
            (audit_id, pinned_host, pinned_addrs)
        };
        state.flush_events().await;

        let pinned_client = Self::pinned_client(&pinned_host, &pinned_addrs)?;
        let mut req = pinned_client.post(url).body(body_bytes);
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        if let Some(tok) = bearer_token {
            req = req.bearer_auth(tok);
        } else if let Some((user, pass)) = basic_auth {
            req = req.basic_auth(user, pass);
        }

        self.execute_with_revocation_guard(state, &audit_id, admitted_epoch, &mut revoke_rx, req.send())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::dns::Resolve;
    use std::str::FromStr;

    #[tokio::test]
    async fn pinned_only_resolver_handles_trailing_dot_fqdn_and_rejects_mismatched_hosts() {
        let pinned_addr: std::net::SocketAddr = "93.184.216.34:443".parse().unwrap();
        let resolver = PinnedOnlyResolver {
            allowed_host: "rebind.example.test".to_string(),
            addrs: vec![pinned_addr],
        };

        // Trailing-dot FQDN normalizes and resolves strictly to the pre-validated IP (ZERO GaiResolver fallback!)
        let trailing_name = reqwest::dns::Name::from_str("rebind.example.test.").unwrap();
        let resolved: Vec<std::net::SocketAddr> = resolver
            .resolve(trailing_name)
            .await
            .expect("trailing-dot pinned host must resolve cleanly")
            .collect();
        assert_eq!(resolved, vec![pinned_addr]);

        // Unpinned / mismatched hostname MUST fail closed with PermissionDenied (never falls back to system DNS)
        let other_name = reqwest::dns::Name::from_str("evil.example.test").unwrap();
        let err = resolver
            .resolve(other_name)
            .await
            .err()
            .expect("mismatched host must fail closed");
        assert!(err.to_string().contains("PinnedOnlyResolver rejected"));
    }
}
