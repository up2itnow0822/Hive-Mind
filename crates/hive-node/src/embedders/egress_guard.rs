use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use hive_core::{
    now_unix_secs, resolve_and_validate_outbound_url, validate_outbound_url, EgressAuditEntry,
    FederationPolicy, HiveStore,
};

use crate::egress::OutboundGate;

fn shared_blocking_runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("hive-node pooled embedder runtime")
    })
}

pub(crate) fn run_pooled_async<F: std::future::Future>(fut: F) -> F::Output {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            if matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) {
                tokio::task::block_in_place(|| handle.block_on(fut))
            } else {
                shared_blocking_runtime().block_on(fut)
            }
        }
        Err(_) => shared_blocking_runtime().block_on(fut),
    }
}

pub(crate) fn build_pooled_http_client(timeout_secs: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .pool_max_idle_per_host(8)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("pooled reqwest client")
}

pub(crate) fn is_loopback_endpoint(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    matches!(
        parsed.host_str(),
        Some("127.0.0.1") | Some("localhost") | Some("::1") | Some("[::1]")
    )
}

/// Shared governed-egress context for non-loopback model HTTP calls (embedders & consolidator).
#[derive(Clone)]
pub struct ModelEgressGuard {
    policy: Arc<RwLock<FederationPolicy>>,
    store: Option<Arc<HiveStore>>,
    allow_private: bool,
    force_governed: bool,
}

impl ModelEgressGuard {
    pub fn new(
        policy: FederationPolicy,
        store: Option<Arc<HiveStore>>,
        allow_private: bool,
    ) -> Self {
        Self {
            policy: Arc::new(RwLock::new(policy)),
            store,
            allow_private,
            force_governed: false,
        }
    }

    #[cfg(test)]
    pub fn with_force_governed(mut self, force: bool) -> Self {
        self.force_governed = force;
        self
    }

    pub fn set_policy(&self, policy: FederationPolicy) {
        if let Ok(mut g) = self.policy.write() {
            *g = policy;
        }
    }

    pub(crate) async fn post_json(
        &self,
        client: &reqwest::Client,
        url: &str,
        kind: &str,
        target_label: &str,
        bearer_token: Option<&str>,
        body: &serde_json::Value,
    ) -> Option<reqwest::Response> {
        let needs_gate = self.force_governed || !is_loopback_endpoint(url);
        let body_bytes = serde_json::to_vec(body).ok()?;
        if !needs_gate {
            let mut req = client
                .post(url)
                .header("content-type", "application/json")
                .body(body_bytes);
            if let Some(tok) = bearer_token {
                req = req.bearer_auth(tok);
            }
            return req.send().await.ok();
        }

        if let Err(reason) = validate_outbound_url(url, self.allow_private) {
            self.record_blocked(kind, target_label, url, &reason);
            return None;
        }
        let policy = self
            .policy
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| FederationPolicy::local_only());
        if let Err(reason) = OutboundGate::RemoteModel.check(&policy) {
            self.record_blocked(kind, target_label, url, &reason);
            return None;
        }
        if let Err(reason) = resolve_and_validate_outbound_url(url, self.allow_private) {
            self.record_blocked(kind, target_label, url, &reason);
            return None;
        }

        let audit_id = uuid::Uuid::new_v4().to_string();
        let entry = EgressAuditEntry {
            id: audit_id.clone(),
            timestamp: now_unix_secs(),
            direction: "outbound".into(),
            kind: kind.to_string(),
            target_peer: target_label.to_string(),
            endpoint: url.to_string(),
            bytes_sent: body_bytes.len(),
            fields_sent: vec!["model".into(), "input".into()],
            payload_preview: format!("{kind} ({} B)", body_bytes.len()),
            metadata_stripped: true,
            allowed: true,
            outcome: "pending".into(),
            http_status: None,
            reason: None,
            tenant_id: None,
        };
        if let Some(store) = &self.store {
            if store.append_egress_audit(&entry).is_err() {
                return None;
            }
        }

        let mut req = client
            .post(url)
            .header("content-type", "application/json")
            .body(body_bytes);
        if let Some(tok) = bearer_token {
            req = req.bearer_auth(tok);
        }
        match req.send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let outcome = if resp.status().is_success() { "sent" } else { "http_error" };
                if let Some(store) = &self.store {
                    let _ = store.update_egress_audit_outcome(&audit_id, outcome, Some(code));
                }
                Some(resp)
            }
            Err(_) => {
                if let Some(store) = &self.store {
                    let _ = store.update_egress_audit_outcome(&audit_id, "network_error", None);
                }
                None
            }
        }
    }

    fn record_blocked(&self, kind: &str, target_label: &str, url: &str, reason: &str) {
        let Some(store) = &self.store else {
            return;
        };
        let _ = store.append_egress_audit(&EgressAuditEntry {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: now_unix_secs(),
            direction: "outbound".into(),
            kind: kind.to_string(),
            target_peer: target_label.to_string(),
            endpoint: url.to_string(),
            bytes_sent: 0,
            fields_sent: Vec::new(),
            payload_preview: format!("blocked {kind}"),
            metadata_stripped: true,
            allowed: false,
            outcome: "blocked".into(),
            http_status: None,
            reason: Some(reason.to_string()),
            tenant_id: None,
        });
    }
}
