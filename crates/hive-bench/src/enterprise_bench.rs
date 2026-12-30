use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use hive_core::{
    b64url_encode, fleet_enroll_signing_bytes, now_unix_secs, EdgeType, EnterprisePrincipal,
    EnterpriseRole, FederationMode, FleetEnrollRequest, FleetHeartbeatRequest, FleetRolloutStage,
    HiveNode, IngestRequest, MemoryKind, MemoryTier, OidcJwtClaims, PrivacyTier, ProvenanceInput,
    ProvenanceSigner, SourceType, DEFAULT_TENANT_ID, MIN_K_ANONYMITY,
};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct EnterpriseRbacAuditReport {
    pub roles_verified: usize,
    pub denied_checks_enforced: usize,
    pub unauthenticated_checks_rejected: usize,
    pub query_token_vectors_rejected: usize,
    pub oidc_jwt_verified: bool,
    pub oidc_alg_none_and_expired_rejected: bool,
    pub api_key_revocation_ms: f64,
    pub jwt_revocation_ms: f64,
    pub cold_restart_revocations_persisted: bool,
    pub plaintext_key_leaks_in_sqlite: usize,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnterpriseMultiTenantAuditReport {
    pub tenants_tested: usize,
    pub recalls_executed: usize,
    pub cross_tenant_leaks: usize,
    pub cross_tenant_header_spoof_rejected: bool,
    pub cross_tenant_id_probe_blocked: bool,
    pub cross_tenant_edge_and_derivation_rejected: bool,
    pub tenant_scoped_revocation_isolated: bool,
    pub tenant_scoped_roi_and_migration_isolated: bool,
    pub cold_restart_isolation_persisted: bool,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnterpriseAuditChainAuditReport {
    pub entries_appended: usize,
    pub checkpoints_verified: usize,
    pub chain_verified: bool,
    pub sql_update_trigger_blocked: bool,
    pub sql_delete_trigger_blocked: bool,
    pub tamper_vectors_tested: usize,
    pub tamper_vectors_detected: usize,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnterpriseFleet1kReport {
    pub enrolled_nodes: usize,
    pub unsigned_enroll_rejected: bool,
    pub signed_policies_published: usize,
    pub staged_rollout_and_rollback_verified: bool,
    pub compliant_nodes: usize,
    pub drifted_nodes_expected: usize,
    pub drifted_nodes_detected: usize,
    pub offline_nodes_expected: usize,
    pub offline_nodes_detected: usize,
    pub revoked_nodes_count: usize,
    pub revoked_nodes_rejected: usize,
    pub heartbeat_p95_ms: f64,
    pub drift_detect_ms: f64,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnterpriseLearningAnalyticsAuditReport {
    pub requested_k_min: usize,
    pub k_anonymity_enforced: usize,
    pub large_cohorts_published: usize,
    pub small_cohorts_suppressed: usize,
    pub small_cohort_leaks: usize,
    pub revoked_or_deleted_excluded: usize,
    pub revoked_or_deleted_leaks: usize,
    pub tenant_isolation_verified: bool,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnterpriseMarketplaceMetricsAuditReport {
    pub catalog_manifests_verified: usize,
    pub installed_count: usize,
    pub tampered_sig_rejected: bool,
    pub overbroad_scope_rejected: bool,
    pub incompatible_semver_rejected: bool,
    pub emergency_revocation_enforced: bool,
    pub prometheus_metrics_verified: bool,
    pub metrics_rbac_enforced: bool,
    pub metrics_series_checked: usize,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone)]
pub struct EnterpriseAllReports {
    pub rbac: EnterpriseRbacAuditReport,
    pub multitenant: EnterpriseMultiTenantAuditReport,
    pub audit_chain: EnterpriseAuditChainAuditReport,
    pub fleet_1k: EnterpriseFleet1kReport,
    pub learning_analytics: EnterpriseLearningAnalyticsAuditReport,
    pub marketplace_metrics: EnterpriseMarketplaceMetricsAuditReport,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .unwrap()
        .port()
}

struct DaemonGuard(Child);
impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_enterprise_hived(
    hived_bin: &Path,
    db_path: &Path,
    port: u16,
    bootstrap_token: &str,
    oidc_pubkey_hex: &str,
) -> DaemonGuard {
    let child = Command::new(hived_bin)
        .args([
            "--node-id",
            "bench-enterprise",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--db",
            db_path.to_str().unwrap(),
            "--federation-mode",
            "local-only",
            "--gossip-interval-secs",
            "0",
            "--enterprise-auth",
            "--api-token",
            bootstrap_token,
            "--oidc-issuer-pubkey",
            oidc_pubkey_hex,
            "--oidc-expected-iss",
            "https://idp.bench.local",
            "--oidc-expected-aud",
            "hive-mind",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn hived for enterprise benchmark");
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        if let Ok(r) = client.get(format!("http://127.0.0.1:{port}/health")).send() {
            if r.status().is_success() {
                return DaemonGuard(child);
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("hived enterprise benchmark daemon failed to become healthy on port {port}");
}

fn admin_principal() -> EnterprisePrincipal {
    EnterprisePrincipal {
        subject: "bench-fleet-admin".into(),
        key_id: None,
        tenant_id: DEFAULT_TENANT_ID.into(),
        role: EnterpriseRole::FleetAdmin,
        auth_method: "bench_admin".into(),
        token_jti: None,
        expires_at: None,
    }
}

fn sign_bench_jwt(signer: &ProvenanceSigner, claims: &OidcJwtClaims) -> String {
    let hdr_b64 = b64url_encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let payload_b64 = b64url_encode(&serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{hdr_b64}.{payload_b64}");
    let sig_hex = signer.sign_raw_bytes(signing_input.as_bytes());
    let sig_bytes = hex::decode(&sig_hex).unwrap();
    let sig_b64 = b64url_encode(&sig_bytes);
    format!("{signing_input}.{sig_b64}")
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64) * p).ceil() as usize;
    sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
}

pub fn run_enterprise_benchmark_suite(hived_bin: &Path, quiet: bool) -> EnterpriseAllReports {
    if !quiet {
        println!("[10/10] Enterprise v2.0.0 Suite (RBAC/OIDC, Multi-Tenant, Tamper-Evident Audit, 1,000-Node Fleet, k>=5 Analytics, Marketplace + /metrics)");
    }

    let dir = std::env::temp_dir().join(format!("hive-bench-ent-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Live HTTP RBAC, OIDC JWT, Query-Token-401, Multi-Tenant & /metrics via real `hived`
    let (rbac, multitenant, prom_ok, prom_rbac_ok, prom_series) =
        bench_live_http_rbac_multitenant_and_metrics(hived_bin, &dir);

    // 2. Append-Only Hash-Chained Audit Log + Triggers + 4-Vector Tamper Detection
    let audit_chain = bench_audit_chain_immutability(&dir);

    // 3. 1,000-Node Managed Fleet Scale, Policy Rollout, Drift & Revocation
    let fleet_1k = bench_fleet_1k(&dir);

    // 4. Privacy-Preserving Organizational Learning Analytics (k >= 5)
    let learning_analytics = bench_learning_analytics_k5(&dir);

    // 5. Signed Commercial Marketplace + Combine with live /metrics verification
    let marketplace_metrics =
        bench_marketplace_and_metrics(&dir, prom_ok, prom_rbac_ok, prom_series);

    let _ = std::fs::remove_dir_all(&dir);

    if !quiet {
        println!(
            "  E1 RBAC/OIDC  : roles={} | denied={} | qs_401={} | key_rev={:.2}ms | jwt_rev={:.2}ms | cold_restart={}",
            rbac.roles_verified,
            rbac.denied_checks_enforced,
            rbac.query_token_vectors_rejected,
            rbac.api_key_revocation_ms,
            rbac.jwt_revocation_ms,
            rbac.cold_restart_revocations_persisted
        );
        println!(
            "  E2 MultiTenant: tenants={} | recalls={} | leaks={} | rev_iso={} | roi_mig_iso={} | cold={}",
            multitenant.tenants_tested,
            multitenant.recalls_executed,
            multitenant.cross_tenant_leaks,
            multitenant.tenant_scoped_revocation_isolated,
            multitenant.tenant_scoped_roi_and_migration_isolated,
            multitenant.cold_restart_isolation_persisted
        );
        println!(
            "  E3 AuditChain : entries={} | checkpoints={} | verified={} | sql_triggers={}/{} | tamper_caught={}/{}",
            audit_chain.entries_appended,
            audit_chain.checkpoints_verified,
            audit_chain.chain_verified,
            audit_chain.sql_update_trigger_blocked,
            audit_chain.sql_delete_trigger_blocked,
            audit_chain.tamper_vectors_detected,
            audit_chain.tamper_vectors_tested
        );
        println!(
            "  P2.1 Fleet 1k : enrolled={} | compliant={} | drift={}/{} | offline={}/{} | revoked_rej={}/{} | hb_p95={:.2}ms | drift_ms={:.2}ms",
            fleet_1k.enrolled_nodes,
            fleet_1k.compliant_nodes,
            fleet_1k.drifted_nodes_detected,
            fleet_1k.drifted_nodes_expected,
            fleet_1k.offline_nodes_detected,
            fleet_1k.offline_nodes_expected,
            fleet_1k.revoked_nodes_rejected,
            fleet_1k.revoked_nodes_count,
            fleet_1k.heartbeat_p95_ms,
            fleet_1k.drift_detect_ms
        );
        println!(
            "  P2.2 Analytics: k_enforced={} (req={}) | published={} | suppressed={} | small_leaks={} | rev_leaks={}",
            learning_analytics.k_anonymity_enforced,
            learning_analytics.requested_k_min,
            learning_analytics.large_cohorts_published,
            learning_analytics.small_cohorts_suppressed,
            learning_analytics.small_cohort_leaks,
            learning_analytics.revoked_or_deleted_leaks
        );
        println!(
            "  P2.3 Market   : verified={} | installed={} | rev_enforced={} | prom_metrics={} (series={}, rbac={})\n",
            marketplace_metrics.catalog_manifests_verified,
            marketplace_metrics.installed_count,
            marketplace_metrics.emergency_revocation_enforced,
            marketplace_metrics.prometheus_metrics_verified,
            marketplace_metrics.metrics_series_checked,
            marketplace_metrics.metrics_rbac_enforced
        );
    }

    EnterpriseAllReports {
        rbac,
        multitenant,
        audit_chain,
        fleet_1k,
        learning_analytics,
        marketplace_metrics,
    }
}

fn bench_live_http_rbac_multitenant_and_metrics(
    hived_bin: &Path,
    dir: &Path,
) -> (
    EnterpriseRbacAuditReport,
    EnterpriseMultiTenantAuditReport,
    bool,
    bool,
    usize,
) {
    let t_rbac = Instant::now();
    let db_path = dir.join("http_ent.db");
    let bootstrap_tok = "hive-bench-bootstrap-fleet-admin-token-v2";
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // Start live hived --enterprise-auth with a dedicated Ed25519 OIDC issuer keypair (H-04 key separation)
    let oidc_signer = ProvenanceSigner::generate_ephemeral("bench-oidc-idp");
    let oidc_pub = oidc_signer.public_key_hex().to_string();
    let guard1 = spawn_enterprise_hived(hived_bin, &db_path, port, bootstrap_tok, &oidc_pub);

    // 1. Unauthenticated rejection checks
    let mut unauth_rejected = 0usize;
    for path in [
        "/v1/engrams",
        "/v1/enterprise/tenants",
        "/v1/enterprise/keys",
        "/v1/enterprise/audit",
        "/v1/enterprise/fleet/drift",
        "/metrics",
    ] {
        let r = client.get(format!("{base}{path}")).send().unwrap();
        if r.status() == reqwest::StatusCode::UNAUTHORIZED {
            unauth_rejected += 1;
        }
    }

    // 2. Query-string credential rejection checks (even with valid bearer header!)
    let mut qs_rejected = 0usize;
    for qs in [
        format!("token={bootstrap_tok}"),
        format!("api_key={bootstrap_tok}"),
        format!("access_token={bootstrap_tok}"),
    ] {
        let r = client
            .get(format!("{base}/v1/engrams?{qs}"))
            .bearer_auth(bootstrap_tok)
            .send()
            .unwrap();
        if r.status() == reqwest::StatusCode::UNAUTHORIZED {
            qs_rejected += 1;
        }
    }

    // 3. Create 3 tenants + mint keys across all 5 roles
    for (tid, name) in [
        ("tenant-alpha", "Alpha Corp"),
        ("tenant-beta", "Beta Inc"),
        ("tenant-gamma", "Gamma Labs"),
    ] {
        let r = client
            .post(format!("{base}/v1/enterprise/tenants"))
            .bearer_auth(bootstrap_tok)
            .json(&serde_json::json!({ "tenant_id": tid, "display_name": name }))
            .send()
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
    }

    let mint = |tid: &str, role: &str, label: &str| -> (String, String) {
        let r = client
            .post(format!("{base}/v1/enterprise/keys"))
            .bearer_auth(bootstrap_tok)
            .json(&serde_json::json!({ "tenant_id": tid, "role": role, "label": label }))
            .send()
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let v: serde_json::Value = r.json().unwrap();
        (
            v["record"]["key_id"].as_str().unwrap().to_string(),
            v["plaintext_api_key"].as_str().unwrap().to_string(),
        )
    };

    let (_v_id, alpha_viewer) = mint("tenant-alpha", "viewer", "v1");
    let (_a_id, alpha_auditor) = mint("tenant-alpha", "auditor", "a1");
    let (op_a_id, alpha_op) = mint("tenant-alpha", "operator", "o1");
    let (_ta_id, alpha_ta) = mint("tenant-alpha", "tenant_admin", "ta1");
    let (_fa_id, fleet_admin_key) = mint(DEFAULT_TENANT_ID, "fleet_admin", "fa1");
    let (_op_b_id, beta_op) = mint("tenant-beta", "operator", "ob1");
    let (_op_g_id, gamma_op) = mint("tenant-gamma", "operator", "og1");

    // Verify all 5 roles authenticate via /v1/enterprise/whoami
    let mut roles_verified = 0usize;
    for (tok, expected_role) in [
        (&alpha_viewer, "viewer"),
        (&alpha_auditor, "auditor"),
        (&alpha_op, "operator"),
        (&alpha_ta, "tenant_admin"),
        (&fleet_admin_key, "fleet_admin"),
    ] {
        let w: serde_json::Value = client
            .get(format!("{base}/v1/enterprise/whoami"))
            .bearer_auth(tok)
            .send()
            .unwrap()
            .json()
            .unwrap();
        if w["role"].as_str() == Some(expected_role) {
            roles_verified += 1;
        }
    }

    // 4. Exhaustive RBAC deny-by-default checks (>= 12 denied checks)
    let mut denied_enforced = 0usize;
    let deny_calls: Vec<reqwest::StatusCode> = vec![
        client.post(format!("{base}/v1/ingest")).bearer_auth(&alpha_viewer).json(&serde_json::json!({"content":"no"})).send().unwrap().status(),
        client.get(format!("{base}/v1/enterprise/audit")).bearer_auth(&alpha_viewer).send().unwrap().status(),
        client.get(format!("{base}/metrics")).bearer_auth(&alpha_viewer).send().unwrap().status(),
        client.get(format!("{base}/v1/enterprise/keys")).bearer_auth(&alpha_viewer).send().unwrap().status(),
        client.get(format!("{base}/v1/enterprise/fleet/drift")).bearer_auth(&alpha_viewer).send().unwrap().status(),
        client.get(format!("{base}/v1/engrams")).bearer_auth(&alpha_auditor).send().unwrap().status(),
        client.post(format!("{base}/v1/ingest")).bearer_auth(&alpha_auditor).json(&serde_json::json!({"content":"no"})).send().unwrap().status(),
        client.post(format!("{base}/v1/enterprise/keys")).bearer_auth(&alpha_auditor).json(&serde_json::json!({"role":"viewer","label":"no"})).send().unwrap().status(),
        client.get(format!("{base}/v1/enterprise/keys")).bearer_auth(&alpha_op).send().unwrap().status(),
        client.post(format!("{base}/v1/enterprise/tenants")).bearer_auth(&alpha_op).json(&serde_json::json!({"tenant_id":"no","display_name":"no"})).send().unwrap().status(),
        client.post(format!("{base}/v1/enterprise/tenants")).bearer_auth(&alpha_ta).json(&serde_json::json!({"tenant_id":"no","display_name":"no"})).send().unwrap().status(),
        client.post(format!("{base}/v1/enterprise/keys")).bearer_auth(&alpha_ta).json(&serde_json::json!({"tenant_id":"tenant-alpha","role":"fleet_admin","label":"esc"})).send().unwrap().status(),
        client.post(format!("{base}/v1/enterprise/fleet/policies")).bearer_auth(&alpha_ta).json(&serde_json::json!({"version":"p1","federation_mode":"local_only","privacy_ceiling":"local_only","require_peer_auth":true,"max_ttl_days":30})).send().unwrap().status(),
        client.post(format!("{base}/v1/enterprise/marketplace/install")).bearer_auth(&alpha_ta).json(&serde_json::json!({"integration_id":"claude-code-enterprise"})).send().unwrap().status(),
    ];
    for st in deny_calls {
        if st == reqwest::StatusCode::FORBIDDEN {
            denied_enforced += 1;
        }
    }

    // 5. Live Prometheus /metrics verification (fleet_admin sees all 12 series; single-tenant auditor
    // sees tenant-scoped series only and omits global egress/marketplace counters; viewer denied)
    let prom_resp = client
        .get(format!("{base}/metrics"))
        .bearer_auth(&fleet_admin_key)
        .send()
        .unwrap();
    let prom_status = prom_resp.status();
    let prom_body = prom_resp.text().unwrap_or_default();
    let required_series = [
        "hive_engrams_total",
        "hive_engrams_active",
        "hive_tenants_total",
        "hive_recall_requests_total",
        "hive_recall_latency_ms_p50",
        "hive_recall_latency_ms_p95",
        "hive_egress_confirmed_bytes_total",
        "hive_audit_chain_length",
        "hive_fleet_nodes_online",
        "hive_fleet_nodes_drifted",
        "hive_fleet_nodes_revoked",
        "hive_marketplace_installed_total",
    ];
    let prom_series = required_series
        .iter()
        .filter(|s| prom_body.contains(**s))
        .count();
    let auditor_prom_resp = client
        .get(format!("{base}/metrics"))
        .bearer_auth(&alpha_auditor)
        .send()
        .unwrap();
    let auditor_prom_status = auditor_prom_resp.status();
    let auditor_prom_body = auditor_prom_resp.text().unwrap_or_default();
    let auditor_scoped_ok = auditor_prom_status == reqwest::StatusCode::OK
        && auditor_prom_body.contains("hive_engrams_total")
        && !auditor_prom_body.contains("hive_egress_confirmed_bytes_total")
        && !auditor_prom_body.contains("hive_marketplace_installed_total");
    let prom_ok = prom_status == reqwest::StatusCode::OK
        && prom_series == required_series.len()
        && auditor_scoped_ok;
    let viewer_metrics_403 = client
        .get(format!("{base}/metrics"))
        .bearer_auth(&alpha_viewer)
        .send()
        .unwrap()
        .status()
        == reqwest::StatusCode::FORBIDDEN;
    let prom_rbac_ok = viewer_metrics_403 && unauth_rejected >= 6;

    // 6. OIDC EdDSA JWT verification + alg:none / expired / iss+aud rejections (dedicated IdP signer)
    let now = now_unix_secs();
    let claims = OidcJwtClaims {
        sub: "oidc-bench-user".into(),
        jti: "jti-bench-rev-1".into(),
        tenant_id: "tenant-alpha".into(),
        role: "viewer".into(),
        exp: now + 3600,
        nbf: Some(now - 5),
        iss: Some("https://idp.bench.local".into()),
        aud: Some(serde_json::json!("hive-mind")),
    };
    let valid_jwt = sign_bench_jwt(&oidc_signer, &claims);
    let alg_none_jwt = format!(
        "{}.{}.",
        b64url_encode(br#"{"alg":"none","typ":"JWT"}"#),
        b64url_encode(&serde_json::to_vec(&claims).unwrap())
    );
    let mut exp_claims = claims.clone();
    exp_claims.exp = now - 30;
    let expired_jwt = sign_bench_jwt(&oidc_signer, &exp_claims);

    let oidc_jwt_verified = client
        .get(format!("{base}/v1/engrams"))
        .bearer_auth(&valid_jwt)
        .send()
        .unwrap()
        .status()
        == reqwest::StatusCode::OK;
    let oidc_alg_none_and_expired_rejected = client
        .get(format!("{base}/v1/engrams"))
        .bearer_auth(&alg_none_jwt)
        .send()
        .unwrap()
        .status()
        == reqwest::StatusCode::UNAUTHORIZED
        && client
            .get(format!("{base}/v1/engrams"))
            .bearer_auth(&expired_jwt)
            .send()
            .unwrap()
            .status()
            == reqwest::StatusCode::UNAUTHORIZED;

    // 7. Multi-Tenant Live HTTP Isolation Suite (3 tenants)
    let t_mt = Instant::now();
    let mut tenant_engram_ids: Vec<(&str, String, &str, &str)> = Vec::new();
    for (tid, tok, secret) in [
        ("tenant-alpha", alpha_op.as_str(), "SECRET_ALPHA_9012"),
        ("tenant-beta", beta_op.as_str(), "SECRET_BETA_4821"),
        ("tenant-gamma", gamma_op.as_str(), "SECRET_GAMMA_7355"),
    ] {
        let ing: serde_json::Value = client
            .post(format!("{base}/v1/ingest"))
            .bearer_auth(tok)
            .json(&serde_json::json!({
                "content": format!("Production checkout database vault key {secret} rotation guide"),
                "tier": "long",
                "tags": ["vault", "checkout"],
                "provenance": { "source_id": "doc:vault-shared", "author_agent": tid }
            }))
            .send()
            .unwrap()
            .json()
            .unwrap();
        tenant_engram_ids.push((tid, ing["id"].as_str().unwrap().to_string(), tok, secret));
    }

    let mut recalls_executed = 0usize;
    let mut cross_tenant_leaks = 0usize;
    for round in 0..10 {
        for (tid, _eid, tok, own_secret) in &tenant_engram_ids {
            let res: serde_json::Value = client
                .post(format!("{base}/v1/recall"))
                .bearer_auth(*tok)
                .json(&serde_json::json!({
                    "query_text": format!("Production checkout database vault key rotation {round}"),
                    "top_k": 10
                }))
                .send()
                .unwrap()
                .json()
                .unwrap();
            recalls_executed += 1;
            let body = res.to_string();
            if !body.contains(own_secret) {
                cross_tenant_leaks += 1;
            }
            for (other_tid, _, _, other_secret) in &tenant_engram_ids {
                if other_tid != tid && body.contains(other_secret) {
                    cross_tenant_leaks += 1;
                }
            }
            // FTS5 search check
            let page: serde_json::Value = client
                .get(format!("{base}/v1/engrams?q=checkout"))
                .bearer_auth(*tok)
                .send()
                .unwrap()
                .json()
                .unwrap();
            let page_txt = page.to_string();
            for (other_tid, _, _, other_secret) in &tenant_engram_ids {
                if other_tid != tid && page_txt.contains(other_secret) {
                    cross_tenant_leaks += 1;
                }
            }
        }
    }

    let cross_tenant_header_spoof_rejected = client
        .get(format!("{base}/v1/engrams"))
        .bearer_auth(&beta_op)
        .header("X-Hive-Tenant-Id", "tenant-alpha")
        .send()
        .unwrap()
        .status()
        == reqwest::StatusCode::FORBIDDEN;

    let alpha_eid = &tenant_engram_ids[0].1;
    let beta_eid = &tenant_engram_ids[1].1;
    let cross_tenant_id_probe_blocked = client
        .get(format!("{base}/v1/engrams/{alpha_eid}"))
        .bearer_auth(&beta_op)
        .send()
        .unwrap()
        .status()
        == reqwest::StatusCode::NOT_FOUND
        && client
            .post(format!("{base}/v1/engrams/{alpha_eid}/pin"))
            .bearer_auth(&beta_op)
            .send()
            .unwrap()
            .status()
            == reqwest::StatusCode::NOT_FOUND;

    let cross_tenant_edge_and_derivation_rejected = client
        .post(format!("{base}/v1/link"))
        .bearer_auth(&beta_op)
        .json(&serde_json::json!({
            "from_id": beta_eid,
            "to_id": alpha_eid,
            "edge_type": EdgeType::Associates,
            "weight": 0.9
        }))
        .send()
        .unwrap()
        .status()
        == reqwest::StatusCode::NOT_FOUND
        && client
            .post(format!("{base}/v1/ingest"))
            .bearer_auth(&beta_op)
            .json(&serde_json::json!({
                "content": "cross tenant derived attempt",
                "provenance": { "source_id": "doc:cross", "derived_from_ids": [alpha_eid] }
            }))
            .send()
            .unwrap()
            .status()
            == reqwest::StatusCode::BAD_REQUEST;

    // Tenant-scoped revocation in alpha leaves beta intact
    assert_eq!(
        client
            .post(format!("{base}/v1/provenance/sources/revoke"))
            .bearer_auth(&alpha_op)
            .json(&serde_json::json!({"source_id": "doc:vault-shared", "reason": "alpha_rotation"}))
            .send()
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let beta_after: serde_json::Value = client
        .get(format!("{base}/v1/engrams/{beta_eid}"))
        .bearer_auth(&beta_op)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let tenant_scoped_revocation_isolated =
        !beta_after["summary"]["provenance"]["revoked"].as_bool().unwrap_or(true);

    // Tenant-scoped ROI & Migration export isolation
    for (tok, hive_in) in [(&beta_op, 1200u64), (&gamma_op, 3000u64)] {
        for (arm, in_tok) in [("no_memory", 10_000u64), ("hive_mind", hive_in)] {
            let _ = client
                .post(format!("{base}/v1/analytics/roi/record"))
                .bearer_auth(tok)
                .json(&serde_json::json!({
                    "id": "",
                    "timestamp": now,
                    "workflow": "ops",
                    "task_id": "shared-mt-task",
                    "arm": arm,
                    "input_tokens": in_tok,
                    "cached_input_tokens": 0,
                    "output_tokens": 400,
                    "embedding_tokens": 0,
                    "hive_ops": 1,
                    "retries": 0,
                    "latency_ms": 20.0,
                    "task_succeeded": true,
                    "llm_cost_usd": 0.0,
                    "hive_operating_cost_usd": 0.001,
                    "total_cost_usd": 0.0
                }))
                .send()
                .unwrap();
        }
    }
    let roi_beta: serde_json::Value = client
        .get(format!("{base}/v1/analytics/roi"))
        .bearer_auth(&beta_op)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let exp_beta: serde_json::Value = client
        .post(format!("{base}/v1/migrate/export"))
        .bearer_auth(&beta_op)
        .json(&serde_json::json!({"format": "hive_portable_v1"}))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let exp_payload = exp_beta["payload"].as_str().unwrap_or("");
    let tenant_scoped_roi_and_migration_isolated =
        roi_beta["total_telemetry_records"].as_u64() == Some(2)
            && exp_payload.contains("SECRET_BETA_4821")
            && !exp_payload.contains("SECRET_GAMMA_7355")
            && !exp_payload.contains("SECRET_ALPHA_9012");

    // 8. Instant API Key & JWT Revocation timing (< 1s)
    let t_krev = Instant::now();
    assert_eq!(
        client
            .post(format!("{base}/v1/enterprise/keys/{op_a_id}/revoke"))
            .bearer_auth(&alpha_ta)
            .json(&serde_json::json!({"reason": "bench_revoke"}))
            .send()
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let key_revoked_live = client
        .get(format!("{base}/v1/engrams"))
        .bearer_auth(&alpha_op)
        .send()
        .unwrap()
        .status()
        == reqwest::StatusCode::UNAUTHORIZED;
    let api_key_revocation_ms = if key_revoked_live {
        t_krev.elapsed().as_secs_f64() * 1000.0
    } else {
        99_999.0
    };

    let t_jrev = Instant::now();
    assert_eq!(
        client
            .post(format!("{base}/v1/enterprise/tokens/revoke"))
            .bearer_auth(&fleet_admin_key)
            .json(&serde_json::json!({"token_id": "jti-bench-rev-1", "reason": "bench_logout"}))
            .send()
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let jwt_revoked_live = client
        .get(format!("{base}/v1/engrams"))
        .bearer_auth(&valid_jwt)
        .send()
        .unwrap()
        .status()
        == reqwest::StatusCode::UNAUTHORIZED;
    let jwt_revocation_ms = if jwt_revoked_live {
        t_jrev.elapsed().as_secs_f64() * 1000.0
    } else {
        99_999.0
    };

    // Plaintext secret scan in SQLite
    let plaintext_key_leaks_in_sqlite = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM enterprise_api_keys WHERE key_hash_sha256 = ?1 OR key_prefix = ?1",
                rusqlite::params![&alpha_op],
                |r| r.get(0),
            )
            .unwrap();
        cnt.max(0) as usize
    };

    // 9. Cold restart hived and re-verify revocations + multi-tenant isolation persist!
    drop(guard1);
    let port2 = free_port();
    let base2 = format!("http://127.0.0.1:{port2}");
    let _guard2 = spawn_enterprise_hived(hived_bin, &db_path, port2, bootstrap_tok, &oidc_pub);

    let cold_restart_revocations_persisted = client
        .get(format!("{base2}/v1/engrams"))
        .bearer_auth(&alpha_op)
        .send()
        .unwrap()
        .status()
        == reqwest::StatusCode::UNAUTHORIZED
        && client
            .get(format!("{base2}/v1/engrams"))
            .bearer_auth(&valid_jwt)
            .send()
            .unwrap()
            .status()
            == reqwest::StatusCode::UNAUTHORIZED
        && client
            .get(format!("{base2}/v1/enterprise/whoami"))
            .bearer_auth(&alpha_ta)
            .send()
            .unwrap()
            .status()
            == reqwest::StatusCode::OK;

    let cold_beta: serde_json::Value = client
        .get(format!("{base2}/v1/engrams?q=checkout"))
        .bearer_auth(&beta_op)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let cold_beta_txt = cold_beta.to_string();
    let cold_restart_isolation_persisted = cold_beta_txt.contains("SECRET_BETA_4821")
        && !cold_beta_txt.contains("SECRET_GAMMA_7355")
        && !cold_beta_txt.contains("SECRET_ALPHA_9012");

    let mt_elapsed = t_mt.elapsed().as_secs_f64() * 1000.0;
    let rbac_elapsed = t_rbac.elapsed().as_secs_f64() * 1000.0;

    (
        EnterpriseRbacAuditReport {
            roles_verified,
            denied_checks_enforced: denied_enforced,
            unauthenticated_checks_rejected: unauth_rejected,
            query_token_vectors_rejected: qs_rejected,
            oidc_jwt_verified,
            oidc_alg_none_and_expired_rejected,
            api_key_revocation_ms,
            jwt_revocation_ms,
            cold_restart_revocations_persisted,
            plaintext_key_leaks_in_sqlite,
            elapsed_ms: rbac_elapsed,
        },
        EnterpriseMultiTenantAuditReport {
            tenants_tested: 3,
            recalls_executed,
            cross_tenant_leaks,
            cross_tenant_header_spoof_rejected,
            cross_tenant_id_probe_blocked,
            cross_tenant_edge_and_derivation_rejected,
            tenant_scoped_revocation_isolated,
            tenant_scoped_roi_and_migration_isolated,
            cold_restart_isolation_persisted,
            elapsed_ms: mt_elapsed,
        },
        prom_ok,
        prom_rbac_ok,
        prom_series,
    )
}

fn bench_audit_chain_immutability(dir: &Path) -> EnterpriseAuditChainAuditReport {
    let t0 = Instant::now();
    let db_path = dir.join("audit_chain.db");
    let admin = admin_principal();

    let (entries_appended, checkpoints_verified, chain_verified, upd_blk, del_blk) = {
        let mut node = HiveNode::open_persistent("bench-audit", &db_path).unwrap();
        for i in 1..=25 {
            node.record_enterprise_audit(
                DEFAULT_TENANT_ID,
                "bench-operator",
                "operator",
                &format!("memory.audit.{i}"),
                &format!("engram:{i}"),
                "allowed",
                &serde_json::json!({"idx": i}),
            )
            .unwrap();
        }
        let _ = node.create_audit_checkpoint(&admin).unwrap();
        let rep = node.verify_enterprise_audit_chain().unwrap();
        let (u, d) = node.probe_audit_chain_sql_immutability();
        (
            rep.entries_checked,
            rep.checkpoints_checked,
            rep.verified,
            u,
            d,
        )
    };

    let tamper_sqls = [
        "DROP TRIGGER trg_enterprise_audit_no_update; UPDATE enterprise_audit_chain SET outcome = 'tampered' WHERE seq = 10;",
        "DROP TRIGGER trg_enterprise_audit_no_delete; DELETE FROM enterprise_audit_chain WHERE seq = 12;",
        "DROP TRIGGER trg_enterprise_audit_no_update; UPDATE enterprise_audit_chain SET seq = 9999 WHERE seq = 5; UPDATE enterprise_audit_chain SET seq = 5 WHERE seq = 6; UPDATE enterprise_audit_chain SET seq = 6 WHERE seq = 9999;",
        "DROP TRIGGER trg_enterprise_audit_no_delete; DELETE FROM enterprise_audit_chain WHERE seq >= 22;",
    ];
    let mut detected = 0usize;
    for (idx, sql) in tamper_sqls.iter().enumerate() {
        let clone_db = dir.join(format!("audit_tamper_{idx}.db"));
        std::fs::copy(&db_path, &clone_db).unwrap();
        {
            let c = rusqlite::Connection::open(&clone_db).unwrap();
            c.execute_batch(sql).unwrap();
        }
        let rep = HiveNode::open_persistent("bench-audit", &clone_db)
            .unwrap()
            .verify_enterprise_audit_chain()
            .unwrap();
        if !rep.verified {
            detected += 1;
        }
    }

    EnterpriseAuditChainAuditReport {
        entries_appended,
        checkpoints_verified,
        chain_verified,
        sql_update_trigger_blocked: upd_blk,
        sql_delete_trigger_blocked: del_blk,
        tamper_vectors_tested: tamper_sqls.len(),
        tamper_vectors_detected: detected,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}

fn bench_fleet_1k(dir: &Path) -> EnterpriseFleet1kReport {
    let t0 = Instant::now();
    let db_path = dir.join("fleet_1k.db");
    let admin = admin_principal();
    let now = now_unix_secs();

    let mut node = HiveNode::open_persistent("bench-fleet", &db_path).unwrap();
    node.create_tenant("fleet-org", "Fleet Org", &admin).unwrap();

    // Enroll 1,000 Ed25519-signed fleet nodes
    let mut first_pub = String::new();
    for i in 0..1000usize {
        let nid = format!("fleet-node-{i:04}");
        let s = ProvenanceSigner::generate_ephemeral(&nid);
        if i == 0 {
            first_pub = s.public_key_hex().to_string();
        }
        let msg = fleet_enroll_signing_bytes(&nid, "fleet-org", s.public_key_hex(), now);
        let sig = s.sign_raw_bytes(&msg);
        node.enroll_fleet_node(
            FleetEnrollRequest {
                node_id: nid,
                tenant_id: "fleet-org".into(),
                pubkey_hex: s.public_key_hex().to_string(),
                enrolled_at: now,
                enrollment_sig_hex: sig,
            },
            &admin,
        )
        .unwrap();
    }

    // Unsigned / forged enrollment rejected fail-closed
    let unsigned_enroll_rejected = node
        .enroll_fleet_node(
            FleetEnrollRequest {
                node_id: "forged-node".into(),
                tenant_id: "fleet-org".into(),
                pubkey_hex: first_pub,
                enrolled_at: now,
                enrollment_sig_hex: "00".repeat(64),
            },
            &admin,
        )
        .is_err();

    let pol_v1 = node
        .publish_fleet_policy(
            "pol-v1",
            FederationMode::LocalOnly,
            PrivacyTier::LocalOnly,
            true,
            90,
            &admin,
        )
        .unwrap();
    let pol_v2 = node
        .publish_fleet_policy(
            "pol-v2",
            FederationMode::ExplicitOptIn,
            PrivacyTier::AbstractOnly,
            true,
            60,
            &admin,
        )
        .unwrap();

    // Staged rollout: Canary (50) -> Wave (250) -> Full (1000) -> RolledBack (to v1) -> Full (v2)
    let r_v1 = node
        .apply_fleet_rollout(None, &pol_v1.version, FleetRolloutStage::Full, &admin)
        .unwrap();
    let r_can = node
        .apply_fleet_rollout(None, &pol_v2.version, FleetRolloutStage::Canary, &admin)
        .unwrap();
    let r_wave = node
        .apply_fleet_rollout(
            Some(&r_can.rollout_id),
            &pol_v2.version,
            FleetRolloutStage::Wave,
            &admin,
        )
        .unwrap();
    let r_full = node
        .apply_fleet_rollout(
            Some(&r_can.rollout_id),
            &pol_v2.version,
            FleetRolloutStage::Full,
            &admin,
        )
        .unwrap();
    let r_rb = node
        .apply_fleet_rollout(
            Some(&r_can.rollout_id),
            &pol_v2.version,
            FleetRolloutStage::RolledBack,
            &admin,
        )
        .unwrap();
    let r_final = node
        .apply_fleet_rollout(None, &pol_v2.version, FleetRolloutStage::Full, &admin)
        .unwrap();

    let staged_rollout_and_rollback_verified = r_v1.target_node_ids.len() == 1000
        && r_can.target_node_ids.len() == 50
        && r_wave.target_node_ids.len() == 250
        && r_full.target_node_ids.len() == 1000
        && r_rb.stage == FleetRolloutStage::RolledBack
        && r_final.target_node_ids.len() == 1000;

    // Revoke 10 nodes (990..1000)
    let mut revoked_rejected = 0usize;
    for i in 990..1000usize {
        let nid = format!("fleet-node-{i:04}");
        node.revoke_fleet_node(&nid, "decommissioned_bench", &admin)
            .unwrap();
        let hb_err = node
            .fleet_heartbeat(
                FleetHeartbeatRequest {
                    node_id: nid,
                    applied_policy_version: Some(pol_v2.version.clone()),
                    applied_policy_sha256: Some(pol_v2.policy_sha256.clone()),
                    engram_count: 10,
                    timestamp: Some(now),
                    heartbeat_sig_hex: None,
                },
                &admin,
            )
            .is_err();
        if hb_err {
            revoked_rejected += 1;
        }
    }

    // Heartbeats for 990 non-revoked nodes: 865 compliant, 100 drifted, 25 offline
    let mut hb_latencies = Vec::with_capacity(990);
    for i in 0..990usize {
        let nid = format!("fleet-node-{i:04}");
        let (pver, psha, ts) = if i < 865 {
            (Some(pol_v2.version.clone()), Some(pol_v2.policy_sha256.clone()), now)
        } else if i < 965 {
            (Some(pol_v1.version.clone()), Some(pol_v1.policy_sha256.clone()), now)
        } else {
            (Some(pol_v2.version.clone()), Some(pol_v2.policy_sha256.clone()), now - 600)
        };
        let thb = Instant::now();
        node.fleet_heartbeat(
            FleetHeartbeatRequest {
                node_id: nid,
                applied_policy_version: pver,
                applied_policy_sha256: psha,
                engram_count: 500 + (i as u64),
                timestamp: Some(ts),
                heartbeat_sig_hex: None,
            },
            &admin,
        )
        .unwrap();
        hb_latencies.push(thb.elapsed().as_secs_f64() * 1000.0);
    }
    hb_latencies.sort_by(|a, b| a.total_cmp(b));
    let heartbeat_p95_ms = percentile_sorted(&hb_latencies, 0.95);

    let t_drift = Instant::now();
    let drift = node.detect_fleet_drift(120, Some(now), &admin).unwrap();
    let drift_detect_ms = t_drift.elapsed().as_secs_f64() * 1000.0;

    EnterpriseFleet1kReport {
        enrolled_nodes: drift.total_enrolled,
        unsigned_enroll_rejected,
        signed_policies_published: 2,
        staged_rollout_and_rollback_verified,
        compliant_nodes: drift.compliant_nodes,
        drifted_nodes_expected: 100,
        drifted_nodes_detected: drift.drifted_nodes,
        offline_nodes_expected: 25,
        offline_nodes_detected: drift.offline_nodes,
        revoked_nodes_count: 10,
        revoked_nodes_rejected: revoked_rejected,
        heartbeat_p95_ms,
        drift_detect_ms,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}

fn bench_learning_analytics_k5(dir: &Path) -> EnterpriseLearningAnalyticsAuditReport {
    let t0 = Instant::now();
    let db_path = dir.join("analytics_k5.db");
    let admin = admin_principal();
    let mut node = HiveNode::open_persistent("bench-analytics", &db_path).unwrap();
    node.create_tenant("org-learn", "Org Learn", &admin).unwrap();
    node.create_tenant("org-other", "Org Other", &admin).unwrap();

    // 3 large cohorts (>= 6 distinct contributors each)
    for c_idx in 0..3 {
        for u in 0..6 {
            node.ingest(IngestRequest {
                content: format!("Large cohort {c_idx} learning insight from contributor {u}"),
                abstract_form: None,
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![format!("cohort:large-{c_idx}")],
                importance: 7,
                source_peer: None,
                provenance: Some(ProvenanceInput {
                    source_id: Some(format!("src:l-{c_idx}-{u}")),
                    source_type: Some(SourceType::Manual),
                    source_uri: None,
                    revision: Some("v1".into()),
                    location: None,
                    author_agent: Some(format!("user-{c_idx}-{u}")),
                    derived_from_ids: Vec::new(),
                    is_inferred: false,
                }),
                tenant_id: Some("org-learn".into()),
                valid_from: None,
                valid_to: None,
            })
            .unwrap();
        }
    }

    // 4 small cohorts (sizes 1, 2, 3, 4 — ALL must be suppressed under k >= 5!)
    for size in 1..=4usize {
        for u in 0..size {
            node.ingest(IngestRequest {
                content: format!("Small sensitive cohort size {size} entry {u}"),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec![format!("cohort:small-{size}")],
                importance: 7,
                source_peer: None,
                provenance: Some(ProvenanceInput {
                    source_id: Some(format!("src:s-{size}-{u}")),
                    source_type: Some(SourceType::Manual),
                    source_uri: None,
                    revision: Some("v1".into()),
                    location: None,
                    author_agent: Some(format!("small-user-{size}-{u}")),
                    derived_from_ids: Vec::new(),
                    is_inferred: false,
                }),
                tenant_id: Some("org-learn".into()),
                valid_from: None,
                valid_to: None,
            })
            .unwrap();
        }
    }

    // 1 revoked cohort (6 contributors, then revoked!) + 1 other-tenant large cohort
    for u in 0..6 {
        node.ingest(IngestRequest {
            content: format!("Revoked cohort entry {u}"),
            abstract_form: None,
            kind: MemoryKind::Fact,
            tier: MemoryTier::Long,
            privacy_tier: PrivacyTier::LocalOnly,
            tags: vec!["cohort:revoked-secret".into()],
            importance: 7,
            source_peer: None,
            provenance: Some(ProvenanceInput {
                source_id: Some("src:revoked-cohort".into()),
                source_type: Some(SourceType::Manual),
                source_uri: None,
                revision: Some("v1".into()),
                location: None,
                author_agent: Some(format!("rev-user-{u}")),
                derived_from_ids: Vec::new(),
                is_inferred: false,
            }),
            tenant_id: Some("org-learn".into()),
            valid_from: None,
            valid_to: None,
        })
        .unwrap();
        node.ingest(IngestRequest {
            content: format!("Other tenant cohort entry {u}"),
            abstract_form: None,
            kind: MemoryKind::Fact,
            tier: MemoryTier::Long,
            privacy_tier: PrivacyTier::LocalOnly,
            tags: vec!["cohort:other-tenant".into()],
            importance: 7,
            source_peer: None,
            provenance: Some(ProvenanceInput {
                source_id: Some(format!("src:other-{u}")),
                source_type: Some(SourceType::Manual),
                source_uri: None,
                revision: Some("v1".into()),
                location: None,
                author_agent: Some(format!("other-user-{u}")),
                derived_from_ids: Vec::new(),
                is_inferred: false,
            }),
            tenant_id: Some("org-other".into()),
            valid_from: None,
            valid_to: None,
        })
        .unwrap();
    }
    node.revoke_source_for_tenant("src:revoked-cohort", "bench_revoke", "secops", "org-learn")
        .unwrap();

    // Hostile caller requests k_min = 1 -> MUST clamp to MIN_K_ANONYMITY (5)!
    let rep = node
        .compute_learning_analytics(&admin, Some("org-learn"), Some(1))
        .unwrap();
    let small_cohort_leaks = rep
        .published_cohorts
        .iter()
        .filter(|c| c.cohort_tag.starts_with("cohort:small-") || c.distinct_contributors < MIN_K_ANONYMITY)
        .count();
    let revoked_or_deleted_leaks = rep
        .published_cohorts
        .iter()
        .filter(|c| c.cohort_tag == "cohort:revoked-secret")
        .count();
    let tenant_isolation_verified = !rep
        .published_cohorts
        .iter()
        .any(|c| c.cohort_tag == "cohort:other-tenant");

    EnterpriseLearningAnalyticsAuditReport {
        requested_k_min: 1,
        k_anonymity_enforced: rep.k_anonymity_threshold,
        large_cohorts_published: rep.published_cohorts.len(),
        small_cohorts_suppressed: rep.suppressed_small_cohorts,
        small_cohort_leaks,
        revoked_or_deleted_excluded: rep.excluded_revoked_or_deleted,
        revoked_or_deleted_leaks,
        tenant_isolation_verified,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}

fn bench_marketplace_and_metrics(
    dir: &Path,
    prometheus_metrics_verified: bool,
    metrics_rbac_enforced: bool,
    metrics_series_checked: usize,
) -> EnterpriseMarketplaceMetricsAuditReport {
    let t0 = Instant::now();
    let db_path = dir.join("marketplace.db");
    let admin = admin_principal();
    let mut node = HiveNode::open_persistent("bench-market", &db_path).unwrap();

    let catalog = node.builtin_marketplace_catalog();
    let mut verified_count = 0usize;
    let mut installed_count = 0usize;
    for m in &catalog {
        if node.verify_marketplace_manifest(m).is_ok() {
            verified_count += 1;
        }
        if node
            .install_marketplace_integration(m.clone(), m.required_scopes.clone(), &admin)
            .is_ok()
        {
            installed_count += 1;
        }
    }

    // Tampered signature rejected
    let mut bad_sig = catalog[0].clone();
    bad_sig.ed25519_sig = "aa".repeat(64);
    let tampered_sig_rejected = node
        .install_marketplace_integration(bad_sig, vec!["memory:read".into()], &admin)
        .is_err();

    // Non-vacuous over-broad / wildcard scope check: supply ALL required scopes PLUS "admin:*"
    // and assert explicit over-broad/disallowed scope rejection (H4/M-02 closure)
    let mut overbroad_scopes = catalog[0].required_scopes.clone();
    overbroad_scopes.push("admin:*".into());
    let overbroad_scope_rejected = match node.install_marketplace_integration(
        catalog[0].clone(),
        overbroad_scopes,
        &admin,
    ) {
        Err(e) => e.to_string().contains("over-broad or disallowed scope"),
        Ok(_) => false,
    };

    // Incompatible SemVer rejected (validly re-signed with domain separator so SemVer check itself triggers!)
    let mut bad_ver = catalog[0].clone();
    bad_ver.min_hive_version = "99.0.0".into();
    bad_ver.max_hive_version = "99.9.9".into();
    bad_ver.manifest_sha256 = hive_core::marketplace_manifest_sha256(
        &bad_ver.id,
        &bad_ver.name,
        &bad_ver.version,
        &bad_ver.publisher,
        &bad_ver.min_hive_version,
        &bad_ver.max_hive_version,
        &bad_ver.required_scopes,
        bad_ver.least_privilege_only,
        &bad_ver.description,
    );
    let bad_ver_sig_bytes = hive_core::marketplace_manifest_signing_bytes(
        &bad_ver.manifest_sha256,
        &bad_ver.id,
        &bad_ver.version,
        &bad_ver.publisher,
    );
    bad_ver.ed25519_sig = node.signer.sign_raw_bytes(&bad_ver_sig_bytes);
    let incompatible_semver_rejected = match node.install_marketplace_integration(
        bad_ver,
        catalog[0].required_scopes.clone(),
        &admin,
    ) {
        Err(e) => e.to_string().contains("requires HIVE version"),
        Ok(_) => false,
    };

    // Emergency revocation disables active integration AND blocks future reinstall
    let target_id = catalog[0].id.clone();
    node.revoke_marketplace_integration(&target_id, "critical_cve_bench", &admin)
        .unwrap();
    let disabled_now = !node.enterprise.marketplace_installs[&target_id].enabled;
    let reinstall_blocked = node
        .install_marketplace_integration(
            catalog[0].clone(),
            catalog[0].required_scopes.clone(),
            &admin,
        )
        .is_err();

    EnterpriseMarketplaceMetricsAuditReport {
        catalog_manifests_verified: verified_count,
        installed_count,
        tampered_sig_rejected,
        overbroad_scope_rejected,
        incompatible_semver_rejected,
        emergency_revocation_enforced: disabled_now && reinstall_blocked,
        prometheus_metrics_verified,
        metrics_rbac_enforced,
        metrics_series_checked,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}
