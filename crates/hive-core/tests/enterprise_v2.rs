use hive_core::{
    b64url_encode, fleet_enroll_signing_bytes, now_unix_secs, EdgeType, EngramQueryFilter,
    EnterprisePermission, EnterprisePrincipal, EnterpriseRole, FederationMode, FleetEnrollRequest,
    FleetHeartbeatRequest, FleetNodeStatus, FleetRolloutStage, HiveNode, IngestRequest, MemoryKind,
    MemoryTier, OidcJwtClaims, PrivacyTier, ProvenanceInput, ProvenanceSigner, QueryPacket,
    SlaBudget, SourceType, TrustZone, UsageTelemetryRecord, DEFAULT_TENANT_ID, MIN_K_ANONYMITY,
};

fn admin_principal() -> EnterprisePrincipal {
    EnterprisePrincipal {
        subject: "root-admin".into(),
        key_id: None,
        tenant_id: DEFAULT_TENANT_ID.into(),
        role: EnterpriseRole::FleetAdmin,
        auth_method: "test_admin".into(),
    }
}

fn make_ingest(
    content: &str,
    tenant: &str,
    source_id: &str,
    author: &str,
    tags: Vec<&str>,
) -> IngestRequest {
    IngestRequest {
        content: content.to_string(),
        abstract_form: None,
        kind: MemoryKind::Fact,
        tier: MemoryTier::Long,
        privacy_tier: PrivacyTier::LocalOnly,
        tags: tags.into_iter().map(String::from).collect(),
        importance: 7,
        source_peer: None,
        provenance: Some(ProvenanceInput {
            source_id: Some(source_id.to_string()),
            source_type: Some(SourceType::Manual),
            source_uri: None,
            revision: Some("v1".into()),
            location: None,
            author_agent: Some(author.to_string()),
            derived_from_ids: Vec::new(),
            is_inferred: false,
        }),
        tenant_id: Some(tenant.to_string()),
    }
}

#[test]
fn e1_rbac_api_keys_oidc_jwt_revocation_and_restart_persistence() {
    let dir = std::env::temp_dir().join(format!("hive-v200-e1-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("node.db");

    let admin = admin_principal();
    let raw_op_key: String;
    let op_key_id: String;
    let ta_key_raw: String;
    let jwt_valid: String;
    let jwt_jti = "jti-e1-revoke-001".to_string();
    let issuer_pub: String;

    {
        let mut node = HiveNode::open_persistent("ent-e1", &db_path).unwrap();
        issuer_pub = node.signer.public_key_hex().to_string();
        node.set_oidc_issuer_pubkey(Some(issuer_pub.clone()));

        node.create_tenant("acme", "Acme Corp", &admin).unwrap();
        node.create_tenant("globex", "Globex Inc", &admin).unwrap();

        // Mint API keys for all 5 roles
        let viewer_k = node
            .create_enterprise_api_key("acme", EnterpriseRole::Viewer, "v1", None, &admin)
            .unwrap();
        let auditor_k = node
            .create_enterprise_api_key("acme", EnterpriseRole::Auditor, "a1", None, &admin)
            .unwrap();
        let op_k = node
            .create_enterprise_api_key("acme", EnterpriseRole::Operator, "o1", None, &admin)
            .unwrap();
        let ta_k = node
            .create_enterprise_api_key("acme", EnterpriseRole::TenantAdmin, "ta1", None, &admin)
            .unwrap();
        raw_op_key = op_k.plaintext_api_key.clone();
        op_key_id = op_k.record.key_id.clone();
        ta_key_raw = ta_k.plaintext_api_key.clone();

        // Raw secret must NEVER be stored in plaintext in SQLite
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let leaked: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM enterprise_api_keys WHERE key_hash_sha256 = ?1 OR key_prefix = ?1",
                rusqlite::params![&raw_op_key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(leaked, 0, "plaintext API key must never be persisted");

        let p_viewer = node
            .authenticate_enterprise_token(&viewer_k.plaintext_api_key)
            .unwrap();
        let p_auditor = node
            .authenticate_enterprise_token(&auditor_k.plaintext_api_key)
            .unwrap();
        let p_op = node.authenticate_enterprise_token(&raw_op_key).unwrap();
        let p_ta = node.authenticate_enterprise_token(&ta_key_raw).unwrap();

        // Strict RBAC deny-by-default checks
        assert!(node
            .authorize_principal(&p_viewer, EnterprisePermission::EngramRead, Some("acme"))
            .is_ok());
        assert!(node
            .authorize_principal(&p_viewer, EnterprisePermission::EngramWrite, Some("acme"))
            .is_err());
        assert!(node
            .authorize_principal(&p_viewer, EnterprisePermission::AuditRead, Some("acme"))
            .is_err());
        assert!(node
            .authorize_principal(&p_viewer, EnterprisePermission::MetricsRead, Some("acme"))
            .is_err());
        assert!(node
            .authorize_principal(&p_auditor, EnterprisePermission::AuditRead, Some("acme"))
            .is_ok());
        assert!(node
            .authorize_principal(&p_auditor, EnterprisePermission::MetricsRead, Some("acme"))
            .is_ok());
        assert!(node
            .authorize_principal(&p_auditor, EnterprisePermission::EngramWrite, Some("acme"))
            .is_err());
        assert!(node
            .authorize_principal(&p_op, EnterprisePermission::EngramWrite, Some("acme"))
            .is_ok());
        assert!(node
            .authorize_principal(&p_op, EnterprisePermission::KeyManage, Some("acme"))
            .is_err());
        assert!(node
            .authorize_principal(&p_ta, EnterprisePermission::KeyManage, Some("acme"))
            .is_ok());
        assert!(node
            .authorize_principal(&p_ta, EnterprisePermission::KeyManage, Some("globex"))
            .is_err());
        assert!(node
            .authorize_principal(&p_ta, EnterprisePermission::TenantManage, None)
            .is_err());

        // Prevent privilege escalation: TenantAdmin cannot mint FleetAdmin key
        assert!(node
            .create_enterprise_api_key("acme", EnterpriseRole::FleetAdmin, "esc", None, &p_ta)
            .is_err());

        // OIDC EdDSA JWT verification + alg:none / expired / nbf / revocation rejections
        let now = now_unix_secs();
        let claims = OidcJwtClaims {
            sub: "oidc-user-1".into(),
            jti: jwt_jti.clone(),
            tenant_id: "acme".into(),
            role: "operator".into(),
            exp: now + 3600,
            nbf: Some(now - 5),
            iss: Some("https://idp.acme.example".into()),
        };
        jwt_valid = node.issue_oidc_jwt(&claims).unwrap();
        let p_jwt = node.authenticate_enterprise_token(&jwt_valid).unwrap();
        assert_eq!(p_jwt.tenant_id, "acme");
        assert_eq!(p_jwt.role, EnterpriseRole::Operator);

        // alg: none attack rejected
        let alg_none = format!(
            "{}.{}.",
            b64url_encode(br#"{"alg":"none","typ":"JWT"}"#),
            b64url_encode(&serde_json::to_vec(&claims).unwrap())
        );
        assert!(node.authenticate_enterprise_token(&alg_none).is_err());

        // Expired JWT rejected
        let mut expired_claims = claims.clone();
        expired_claims.exp = now - 60;
        let jwt_exp = node.issue_oidc_jwt(&expired_claims).unwrap();
        assert!(node.authenticate_enterprise_token(&jwt_exp).is_err());

        // Future nbf JWT rejected
        let mut future_claims = claims.clone();
        future_claims.nbf = Some(now + 3600);
        let jwt_nbf = node.issue_oidc_jwt(&future_claims).unwrap();
        assert!(node.authenticate_enterprise_token(&jwt_nbf).is_err());

        // Instant revocation (<1s) for both API key and JWT jti
        node.revoke_enterprise_api_key(&op_key_id, "compromised_laptop", &admin)
            .unwrap();
        assert!(node.authenticate_enterprise_token(&raw_op_key).is_err());

        node.revoke_enterprise_token(&jwt_jti, "session_logout", &admin)
            .unwrap();
        assert!(node.authenticate_enterprise_token(&jwt_valid).is_err());
    }

    // Cold restart must keep revocations and active keys intact
    {
        let mut reloaded = HiveNode::open_persistent("ent-e1", &db_path).unwrap();
        reloaded.set_oidc_issuer_pubkey(Some(issuer_pub));
        assert!(reloaded.authenticate_enterprise_token(&raw_op_key).is_err());
        assert!(reloaded.authenticate_enterprise_token(&jwt_valid).is_err());
        let p_ta = reloaded.authenticate_enterprise_token(&ta_key_raw).unwrap();
        assert_eq!(p_ta.tenant_id, "acme");
        assert_eq!(p_ta.role, EnterpriseRole::TenantAdmin);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn e2_hard_multitenant_isolation_recall_fts5_revocation_roi_and_migration() {
    let dir = std::env::temp_dir().join(format!("hive-v200-e2-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("node.db");
    let admin = admin_principal();

    let alpha_id: String;
    let beta_id: String;

    {
        let mut node = HiveNode::open_persistent("ent-e2", &db_path).unwrap();
        node.create_tenant("alpha", "Tenant Alpha", &admin).unwrap();
        node.create_tenant("beta", "Tenant Beta", &admin).unwrap();
        node.create_tenant("gamma", "Tenant Gamma", &admin).unwrap();

        let a = node
            .ingest(make_ingest(
                "Deployment vault secret ALPHA_TOKEN_9918 for checkout service",
                "alpha",
                "doc:shared-runbook",
                "alice",
                vec!["deploy", "secret"],
            ))
            .unwrap();
        let b = node
            .ingest(make_ingest(
                "Deployment vault secret BETA_TOKEN_4421 for checkout service",
                "beta",
                "doc:shared-runbook",
                "bob",
                vec!["deploy", "secret"],
            ))
            .unwrap();
        let _g = node
            .ingest(make_ingest(
                "Deployment vault secret GAMMA_TOKEN_7730 for checkout service",
                "gamma",
                "doc:shared-runbook",
                "carol",
                vec!["deploy", "secret"],
            ))
            .unwrap();
        alpha_id = a.id.clone();
        beta_id = b.id.clone();

        // Cross-tenant graph edge MUST be rejected
        assert!(node
            .link_engrams(&alpha_id, &beta_id, EdgeType::Associates, 0.9)
            .is_err());

        // Cross-tenant derivation MUST be rejected
        let mut cross_req = make_ingest(
            "Derived from alpha inside beta",
            "beta",
            "doc:cross",
            "bob",
            vec!["cross"],
        );
        cross_req.provenance.as_mut().unwrap().derived_from_ids = vec![alpha_id.clone()];
        assert!(node.ingest(cross_req).is_err());

        // Recall isolation across all 3 tenants
        for (tid, own_secret, forbidden) in [
            ("alpha", "ALPHA_TOKEN_9918", ["BETA_TOKEN_4421", "GAMMA_TOKEN_7730"]),
            ("beta", "BETA_TOKEN_4421", ["ALPHA_TOKEN_9918", "GAMMA_TOKEN_7730"]),
            ("gamma", "GAMMA_TOKEN_7730", ["ALPHA_TOKEN_9918", "BETA_TOKEN_4421"]),
        ] {
            let mut q = QueryPacket {
                query_id: format!("q-{tid}"),
                query_text: "Deployment vault secret checkout service".into(),
                desired_kind: None,
                tags: Vec::new(),
                session_id: "s1".into(),
                caller_zone: TrustZone::Local,
                sla: SlaBudget::Standard,
                top_k: 10,
                include_peers: false,
                tenant_id: Some(tid.into()),
            };
            let res = node.local_auction(&mut q);
            assert!(
                res.winners.iter().any(|b| b.content.contains(own_secret)),
                "tenant {tid} must recall own memory"
            );
            for f in forbidden {
                assert!(
                    !res.winners.iter().any(|b| b.content.contains(f)),
                    "tenant {tid} leaked forbidden memory {f}!"
                );
            }

            // SQLite + FTS5 inspection isolation
            let page = node
                .query_engrams_page(&EngramQueryFilter {
                    q: Some("checkout".into()),
                    tenant_id: Some(tid.into()),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(page.items.len(), 1);
            assert!(page.items[0].content.contains(own_secret));
        }

        // Tenant-scoped source revocation: revoking `doc:shared-runbook` in alpha MUST NOT affect beta!
        let rev = node
            .revoke_source_for_tenant("doc:shared-runbook", "alpha_audit", "secops", "alpha")
            .unwrap();
        assert_eq!(rev.affected_engram_ids, vec![alpha_id.clone()]);
        assert!(!node.engrams[&beta_id].provenance.revoked);
        assert!(node.engrams[&beta_id].content.contains("BETA_TOKEN_4421"));

        // Tenant-scoped ROI accounting with identical task_id across tenants
        for (tid, hive_toks) in [("alpha", 1200u64), ("beta", 2400u64)] {
            node.record_usage_telemetry(UsageTelemetryRecord {
                id: String::new(),
                timestamp: now_unix_secs(),
                workflow: "deploy".into(),
                task_id: "shared-task-1".into(),
                arm: "no_memory".into(),
                input_tokens: 10_000,
                cached_input_tokens: 0,
                output_tokens: 500,
                embedding_tokens: 0,
                hive_ops: 0,
                retries: 0,
                latency_ms: 120.0,
                task_succeeded: true,
                llm_cost_usd: 0.0,
                hive_operating_cost_usd: 0.0,
                total_cost_usd: 0.0,
                tenant_id: tid.into(),
            })
            .unwrap();
            node.record_usage_telemetry(UsageTelemetryRecord {
                id: String::new(),
                timestamp: now_unix_secs(),
                workflow: "deploy".into(),
                task_id: "shared-task-1".into(),
                arm: "hive_mind".into(),
                input_tokens: hive_toks,
                cached_input_tokens: 0,
                output_tokens: 450,
                embedding_tokens: 200,
                hive_ops: 2,
                retries: 0,
                latency_ms: 35.0,
                task_succeeded: true,
                llm_cost_usd: 0.0,
                hive_operating_cost_usd: 0.001,
                total_cost_usd: 0.0,
                tenant_id: tid.into(),
            })
            .unwrap();
        }
        let roi_a = node.compute_roi_summary_for_tenant(None, Some("alpha"));
        let roi_b = node.compute_roi_summary_for_tenant(None, Some("beta"));
        assert_eq!(roi_a.total_telemetry_records, 2);
        assert_eq!(roi_b.total_telemetry_records, 2);
        assert!(roi_a.overall_net_savings_usd > roi_b.overall_net_savings_usd);

        // Tenant-scoped migration export excludes other tenants
        let exp_beta = node
            .export_migration_for_tenant(
                hive_core::MigrationFormat::HivePortableV1,
                None,
                Some("beta"),
            )
            .unwrap();
        assert!(exp_beta.payload.contains("BETA_TOKEN_4421"));
        assert!(!exp_beta.payload.contains("GAMMA_TOKEN_7730"));
        assert!(!exp_beta.payload.contains("ALPHA_TOKEN_9918"));
    }

    // Cold restart keeps tenant isolation & scoped revocations intact
    {
        let reloaded = HiveNode::open_persistent("ent-e2", &db_path).unwrap();
        assert!(reloaded.engrams[&alpha_id].provenance.revoked);
        assert!(!reloaded.engrams[&beta_id].provenance.revoked);
        assert_eq!(
            reloaded.list_revoked_sources_for_tenant(Some("alpha")).len(),
            1
        );
        assert_eq!(
            reloaded.list_revoked_sources_for_tenant(Some("beta")).len(),
            0
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn e3_tamper_evident_audit_chain_triggers_checkpoints_and_4_vector_tamper_detection() {
    let dir = std::env::temp_dir().join(format!("hive-v200-e3-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("node.db");
    let admin = admin_principal();

    {
        let mut node = HiveNode::open_persistent("ent-e3", &db_path).unwrap();
        for i in 1..=6 {
            node.record_enterprise_audit(
                DEFAULT_TENANT_ID,
                "operator-1",
                "operator",
                &format!("memory.write.{i}"),
                &format!("engram:{i}"),
                "allowed",
                &serde_json::json!({"seq_hint": i}),
            )
            .unwrap();
        }
        let cp = node.create_audit_checkpoint(&admin).unwrap();
        assert_eq!(cp.seq, 6);

        let report = node.verify_enterprise_audit_chain().unwrap();
        assert!(
            report.verified,
            "untampered chain must verify: {:?}",
            report.errors
        );
        assert_eq!(report.entries_checked, 6);
        assert_eq!(report.checkpoints_checked, 1);

        // SQLite BEFORE UPDATE / BEFORE DELETE triggers MUST block live SQL tampering
        let (upd_blocked, del_blocked) = node.probe_audit_chain_sql_immutability();
        assert!(upd_blocked, "SQLite UPDATE trigger must abort");
        assert!(del_blocked, "SQLite DELETE trigger must abort");
    }

    // Offline tamper test 1: 1-byte payload edit
    let db_edit = dir.join("tamper_edit.db");
    std::fs::copy(&db_path, &db_edit).unwrap();
    {
        let c = rusqlite::Connection::open(&db_edit).unwrap();
        c.execute_batch("DROP TRIGGER trg_enterprise_audit_no_update; UPDATE enterprise_audit_chain SET outcome = 'bypass' WHERE seq = 3;").unwrap();
    }
    let r_edit = HiveNode::open_persistent("ent-e3", &db_edit)
        .unwrap()
        .verify_enterprise_audit_chain()
        .unwrap();
    assert!(!r_edit.verified, "1-byte field edit MUST be detected");

    // Offline tamper test 2: delete middle row
    let db_del = dir.join("tamper_del.db");
    std::fs::copy(&db_path, &db_del).unwrap();
    {
        let c = rusqlite::Connection::open(&db_del).unwrap();
        c.execute_batch(
            "DROP TRIGGER trg_enterprise_audit_no_delete; DELETE FROM enterprise_audit_chain WHERE seq = 4;",
        )
        .unwrap();
    }
    let r_del = HiveNode::open_persistent("ent-e3", &db_del)
        .unwrap()
        .verify_enterprise_audit_chain()
        .unwrap();
    assert!(!r_del.verified, "deleted middle entry MUST be detected");

    // Offline tamper test 3: reorder two entries
    let db_reorder = dir.join("tamper_reorder.db");
    std::fs::copy(&db_path, &db_reorder).unwrap();
    {
        let c = rusqlite::Connection::open(&db_reorder).unwrap();
        c.execute_batch(
            "DROP TRIGGER trg_enterprise_audit_no_update;
             UPDATE enterprise_audit_chain SET seq = 999 WHERE seq = 2;
             UPDATE enterprise_audit_chain SET seq = 2 WHERE seq = 3;
             UPDATE enterprise_audit_chain SET seq = 3 WHERE seq = 999;",
        )
        .unwrap();
    }
    let r_reorder = HiveNode::open_persistent("ent-e3", &db_reorder)
        .unwrap()
        .verify_enterprise_audit_chain()
        .unwrap();
    assert!(!r_reorder.verified, "reordered entries MUST be detected");

    // Offline tamper test 4: tail truncation caught by signed checkpoint
    let db_trunc = dir.join("tamper_trunc.db");
    std::fs::copy(&db_path, &db_trunc).unwrap();
    {
        let c = rusqlite::Connection::open(&db_trunc).unwrap();
        c.execute_batch("DROP TRIGGER trg_enterprise_audit_no_delete; DELETE FROM enterprise_audit_chain WHERE seq >= 5;").unwrap();
    }
    let r_trunc = HiveNode::open_persistent("ent-e3", &db_trunc)
        .unwrap()
        .verify_enterprise_audit_chain()
        .unwrap();
    assert!(
        !r_trunc.verified,
        "truncated tail behind checkpoint MUST be detected"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p2_fleet_learning_analytics_marketplace_and_prometheus_metrics() {
    let dir = std::env::temp_dir().join(format!("hive-v200-p2-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("node.db");
    let admin = admin_principal();
    let now = now_unix_secs();

    let mut node = HiveNode::open_persistent("ent-p2", &db_path).unwrap();
    node.create_tenant("org-a", "Org A", &admin).unwrap();

    // --- P2.1 Managed Fleet Administration ---
    let mut signers = Vec::new();
    for i in 0..20 {
        let nid = format!("edge-{i:03}");
        let s = ProvenanceSigner::generate_ephemeral(&nid);
        let msg = fleet_enroll_signing_bytes(&nid, "org-a", s.public_key_hex(), now);
        let sig = s.sign_raw_bytes(&msg);
        node.enroll_fleet_node(
            FleetEnrollRequest {
                node_id: nid.clone(),
                tenant_id: "org-a".into(),
                pubkey_hex: s.public_key_hex().to_string(),
                enrolled_at: now,
                enrollment_sig_hex: sig,
            },
            &admin,
        )
        .unwrap();
        signers.push((nid, s));
    }

    // Unsigned / forged enrollment rejected fail-closed
    let rogue_sig = "00".repeat(64);
    assert!(node
        .enroll_fleet_node(
            FleetEnrollRequest {
                node_id: "rogue-node".into(),
                tenant_id: "org-a".into(),
                pubkey_hex: signers[0].1.public_key_hex().to_string(),
                enrolled_at: now,
                enrollment_sig_hex: rogue_sig,
            },
            &admin,
        )
        .is_err());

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
    let rollout = node
        .apply_fleet_rollout(None, "pol-v1", FleetRolloutStage::Canary, &admin)
        .unwrap();
    assert_eq!(rollout.stage, FleetRolloutStage::Canary);
    assert!(!rollout.target_node_ids.is_empty());

    let full = node
        .apply_fleet_rollout(
            Some(&rollout.rollout_id),
            "pol-v1",
            FleetRolloutStage::Full,
            &admin,
        )
        .unwrap();
    assert_eq!(full.target_node_ids.len(), 20);

    // 15 compliant, 3 drifted, 1 offline (stale timestamp), 1 revoked
    for i in 0..15 {
        node.fleet_heartbeat(
            FleetHeartbeatRequest {
                node_id: format!("edge-{i:03}"),
                applied_policy_version: Some("pol-v1".into()),
                applied_policy_sha256: Some(pol_v1.policy_sha256.clone()),
                engram_count: 100 + i,
                timestamp: Some(now),
            },
            &admin,
        )
        .unwrap();
    }
    for i in 15..18 {
        node.fleet_heartbeat(
            FleetHeartbeatRequest {
                node_id: format!("edge-{i:03}"),
                applied_policy_version: Some("pol-old".into()),
                applied_policy_sha256: Some("deadbeef".into()),
                engram_count: 50,
                timestamp: Some(now),
            },
            &admin,
        )
        .unwrap();
    }
    node.fleet_heartbeat(
        FleetHeartbeatRequest {
            node_id: "edge-018".into(),
            applied_policy_version: Some("pol-v1".into()),
            applied_policy_sha256: Some(pol_v1.policy_sha256.clone()),
            engram_count: 50,
            timestamp: Some(now - 600),
        },
        &admin,
    )
    .unwrap();
    let rev_node = node
        .revoke_fleet_node("edge-019", "decommissioned", &admin)
        .unwrap();
    assert_eq!(rev_node.status, FleetNodeStatus::Revoked);
    assert!(node
        .fleet_heartbeat(
            FleetHeartbeatRequest {
                node_id: "edge-019".into(),
                applied_policy_version: Some("pol-v1".into()),
                applied_policy_sha256: Some(pol_v1.policy_sha256.clone()),
                engram_count: 50,
                timestamp: Some(now),
            },
            &admin,
        )
        .is_err());

    let drift = node.detect_fleet_drift(120, Some(now), &admin).unwrap();
    assert_eq!(drift.compliant_nodes, 15);
    assert_eq!(drift.drifted_nodes, 3);
    assert_eq!(drift.offline_nodes, 1);
    assert_eq!(drift.revoked_nodes, 1);

    // --- P2.2 Privacy-Preserving Organizational Learning Analytics (k >= 5) ---
    for i in 0..6 {
        node.ingest(make_ingest(
            &format!("Backend deploy runbook insight #{i}"),
            "org-a",
            &format!("src:eng-{i}"),
            &format!("agent-{i}"),
            vec!["cohort:backend"],
        ))
        .unwrap();
    }
    for i in 0..3 {
        node.ingest(make_ingest(
            &format!("Small executive strategy note #{i}"),
            "org-a",
            &format!("src:exec-{i}"),
            &format!("exec-{i}"),
            vec!["cohort:exec-secret"],
        ))
        .unwrap();
    }
    for i in 0..6 {
        node.ingest(make_ingest(
            &format!("Revoked cohort secret #{i}"),
            "org-a",
            "src:tainted-cohort",
            &format!("tainted-{i}"),
            vec!["cohort:tainted"],
        ))
        .unwrap();
    }
    node.revoke_source_for_tenant("src:tainted-cohort", "breach", "secops", "org-a")
        .unwrap();

    // Caller tries k_min=1 -> MUST clamp to 5!
    let analytics = node
        .compute_learning_analytics(&admin, Some("org-a"), Some(1))
        .unwrap();
    assert_eq!(analytics.k_anonymity_threshold, MIN_K_ANONYMITY);
    assert!(analytics
        .published_cohorts
        .iter()
        .any(|c| c.cohort_tag == "cohort:backend"));
    assert!(
        !analytics
            .published_cohorts
            .iter()
            .any(|c| c.cohort_tag == "cohort:exec-secret"),
        "small cohort (<5) MUST be suppressed"
    );
    assert!(
        !analytics
            .published_cohorts
            .iter()
            .any(|c| c.cohort_tag == "cohort:tainted"),
        "revoked cohort MUST be excluded"
    );
    assert!(analytics.suppressed_small_cohorts >= 1);
    assert!(analytics.excluded_revoked_or_deleted >= 6);

    // --- P2.3 Signed Commercial Marketplace + Prometheus /metrics ---
    let catalog = node.builtin_marketplace_catalog();
    assert_eq!(catalog.len(), 5);
    let m0 = catalog[0].clone();
    let inst = node
        .install_marketplace_integration(m0.clone(), m0.required_scopes.clone(), &admin)
        .unwrap();
    assert!(inst.enabled);

    // Tampered manifest signature MUST be rejected
    let mut bad_sig = catalog[1].clone();
    bad_sig.ed25519_sig = "ff".repeat(64);
    assert!(node
        .install_marketplace_integration(bad_sig, vec!["memory:read".into()], &admin)
        .is_err());

    // Wildcard / over-broad scope grant MUST be rejected
    assert!(node
        .install_marketplace_integration(catalog[1].clone(), vec!["admin:*".into()], &admin)
        .is_err());

    // Emergency revocation disables installed integration AND blocks reinstall
    node.revoke_marketplace_integration(&m0.id, "upstream_cve", &admin)
        .unwrap();
    assert!(!node.enterprise.marketplace_installs[&m0.id].enabled);
    assert!(node
        .install_marketplace_integration(m0.clone(), m0.required_scopes.clone(), &admin)
        .is_err());

    // Prometheus metrics gated by MetricsRead (allowed for FleetAdmin/Auditor, denied for Viewer)
    let prom = node.render_prometheus_metrics(&admin).unwrap();
    assert!(prom.contains("hive_engrams_total"));
    assert!(prom.contains("hive_fleet_nodes_online"));
    let viewer = EnterprisePrincipal {
        subject: "v".into(),
        key_id: None,
        tenant_id: "org-a".into(),
        role: EnterpriseRole::Viewer,
        auth_method: "api_key".into(),
    };
    assert!(node.render_prometheus_metrics(&viewer).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
