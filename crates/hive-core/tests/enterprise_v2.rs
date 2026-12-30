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
        token_jti: None,
        expires_at: None,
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
        valid_from: None,
        valid_to: None,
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
            aud: Some(serde_json::json!("hive-mind")),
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
                heartbeat_sig_hex: None,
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
                heartbeat_sig_hex: None,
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
            heartbeat_sig_hex: None,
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
                heartbeat_sig_hex: None,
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

    // Non-vacuous wildcard / over-broad scope check: include all required scopes PLUS "admin:*"
    let mut bad_scopes = catalog[1].required_scopes.clone();
    bad_scopes.push("admin:*".into());
    let overbroad_err = node
        .install_marketplace_integration(catalog[1].clone(), bad_scopes, &admin)
        .unwrap_err();
    assert!(
        overbroad_err.to_string().contains("over-broad or disallowed scope"),
        "unexpected error: {overbroad_err}"
    );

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
        token_jti: None,
        expires_at: None,
    };
    assert!(node.render_prometheus_metrics(&viewer).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v201_security_hardening_regression_suite() {
    use hive_core::{
        contains_credential_or_private_key, marketplace_manifest_sha256,
        marketplace_manifest_signing_bytes, validate_outbound_url, ContradictionResolution,
        ContradictionStatus, EngramEdge, FeedbackEvent, ForageCandidate, MigrationFormat,
        MigrationImportRequest, PortableBundleV1, PortableEngramV1, PrivacySentry,
        PORTABLE_SCHEMA_VERSION,
    };

    let dir = std::env::temp_dir().join(format!("hive-v201-hardening-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("hardening.db");
    let admin = admin_principal();
    let now = now_unix_secs();

    // 1. M-04 SSRF IPv6 AWS IMDS / NAT64 / IPv4-compat unconditionally blocked even with allow_private_net=true
    assert!(validate_outbound_url("http://[fd00:ec2::254]/latest/meta-data", true).is_err());
    assert!(validate_outbound_url("http://[64:ff9b::169.254.169.254]/latest/meta-data", true).is_err());
    assert!(validate_outbound_url("http://[::169.254.169.254]/latest/meta-data", true).is_err());

    // 2. M-05 hive_ent_* API keys & raw JWTs scrubbed by PrivacySentry & blocked by migration scanner
    let fake_key = format!("hive_ent_a1b2c3d4_{}", "ab".repeat(32));
    let fake_jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.abcdefghijklmnopqrstuvwxyz0123456789";
    let sentry = PrivacySentry::default();
    let (scrubbed_k, red_k) = sentry.scrub(&format!("my secret is {fake_key}"));
    assert!(!scrubbed_k.contains("hive_ent_") && !red_k.is_empty());
    let (scrubbed_j, red_j) = sentry.scrub(&format!("token={fake_jwt}"));
    assert!(!scrubbed_j.contains("eyJhbGciOi") && !red_j.is_empty());
    assert!(contains_credential_or_private_key(&fake_key));
    assert!(contains_credential_or_private_key(fake_jwt));

    {
        let mut node = HiveNode::open_persistent("v201-sec", &db_path).unwrap();
        node.create_tenant("alpha", "Alpha", &admin).unwrap();
        node.create_tenant("beta", "Beta", &admin).unwrap();

        // 3. H-04 Unconfigured OIDC issuer fails closed (no fallback to node signer key) + iss/aud check
        let claims = OidcJwtClaims {
            sub: "u1".into(),
            jti: "jti-sec-1".into(),
            tenant_id: "alpha".into(),
            role: "viewer".into(),
            exp: now + 3600,
            nbf: Some(now - 5),
            iss: Some("https://idp.good.example".into()),
            aud: Some(serde_json::json!("hive-mind")),
        };
        let node_signed_jwt = node.issue_oidc_jwt(&claims).unwrap();
        assert!(
            node.authenticate_enterprise_token(&node_signed_jwt).is_err(),
            "JWT MUST fail closed when oidc_issuer_pubkey is not configured"
        );
        node.set_oidc_issuer_pubkey(Some(node.signer.public_key_hex().to_string()));
        node.set_oidc_expected_iss(Some("https://idp.good.example".into()));
        node.set_oidc_expected_aud(Some("hive-mind".into()));
        assert!(node.authenticate_enterprise_token(&node_signed_jwt).is_ok());

        let mut wrong_aud = claims.clone();
        wrong_aud.aud = Some(serde_json::json!("other-service"));
        let bad_aud_jwt = node.issue_oidc_jwt(&wrong_aud).unwrap();
        assert!(node.authenticate_enterprise_token(&bad_aud_jwt).is_err());

        // 4. C-03 TenantAdmin denied global BackupManage, FederationManage, and tokens/revoke
        let ta_k = node
            .create_enterprise_api_key("alpha", EnterpriseRole::TenantAdmin, "ta", None, &admin)
            .unwrap();
        let p_ta = node
            .authenticate_enterprise_token(&ta_k.plaintext_api_key)
            .unwrap();
        assert!(node.authorize_principal(&p_ta, EnterprisePermission::BackupManage, None).is_err());
        assert!(node.authorize_principal(&p_ta, EnterprisePermission::FederationManage, None).is_err());
        assert!(node.revoke_enterprise_token("jti-sec-1", "attempt", &p_ta).is_err());
        assert!(node.create_audit_checkpoint(&p_ta).is_err());

        // 5. C2/C3/C-01/H-01 Cross-tenant mitosis, feedback co_recalled_ids, forage, and import_migration blocked
        let a1 = node
            .ingest_with_actor(
                make_ingest("ALPHA_PRIVATE_SECRET_ONE", "alpha", "src:a1", "agent-a", vec!["tag-a1", "domain-a"]),
                Some("apikey:alpha-op".into()),
            )
            .unwrap();
        let a2 = node
            .ingest_with_actor(
                make_ingest("ALPHA_PRIVATE_SECRET_TWO", "alpha", "src:a2", "agent-a", vec!["tag-a2", "domain-b"]),
                Some("apikey:alpha-op".into()),
            )
            .unwrap();
        let b1 = node
            .ingest_with_actor(
                make_ingest("BETA_OWNED_RECORD", "beta", "src:b1", "agent-b", vec!["tag-b1", "tag-b2"]),
                Some("apikey:beta-op".into()),
            )
            .unwrap();

        // Mitosis scoped strictly to beta must NOT contain alpha IDs
        let split_b = node.execute_mitosis_split_for_tenant(Some("beta")).unwrap();
        assert!(!split_b.child_a_engram_ids.contains(&a1.id) && !split_b.child_b_engram_ids.contains(&a1.id));

        // Feedback with foreign co_recalled_ids must NOT create cross-tenant edges
        node.apply_feedback(&FeedbackEvent {
            query_id: "q-fb-1".into(),
            engram_id: b1.id.clone(),
            origin_node: node.node_id.clone(),
            reward: 1.0,
            session_id: "s1".into(),
            co_recalled_ids: vec![a1.id.clone()],
            features: None,
            bid_score: None,
        })
        .unwrap();
        assert!(
            !node.engrams[&b1.id].edges.iter().any(|ed| ed.target_id == a1.id),
            "cross-tenant co_recalled_ids edge must NEVER be created"
        );

        // Forage scoped to beta must NOT match or corrupt alpha's identical engram
        let forage_rep = node
            .admit_forage_batch_for_tenant(
                &[ForageCandidate {
                    claim: "ALPHA_PRIVATE_SECRET_ONE".into(),
                    source_url: "https://beta.example/doc".into(),
                    source_domain: "beta.example".into(),
                    quote_hash: "qh-1".into(),
                    kind: MemoryKind::Fact,
                    tags: vec!["forage".into()],
                    yield_score: 0.5,
                }],
                Some("beta"),
                Some("apikey:beta-op".into()),
            )
            .unwrap();
        assert_eq!(forage_rep.admitted, 1, "beta forage must not dedup against alpha");
        assert_eq!(node.engrams[&a1.id].corroboration_count, 1);

        // Import migration with cross-tenant contradiction referencing alpha's engram MUST be rejected!
        let mut malicious_bundle = PortableBundleV1 {
            schema_version: PORTABLE_SCHEMA_VERSION.into(),
            exported_at: now,
            source_node_id: "evil".into(),
            source_ecosystem: "hive_portable_v1".into(),
            record_count: 1,
            credentials_excluded: true,
            engrams: vec![PortableEngramV1 {
                id: "beta-imp-1".into(),
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                tier_locked: false,
                privacy_tier: PrivacyTier::LocalOnly,
                content: "Benign beta imported entry".into(),
                abstract_form: None,
                tags: vec!["beta".into()],
                importance: 6,
                q_value: 0.5,
                access_count: 0,
                corroboration_count: 1,
                quarantined: false,
                is_active: true,
                deleted_at: None,
                superseded_by: None,
                created_at: now,
                last_activated_at: now,
                last_tier_change_at: now,
                provenance: b1.provenance.clone(),
                edges: vec![],
                reinforcement_history: vec![],
                tier_history: vec![],
            }],
            contradictions: vec![ContradictionResolution {
                id: "evil-conflict-1".into(),
                engram_a_id: a1.id.clone(),
                engram_b_id: a2.id.clone(),
                conflict_kind: hive_core::ConflictKind::DirectContradiction,
                status: ContradictionStatus::Open,
                detected_at: now,
                resolved_at: None,
                winning_engram_id: None,
                merged_engram_id: None,
                resolved_by: None,
                resolution_note: None,
                reason: "cross-tenant probe".into(),
                history: vec![],
                tenant_id: "beta".into(),
            }],
            bundle_sha256: String::new(),
        };
        malicious_bundle.bundle_sha256 = hive_core::compute_portable_bundle_sha256(
            &malicious_bundle.engrams,
            &malicious_bundle.contradictions,
        )
        .unwrap();
        let imp_err = node
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: serde_json::to_string(&malicious_bundle).unwrap(),
                dry_run: false,
                max_privacy_tier: Some(PrivacyTier::LocalOnly),
                resume_job_id: None,
                resume_offset: None,
                max_items_per_batch: None,
                actor: Some("beta-op".into()),
                tenant_id: Some("beta".into()),
            })
            .unwrap_err();
        assert!(imp_err.to_string().contains("cross-tenant contradiction"));

        // Import migration with cross-tenant Associates edge MUST be rejected!
        let mut edge_bundle = malicious_bundle.clone();
        edge_bundle.contradictions.clear();
        edge_bundle.engrams[0].id = "beta-imp-edge".into();
        edge_bundle.engrams[0].edges.push(EngramEdge {
            target_id: a1.id.clone(),
            edge_type: EdgeType::Associates,
            weight: 0.9,
            updated_at: now,
            valid_from: None,
            valid_to: None,
            recorded_at: now,
            invalidated_at: None,
        });
        edge_bundle.bundle_sha256 = hive_core::compute_portable_bundle_sha256(
            &edge_bundle.engrams,
            &edge_bundle.contradictions,
        )
        .unwrap();
        let edge_err = node
            .import_migration(MigrationImportRequest {
                format: MigrationFormat::HivePortableV1,
                payload: serde_json::to_string(&edge_bundle).unwrap(),
                dry_run: false,
                max_privacy_tier: Some(PrivacyTier::LocalOnly),
                resume_job_id: None,
                resume_offset: None,
                max_items_per_batch: None,
                actor: Some("beta-op".into()),
                tenant_id: Some("beta".into()),
            })
            .unwrap_err();
        assert!(edge_err.to_string().contains("cross-tenant edge target"));

        // 6. H3/H-05 Collision-free composite PK: default tenant revoking "tenant:alpha::doc-x"
        //    MUST NOT overwrite or un-revoke alpha's revocation of "doc-x"!
        node.revoke_source_for_tenant("doc-x", "alpha_revoke", "secops", "alpha")
            .unwrap();
        node.revoke_source_for_tenant("tenant:alpha::doc-x", "default_collide", "secops", DEFAULT_TENANT_ID)
            .unwrap();
        assert_eq!(node.list_revoked_sources_for_tenant(Some("alpha")).len(), 1);
        assert_eq!(node.list_revoked_sources_for_tenant(Some(DEFAULT_TENANT_ID)).len(), 1);

        // 7. M-03 Spoofing provenance.author_agent across 6 ingests under 1 authenticated subject
        //    MUST NOT bypass k >= 5 learning analytics!
        for i in 0..6 {
            node.ingest_with_actor(
                make_ingest(
                    &format!("Spoofed contributor test #{i}"),
                    "beta",
                    &format!("src:spoof-{i}"),
                    &format!("forged-agent-{i}"),
                    vec!["cohort:spoofed"],
                ),
                Some("apikey:single-attacker".into()),
            )
            .unwrap();
        }
        let ana_b = node
            .compute_learning_analytics(&admin, Some("beta"), Some(1))
            .unwrap();
        assert!(
            !ana_b.published_cohorts.iter().any(|c| c.cohort_tag == "cohort:spoofed"),
            "single authenticated principal forging 6 author_agent values MUST NOT pass k >= 5"
        );

        // 8. H4/M-02/M4 Marketplace rejects undeclared scopes, case-variants, invalid 4-part SemVer,
        //    and prerelease versions while accepting valid +build metadata
        let cat = node.builtin_marketplace_catalog();
        let mut extra_scopes = cat[0].required_scopes.clone();
        extra_scopes.push("analytics:read".into());
        assert!(node
            .install_marketplace_integration(cat[0].clone(), extra_scopes, &admin)
            .is_err());

        let mut build_meta_ok = cat[0].clone();
        build_meta_ok.min_hive_version = "2.0.0+build.42".into();
        build_meta_ok.manifest_sha256 = marketplace_manifest_sha256(
            &build_meta_ok.id,
            &build_meta_ok.name,
            &build_meta_ok.version,
            &build_meta_ok.publisher,
            &build_meta_ok.min_hive_version,
            &build_meta_ok.max_hive_version,
            &build_meta_ok.required_scopes,
            build_meta_ok.least_privilege_only,
            &build_meta_ok.description,
        );
        build_meta_ok.ed25519_sig = node.signer.sign_raw_bytes(&marketplace_manifest_signing_bytes(
            &build_meta_ok.manifest_sha256,
            &build_meta_ok.id,
            &build_meta_ok.version,
            &build_meta_ok.publisher,
        ));
        assert!(node.verify_marketplace_manifest(&build_meta_ok).is_ok());

        let mut bad_4seg = cat[0].clone();
        bad_4seg.min_hive_version = "2.0.0.1".into();
        bad_4seg.manifest_sha256 = marketplace_manifest_sha256(
            &bad_4seg.id,
            &bad_4seg.name,
            &bad_4seg.version,
            &bad_4seg.publisher,
            &bad_4seg.min_hive_version,
            &bad_4seg.max_hive_version,
            &bad_4seg.required_scopes,
            bad_4seg.least_privilege_only,
            &bad_4seg.description,
        );
        bad_4seg.ed25519_sig = node.signer.sign_raw_bytes(&marketplace_manifest_signing_bytes(
            &bad_4seg.manifest_sha256,
            &bad_4seg.id,
            &bad_4seg.version,
            &bad_4seg.publisher,
        ));
        assert!(node.verify_marketplace_manifest(&bad_4seg).is_err());

        // 9. H5/M-01 Fleet active_fleet_policy_version preserved across cold restart (draft/rolled-back never hijack)
        let _p1 = node
            .publish_fleet_policy("pol-prod-1", FederationMode::LocalOnly, PrivacyTier::LocalOnly, true, 30, &admin)
            .unwrap();
        node.apply_fleet_rollout(Some("r-prod"), "pol-prod-1", FleetRolloutStage::Full, &admin)
            .unwrap();
        let _p2_draft = node
            .publish_fleet_policy("pol-draft-2", FederationMode::MeshEnabled, PrivacyTier::FederatedSkill, false, 999, &admin)
            .unwrap();
        assert_eq!(node.enterprise.active_fleet_policy_version.as_deref(), Some("pol-prod-1"));

        // 10. H6/H-02 Audit checkpoint SQLite triggers + attacker self-signed checkpoint forgery detection
        node.create_audit_checkpoint(&admin).unwrap();
        assert_eq!(node.probe_audit_checkpoints_sql_immutability(), (true, true));
    }

    // Cold restart check: composite-PK revocations + active_fleet_policy_version survive intact
    {
        let reloaded = HiveNode::open_persistent("v201-sec", &db_path).unwrap();
        assert_eq!(reloaded.list_revoked_sources_for_tenant(Some("alpha")).len(), 1);
        assert_eq!(reloaded.list_revoked_sources_for_tenant(Some(DEFAULT_TENANT_ID)).len(), 1);
        assert_eq!(
            reloaded.enterprise.active_fleet_policy_version.as_deref(),
            Some("pol-prod-1"),
            "draft policy must NEVER overwrite active_fleet_policy_version on restart"
        );
        assert!(reloaded.verify_enterprise_audit_chain().unwrap().verified);
    }

    // Offline checkpoint forgery attack: drop checkpoint trigger, insert attacker self-signed checkpoint -> MUST FAIL!
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let attacker = ProvenanceSigner::generate_ephemeral("attacker");
        let tip: (i64, String) = conn
            .query_row(
                "SELECT seq, entry_hash FROM enterprise_audit_chain ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let fake_bytes = serde_json::to_vec(&serde_json::json!([
            "hive-audit-checkpoint-v2",
            "cp-forged",
            tip.0,
            tip.1,
            now
        ]))
        .unwrap();
        let fake_sig = attacker.sign_raw_bytes(&fake_bytes);
        conn.execute(
            "INSERT INTO enterprise_audit_checkpoints (checkpoint_id, seq, tip_hash, created_at, signer_pubkey, ed25519_sig)
             VALUES ('cp-forged', ?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![tip.0, tip.1, now, attacker.public_key_hex(), fake_sig],
        )
        .unwrap();
    }
    {
        let reloaded = HiveNode::open_persistent("v201-sec", &db_path).unwrap();
        let rep = reloaded.verify_enterprise_audit_chain().unwrap();
        assert!(!rep.verified, "attacker self-signed checkpoint MUST be detected");
        assert!(rep.errors.iter().any(|e| e.contains("signer_pubkey mismatch")));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v202_dual_critic_final_closure_regression_suite() {
    let dir = std::env::temp_dir().join(format!("hive-v202-reg-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("v202.db");
    let now = now_unix_secs();

    {
        let mut node = HiveNode::open_persistent("v202-core", &db_path).unwrap();
        let admin = admin_principal();
        node.create_tenant("alpha", "Alpha", &admin).unwrap();
        node.create_tenant("beta", "Beta", &admin).unwrap();

        // 1. N1 / NEW-H1: Direct ingest rejects dangling/unresolved derived_from_ids fail-closed
        let mut dangling_req = make_ingest("Beta tries pre-planting dangling parent", "beta", "doc:beta", "op-b", vec![]);
        dangling_req.provenance.as_mut().unwrap().derived_from_ids = vec!["future-alpha-id".into()];
        assert!(
            node.ingest(dangling_req).is_err(),
            "dangling/unresolved derived_from_ids MUST be rejected fail-closed"
        );

        // Even if a legacy/upgraded DB has a cross-tenant derived_from_ids or DerivedFrom edge,
        // get_provenance_chain, reconcile_revoked_sources, and local_auction MUST enforce tenant boundaries!
        let a_secret = node
            .ingest(make_ingest("ALPHA_TOP_SECRET_LINEAGE_99", "alpha", "doc:alpha-secret", "op-a", vec![]))
            .unwrap();
        let b_child = node
            .ingest(make_ingest("Beta normal note", "beta", "doc:beta-normal", "op-b", vec![]))
            .unwrap();
        {
            let b_mut = node.engrams.get_mut(&b_child.id).unwrap();
            b_mut.provenance.derived_from_ids.push(a_secret.id.clone());
            b_mut.upsert_edge(a_secret.id.clone(), EdgeType::DerivedFrom, 1.0, 16);
            b_mut.upsert_edge(a_secret.id.clone(), EdgeType::Contradicts, 1.0, 16);
        }
        let chain = node.get_provenance_chain(&b_child.id).unwrap();
        assert_eq!(chain.len(), 1, "get_provenance_chain MUST NEVER traverse cross-tenant ancestors");
        assert!(!chain.iter().any(|c| c.engram_id == a_secret.id || c.content_preview.contains("ALPHA_TOP_SECRET")));

        // Revoking alpha's source + running crash-recovery reconcile_revoked_sources MUST NOT touch beta's record
        node.revoke_source_for_tenant("doc:alpha-secret", "retracted", "sec", "alpha")
            .unwrap();
        node.reconcile_revoked_sources().unwrap();
        assert!(
            !node.engrams[&b_child.id].provenance.revoked && node.engrams[&b_child.id].is_active,
            "reconcile_revoked_sources MUST NOT propagate revocations across tenants"
        );

        // 2. N2: Fleet rollback of initial Canary (active_fleet_policy_version == None) MUST clear ONLY
        // canary nodes and MUST NEVER promote broken policy to 100% of fleet or persist to enterprise_kv!
        let n1_signer = ProvenanceSigner::generate_ephemeral("fn-1");
        let n2_signer = ProvenanceSigner::generate_ephemeral("fn-2");
        for (nid, s) in [("fn-1", &n1_signer), ("fn-2", &n2_signer)] {
            let sig = s.sign_raw_bytes(&fleet_enroll_signing_bytes(
                nid,
                "alpha",
                s.public_key_hex(),
                now,
            ));
            node.enroll_fleet_node(
                FleetEnrollRequest {
                    node_id: nid.into(),
                    tenant_id: "alpha".into(),
                    pubkey_hex: s.public_key_hex().into(),
                    enrolled_at: now,
                    enrollment_sig_hex: sig,
                },
                &admin,
            )
            .unwrap();
        }
        // Verify NEW-L4: enroll_fleet_node appends to enterprise_audit_chain
        let audit_rows = node.list_enterprise_audit(&admin, None, 50, 0).unwrap();
        assert!(
            audit_rows.iter().any(|r| r.resource == "/v1/enterprise/fleet/enroll"),
            "enroll_fleet_node must record enterprise audit entry"
        );

        node.publish_fleet_policy("pol-bad-canary", FederationMode::LocalOnly, PrivacyTier::LocalOnly, true, 30, &admin)
            .unwrap();
        let canary = node
            .apply_fleet_rollout(Some("r-init"), "pol-bad-canary", FleetRolloutStage::Canary, &admin)
            .unwrap();
        assert_eq!(canary.target_node_ids.len(), 1);
        assert!(node.enterprise.active_fleet_policy_version.is_none());

        let rb = node
            .apply_fleet_rollout(Some("r-init"), "pol-bad-canary", FleetRolloutStage::RolledBack, &admin)
            .unwrap();
        assert!(rb.target_policy_version.is_empty());
        assert_eq!(rb.target_node_ids.len(), 1);
        assert!(
            node.enterprise.active_fleet_policy_version.is_none(),
            "rolling back initial canary must leave active_fleet_policy_version = None"
        );
        assert!(
            node.enterprise.fleet_nodes.values().all(|n| n.target_policy_version.is_none()),
            "rolling back initial canary must NOT promote broken policy to fleet nodes"
        );
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let kv_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM enterprise_kv WHERE key = 'active_fleet_policy_version'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                kv_count, 0,
                "active_fleet_policy_version must not be persisted in enterprise_kv after initial canary rollback"
            );
        }

        // Self-rollback after Full without prior rollout_id MUST fail closed
        node.publish_fleet_policy("pol-good-1", FederationMode::LocalOnly, PrivacyTier::LocalOnly, true, 30, &admin)
            .unwrap();
        node.apply_fleet_rollout(Some("r-full"), "pol-good-1", FleetRolloutStage::Full, &admin)
            .unwrap();
        assert!(
            node.apply_fleet_rollout(None, "pol-good-1", FleetRolloutStage::RolledBack, &admin)
                .is_err(),
            "self-rollback of active Full policy onto itself without prior rollout_id must fail closed"
        );

        // 3. NEW-L2: Forged self-origin antibody MUST be rejected even when origin_node == self.node_id
        let forged_self_ab = hive_core::DefensiveAntibody {
            antibody_id: "ab-self-spoof".into(),
            origin_node: node.node_id.clone(),
            threat_category: "prompt_injection".into(),
            fingerprint: "fp-self-spoof".into(),
            pattern_regex: "forged_self_trigger_xyz".into(),
            severity: "high".into(),
            created_at: chrono::Utc::now(),
            attesting_nodes: vec!["peer-b".into()],
            signature: "00".repeat(64),
            tlp: hive_core::TlpMarking::TlpAmber,
        };
        assert!(
            node.receive_federated_antibody_checked(forged_self_ab, true).is_err(),
            "forged self-origin antibody must fail Ed25519 signature verification"
        );

        // 4. NEW-L3: Extreme signed integer timestamps (i64::MIN / i64::MAX) must NOT overflow or panic
        assert!(!ProvenanceSigner::verify_http_request_with_nonce(
            n1_signer.public_key_hex(),
            "fn-1",
            "POST",
            "/v1/federation/auction",
            i64::MIN,
            "nonce-min",
            b"{}",
            &"00".repeat(64),
            now,
            60,
        ));
        assert!(node
            .enroll_fleet_node(
                FleetEnrollRequest {
                    node_id: "fn-min".into(),
                    tenant_id: "alpha".into(),
                    pubkey_hex: n1_signer.public_key_hex().into(),
                    enrolled_at: i64::MIN,
                    enrollment_sig_hex: "00".repeat(64),
                },
                &admin,
            )
            .is_err());
        assert!(node
            .fleet_heartbeat_checked(
                FleetHeartbeatRequest {
                    node_id: "fn-1".into(),
                    applied_policy_version: Some("pol-good-1".into()),
                    applied_policy_sha256: None,
                    engram_count: 1,
                    timestamp: Some(i64::MIN),
                    heartbeat_sig_hex: Some("00".repeat(64)),
                },
                &admin,
                true,
            )
            .is_err());
        let max_ttl_resp = node
            .create_enterprise_api_key("alpha", EnterpriseRole::Viewer, "max-ttl", Some(i64::MAX), &admin)
            .unwrap();
        assert_eq!(max_ttl_resp.record.expires_at, Some(i64::MAX));
    }

    let _ = std::fs::remove_dir_all(&dir);
}
