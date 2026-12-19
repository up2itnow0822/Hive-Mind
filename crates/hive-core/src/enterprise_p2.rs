use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::enterprise_types::{
    validate_tenant_id, EnterprisePermission, EnterprisePrincipal, FleetDriftReport,
    FleetEnrollRequest, FleetHeartbeatRequest, FleetNodeRecord, FleetNodeStatus, FleetPolicyBundle,
    FleetRolloutPlan, FleetRolloutStage, InstalledIntegrationRecord, LearningAnalyticsReport,
    LearningCohortMetric, MarketplaceIntegrationManifest, MarketplaceRevocationRecord,
    MIN_K_ANONYMITY,
};
use crate::node::HiveNode;
use crate::security::ProvenanceSigner;
use crate::types::{now_unix_secs, FederationMode, HiveError, HiveResult, MemoryTier, PrivacyTier};

/// Strict canonical least-privilege scope allowlist for signed commercial marketplace integrations (H4/M-02).
/// Wildcards (`*`) and administrative/security/cross-tenant capabilities are unconditionally forbidden.
pub const ALLOWED_MARKETPLACE_SCOPES: &[&str] = &[
    "status:read",
    "engram:read",
    "engram:write",
    "recall:read",
    "contradiction:read",
    "provenance:read",
    "roi:read",
    "roi:write",
    "migrate:execute",
    "analytics:read",
    "metrics:read",
];

/// Canonical signing bytes for Ed25519 fleet node enrollment verification.
pub fn fleet_enroll_signing_bytes(
    node_id: &str,
    tenant_id: &str,
    pubkey_hex: &str,
    enrolled_at: i64,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([
        "hive-fleet-enroll-v2",
        node_id,
        tenant_id,
        pubkey_hex,
        enrolled_at,
    ]))
    .unwrap_or_default()
}

/// Canonical signing bytes for Ed25519 fleet node heartbeat verification (M-01).
pub fn fleet_heartbeat_signing_bytes(
    node_id: &str,
    applied_policy_version: Option<&str>,
    applied_policy_sha256: Option<&str>,
    engram_count: u64,
    timestamp: i64,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([
        "hive-fleet-heartbeat-v2",
        node_id,
        applied_policy_version,
        applied_policy_sha256,
        engram_count,
        timestamp,
    ]))
    .unwrap_or_default()
}

/// Canonical signing bytes for signed fleet policies (covers SHA-256 + metadata) (M-01).
pub fn fleet_policy_signing_bytes(
    version: &str,
    policy_sha256: &str,
    created_at: i64,
    created_by: &str,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([
        "hive-fleet-policy-sig-v2",
        version,
        policy_sha256,
        created_at,
        created_by,
    ]))
    .unwrap_or_default()
}

/// Domain-separated signing bytes for signed commercial marketplace manifests (M-02).
pub fn marketplace_manifest_signing_bytes(
    manifest_sha256: &str,
    id: &str,
    version: &str,
    publisher: &str,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([
        "hive-marketplace-sig-v2",
        manifest_sha256,
        id,
        version,
        publisher,
    ]))
    .unwrap_or_default()
}

pub fn fleet_policy_sha256(
    version: &str,
    federation_mode: FederationMode,
    privacy_ceiling: PrivacyTier,
    require_peer_auth: bool,
    max_ttl_days: u32,
) -> String {
    let bytes = serde_json::to_vec(&serde_json::json!([
        "hive-fleet-policy-v2",
        version,
        federation_mode,
        privacy_ceiling,
        require_peer_auth,
        max_ttl_days,
    ]))
    .unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

pub fn marketplace_manifest_sha256(
    id: &str,
    name: &str,
    version: &str,
    publisher: &str,
    min_hive_version: &str,
    max_hive_version: &str,
    required_scopes: &[String],
    least_privilege_only: bool,
    description: &str,
) -> String {
    let bytes = serde_json::to_vec(&serde_json::json!([
        "hive-marketplace-v2",
        id,
        name,
        version,
        publisher,
        min_hive_version,
        max_hive_version,
        required_scopes,
        least_privilege_only,
        description,
    ]))
    .unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

/// Strict SemVer 2.0 parser (`MAJOR.MINOR.PATCH[-prerelease][+build]`).
/// Rejects malformed or extra-segment strings (e.g. `2.0.0.1`), strips `+build` metadata,
/// and orders pre-release versions strictly below release (`(maj, min, pat, is_stable)`).
fn parse_semver(v: &str) -> Option<(u64, u64, u64, bool)> {
    let clean = v.trim().trim_start_matches('v');
    if clean.is_empty() {
        return None;
    }
    let without_build = clean.split('+').next()?;
    let (core, has_prerelease) = match without_build.split_once('-') {
        Some((c, pre)) => {
            if pre.is_empty() {
                return None;
            }
            (c, true)
        }
        None => (without_build, false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, !has_prerelease))
}

fn validate_marketplace_scope(raw: &str, integration_id: &str) -> HiveResult<String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.contains('*') || !ALLOWED_MARKETPLACE_SCOPES.contains(&norm.as_str()) {
        return Err(HiveError::Security(format!(
            "over-broad or disallowed scope '{raw}' forbidden for least-privilege marketplace integration '{integration_id}'"
        )));
    }
    Ok(norm)
}

impl HiveNode {
    // =====================================================================
    // P2.1: Managed Fleet Administration (1,000+ Node Scale)
    // =====================================================================

    /// Enrolls a fleet node after verifying its Ed25519 self-signature, timestamp freshness (`<= 300s`),
    /// and non-overwrite key protection fail-closed (M-01).
    pub fn enroll_fleet_node(
        &mut self,
        req: FleetEnrollRequest,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<FleetNodeRecord> {
        let tid = self.ensure_tenant_active(&req.tenant_id)?;
        self.authorize_principal(actor, EnterprisePermission::FleetWrite, Some(&tid))?;
        let nid = validate_tenant_id(&req.node_id)?;
        let now = now_unix_secs();
        if now.abs_diff(req.enrolled_at) > 300 {
            return Err(HiveError::Security(format!(
                "fleet node '{nid}' enrollment timestamp {} outside fresh ±300s window",
                req.enrolled_at
            )));
        }
        let signing_bytes =
            fleet_enroll_signing_bytes(&nid, &tid, &req.pubkey_hex, req.enrolled_at);
        if !ProvenanceSigner::verify_raw_bytes(
            &req.pubkey_hex,
            &signing_bytes,
            &req.enrollment_sig_hex,
        ) {
            return Err(HiveError::Security(format!(
                "fleet node '{nid}' enrollment signature verification failed"
            )));
        }
        if let Some(existing) = self.enterprise.fleet_nodes.get(&nid) {
            if existing.status == FleetNodeStatus::Revoked {
                return Err(HiveError::Security(format!(
                    "fleet node '{nid}' is revoked and cannot re-enroll"
                )));
            }
            if existing.pubkey_hex != req.pubkey_hex || existing.tenant_id != tid {
                return Err(HiveError::Security(format!(
                    "fleet node '{nid}' is already enrolled under a different key or tenant; revoke first to rotate"
                )));
            }
        }
        let rec = FleetNodeRecord {
            node_id: nid.clone(),
            tenant_id: tid.clone(),
            pubkey_hex: req.pubkey_hex,
            enrolled_at: req.enrolled_at,
            last_heartbeat_at: now,
            applied_policy_version: None,
            applied_policy_sha256: None,
            target_policy_version: self.enterprise.active_fleet_policy_version.clone(),
            engram_count: 0,
            status: FleetNodeStatus::Online,
            revoked_at: None,
            revoked_reason: None,
        };
        if let Some(store) = self.store.as_ref() {
            store.upsert_fleet_node(&rec)?;
        }
        self.enterprise.fleet_nodes.insert(nid.clone(), rec.clone());
        let pk_prefix: String = rec.pubkey_hex.chars().take(12).collect();
        self.record_enterprise_audit(
            &tid,
            &actor.subject,
            actor.role.as_str(),
            "fleet.enroll",
            &format!("/v1/enterprise/fleet/enroll"),
            "allowed",
            &serde_json::json!({"node_id": nid, "pubkey_prefix": pk_prefix}),
        )?;
        Ok(rec)
    }

    /// Processes a fleet node heartbeat; fails closed for unknown/revoked nodes, enforces Ed25519
    /// node signature when `require_sig` is true (or signature is supplied), rejects future-forged
    /// timestamps on authenticated HTTP heartbeats, and returns uniform `404` across tenants (M-01/L-03).
    pub fn fleet_heartbeat_checked(
        &mut self,
        req: FleetHeartbeatRequest,
        actor: &EnterprisePrincipal,
        require_sig: bool,
    ) -> HiveResult<FleetNodeRecord> {
        self.authorize_principal(actor, EnterprisePermission::FleetWrite, None)?;
        let nid = req.node_id.trim();
        let existing = self
            .enterprise
            .fleet_nodes
            .get(nid)
            .cloned()
            .ok_or_else(|| HiveError::NotFound(format!("fleet node '{nid}' is not enrolled")))?;
        if !actor.role.is_cross_tenant() && existing.tenant_id != actor.tenant_id {
            return Err(HiveError::NotFound(format!(
                "fleet node '{nid}' is not enrolled"
            )));
        }
        if existing.status == FleetNodeStatus::Revoked || existing.revoked_at.is_some() {
            return Err(HiveError::Security(format!(
                "fleet node '{nid}' is revoked; heartbeat and policy sync rejected"
            )));
        }
        let server_now = now_unix_secs();
        let ts = if require_sig {
            let client_ts = req.timestamp.unwrap_or(server_now);
            if client_ts > server_now.saturating_add(60)
                || server_now.saturating_sub(client_ts) > 300
            {
                return Err(HiveError::Security(format!(
                    "fleet node '{nid}' heartbeat timestamp {client_ts} outside allowed skew window"
                )));
            }
            let sig_hex = req.heartbeat_sig_hex.as_deref().ok_or_else(|| {
                HiveError::Security(format!(
                    "fleet node '{nid}' heartbeat missing required Ed25519 heartbeat_sig_hex"
                ))
            })?;
            let hb_bytes = fleet_heartbeat_signing_bytes(
                nid,
                req.applied_policy_version.as_deref(),
                req.applied_policy_sha256.as_deref(),
                req.engram_count,
                client_ts,
            );
            if !ProvenanceSigner::verify_raw_bytes(&existing.pubkey_hex, &hb_bytes, sig_hex) {
                return Err(HiveError::Security(format!(
                    "fleet node '{nid}' heartbeat Ed25519 signature verification failed"
                )));
            }
            server_now
        } else {
            if let Some(sig_hex) = req.heartbeat_sig_hex.as_deref() {
                let sig_ts = req.timestamp.unwrap_or(server_now);
                let hb_bytes = fleet_heartbeat_signing_bytes(
                    nid,
                    req.applied_policy_version.as_deref(),
                    req.applied_policy_sha256.as_deref(),
                    req.engram_count,
                    sig_ts,
                );
                if !ProvenanceSigner::verify_raw_bytes(&existing.pubkey_hex, &hb_bytes, sig_hex) {
                    return Err(HiveError::Security(format!(
                        "fleet node '{nid}' heartbeat Ed25519 signature verification failed"
                    )));
                }
            }
            req.timestamp.unwrap_or(server_now).min(server_now + 60)
        };
        let mut updated = existing;
        updated.last_heartbeat_at = ts;
        updated.applied_policy_version = req.applied_policy_version;
        updated.applied_policy_sha256 = req.applied_policy_sha256;
        updated.engram_count = req.engram_count;
        let expected_pol = updated
            .target_policy_version
            .as_deref()
            .or(self.enterprise.active_fleet_policy_version.as_deref())
            .and_then(|v| self.enterprise.fleet_policies.get(v));
        updated.status = match expected_pol {
            Some(pol)
                if updated.applied_policy_version.as_deref() != Some(pol.version.as_str())
                    || updated.applied_policy_sha256.as_deref()
                        != Some(pol.policy_sha256.as_str()) =>
            {
                FleetNodeStatus::Drifted
            }
            _ => FleetNodeStatus::Online,
        };
        if let Some(store) = self.store.as_ref() {
            store.upsert_fleet_node(&updated)?;
        }
        self.enterprise
            .fleet_nodes
            .insert(nid.to_string(), updated.clone());
        Ok(updated)
    }

    /// Convenience wrapper for internal/unit callers (verifies signature whenever supplied).
    pub fn fleet_heartbeat(
        &mut self,
        req: FleetHeartbeatRequest,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<FleetNodeRecord> {
        self.fleet_heartbeat_checked(req, actor, false)
    }

    pub fn publish_fleet_policy(
        &mut self,
        version: &str,
        federation_mode: FederationMode,
        privacy_ceiling: PrivacyTier,
        require_peer_auth: bool,
        max_ttl_days: u32,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<FleetPolicyBundle> {
        self.authorize_principal(actor, EnterprisePermission::FleetWrite, None)?;
        let ver = validate_tenant_id(version)?;
        let created_at = now_unix_secs();
        let sha = fleet_policy_sha256(
            &ver,
            federation_mode,
            privacy_ceiling,
            require_peer_auth,
            max_ttl_days,
        );
        let sig_bytes = fleet_policy_signing_bytes(&ver, &sha, created_at, &actor.subject);
        let sig = self.signer.sign_raw_bytes(&sig_bytes);
        let bundle = FleetPolicyBundle {
            version: ver.clone(),
            federation_mode,
            privacy_ceiling,
            require_peer_auth,
            max_ttl_days,
            created_at,
            created_by: actor.subject.clone(),
            policy_sha256: sha,
            signer_pubkey: self.signer.public_key_hex().to_string(),
            ed25519_sig: sig,
        };
        if let Some(store) = self.store.as_ref() {
            store.upsert_fleet_policy(&bundle)?;
        }
        self.enterprise
            .fleet_policies
            .insert(ver.clone(), bundle.clone());
        self.record_enterprise_audit(
            &actor.tenant_id,
            &actor.subject,
            actor.role.as_str(),
            "fleet.policy.publish",
            &format!("policy:{ver}"),
            "allowed",
            &serde_json::json!({"sha256": bundle.policy_sha256}),
        )?;
        Ok(bundle)
    }

    /// Verifies a fleet policy bundle's Ed25519 signature against this node's trusted key (M-01).
    pub fn verify_fleet_policy(&self, bundle: &FleetPolicyBundle) -> HiveResult<()> {
        let trusted_pub = self.signer.public_key_hex();
        if bundle.signer_pubkey != trusted_pub {
            return Err(HiveError::Security(format!(
                "fleet policy '{}' signer_pubkey mismatch",
                bundle.version
            )));
        }
        let expected_sha = fleet_policy_sha256(
            &bundle.version,
            bundle.federation_mode,
            bundle.privacy_ceiling,
            bundle.require_peer_auth,
            bundle.max_ttl_days,
        );
        if bundle.policy_sha256 != expected_sha {
            return Err(HiveError::Security(format!(
                "fleet policy '{}' sha256 mismatch",
                bundle.version
            )));
        }
        let sig_bytes = fleet_policy_signing_bytes(
            &bundle.version,
            &bundle.policy_sha256,
            bundle.created_at,
            &bundle.created_by,
        );
        if !ProvenanceSigner::verify_raw_bytes(trusted_pub, &sig_bytes, &bundle.ed25519_sig) {
            return Err(HiveError::Security(format!(
                "fleet policy '{}' Ed25519 signature verification failed",
                bundle.version
            )));
        }
        Ok(())
    }

    /// Starts or updates a staged rollout (`Canary` 5% -> `Wave` 25% -> `Full` 100%) or `RolledBack`.
    pub fn apply_fleet_rollout(
        &mut self,
        rollout_id: Option<&str>,
        target_policy_version: &str,
        stage: FleetRolloutStage,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<FleetRolloutPlan> {
        self.authorize_principal(actor, EnterprisePermission::FleetWrite, None)?;
        let target_bundle = self
            .enterprise
            .fleet_policies
            .get(target_policy_version)
            .cloned()
            .ok_or_else(|| {
                HiveError::NotFound(format!("fleet policy '{target_policy_version}' not found"))
            })?;
        self.verify_fleet_policy(&target_bundle)?;
        let rid = rollout_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("rollout-{}", uuid::Uuid::new_v4()));
        let prior_plan = self.enterprise.fleet_rollouts.get(&rid).cloned();
        let prev_ver = match &prior_plan {
            Some(r) => r.previous_policy_version.clone(),
            None => self.enterprise.active_fleet_policy_version.clone(),
        };

        let mut active_ids: Vec<String> = self
            .enterprise
            .fleet_nodes
            .values()
            .filter(|n| n.status != FleetNodeStatus::Revoked)
            .map(|n| n.node_id.clone())
            .collect();
        active_ids.sort();

        // Handle rollback explicitly so rolling back an initial Canary/Wave (prev_ver == None) NEVER
        // promotes the faulty policy to 100% of fleet nodes, and self-rollbacks are rejected fail-closed (N2).
        if stage == FleetRolloutStage::RolledBack {
            if prev_ver.as_deref() == Some(target_policy_version) {
                return Err(HiveError::InvalidTransition(format!(
                    "cannot roll back fleet policy '{target_policy_version}' onto itself; supply prior rollout_id"
                )));
            }
            let (effective_ver, affected_ids) = match prev_ver.clone() {
                Some(restore_ver) => {
                    if let Some(eff_bundle) =
                        self.enterprise.fleet_policies.get(&restore_ver).cloned()
                    {
                        self.verify_fleet_policy(&eff_bundle)?;
                    }
                    for nid in &active_ids {
                        if let Some(node) = self.enterprise.fleet_nodes.get_mut(nid) {
                            node.target_policy_version = Some(restore_ver.clone());
                            if let Some(store) = self.store.as_ref() {
                                store.upsert_fleet_node(node)?;
                            }
                        }
                    }
                    self.enterprise.active_fleet_policy_version = Some(restore_ver.clone());
                    if let Some(store) = self.store.as_ref() {
                        store.save_enterprise_kv("active_fleet_policy_version", &restore_ver)?;
                    }
                    (restore_ver, active_ids)
                }
                None => {
                    // Initial canary/wave with no prior active policy: clear ONLY nodes assigned to
                    // the aborted target_policy_version and keep active_fleet_policy_version = None.
                    let mut cleared_ids = Vec::new();
                    for nid in &active_ids {
                        if let Some(node) = self.enterprise.fleet_nodes.get_mut(nid) {
                            if node.target_policy_version.as_deref() == Some(target_policy_version)
                            {
                                node.target_policy_version = None;
                                if let Some(store) = self.store.as_ref() {
                                    store.upsert_fleet_node(node)?;
                                }
                                cleared_ids.push(nid.clone());
                            }
                        }
                    }
                    self.enterprise.active_fleet_policy_version = None;
                    if let Some(store) = self.store.as_ref() {
                        store.delete_enterprise_kv("active_fleet_policy_version")?;
                    }
                    (String::new(), cleared_ids)
                }
            };
            let plan = FleetRolloutPlan {
                rollout_id: rid.clone(),
                target_policy_version: effective_ver.clone(),
                previous_policy_version: prev_ver,
                stage,
                target_node_ids: affected_ids,
                updated_at: now_unix_secs(),
            };
            if let Some(store) = self.store.as_ref() {
                store.upsert_fleet_rollout(&plan)?;
            }
            self.enterprise.fleet_rollouts.insert(rid.clone(), plan.clone());
            self.record_enterprise_audit(
                &actor.tenant_id,
                &actor.subject,
                actor.role.as_str(),
                "fleet.rollout",
                &format!("rollout:{rid}"),
                "allowed",
                &serde_json::json!({
                    "stage": "rolled_back",
                    "aborted_policy": target_policy_version,
                    "effective_policy": if effective_ver.is_empty() { "none" } else { &effective_ver },
                    "nodes": plan.target_node_ids.len(),
                }),
            )?;
            return Ok(plan);
        }

        let count = match stage {
            FleetRolloutStage::Canary => (active_ids.len() / 20).max(1).min(active_ids.len()),
            FleetRolloutStage::Wave => (active_ids.len() / 4).max(1).min(active_ids.len()),
            FleetRolloutStage::Full | FleetRolloutStage::RolledBack => active_ids.len(),
        };
        let effective_ver = target_policy_version.to_string();
        let target_node_ids: Vec<String> = active_ids.into_iter().take(count).collect();
        for nid in &target_node_ids {
            if let Some(node) = self.enterprise.fleet_nodes.get_mut(nid) {
                node.target_policy_version = Some(effective_ver.clone());
                if let Some(store) = self.store.as_ref() {
                    store.upsert_fleet_node(node)?;
                }
            }
        }
        if stage == FleetRolloutStage::Full {
            self.enterprise.active_fleet_policy_version = Some(effective_ver.clone());
            if let Some(store) = self.store.as_ref() {
                store.save_enterprise_kv("active_fleet_policy_version", &effective_ver)?;
            }
        }
        let plan = FleetRolloutPlan {
            rollout_id: rid.clone(),
            target_policy_version: effective_ver.clone(),
            previous_policy_version: prev_ver,
            stage,
            target_node_ids,
            updated_at: now_unix_secs(),
        };
        if let Some(store) = self.store.as_ref() {
            store.upsert_fleet_rollout(&plan)?;
        }
        self.enterprise.fleet_rollouts.insert(rid.clone(), plan.clone());
        self.record_enterprise_audit(
            &actor.tenant_id,
            &actor.subject,
            actor.role.as_str(),
            "fleet.rollout",
            &format!("rollout:{rid}"),
            "allowed",
            &serde_json::json!({"stage": stage, "policy": effective_ver, "targets": plan.target_node_ids.len()}),
        )?;
        Ok(plan)
    }

    pub fn detect_fleet_drift(
        &self,
        stale_after_secs: i64,
        now_override: Option<i64>,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<FleetDriftReport> {
        self.authorize_principal(actor, EnterprisePermission::FleetRead, None)?;
        let now = now_override.unwrap_or_else(now_unix_secs);
        let stale_secs = stale_after_secs.max(1);
        let mut compliant = 0usize;
        let mut drifted_ids = Vec::new();
        let mut offline_ids = Vec::new();
        let mut revoked = 0usize;
        let mut total = 0usize;

        for node in self.enterprise.fleet_nodes.values() {
            if !actor.role.is_cross_tenant() && node.tenant_id != actor.tenant_id {
                continue;
            }
            total += 1;
            if node.status == FleetNodeStatus::Revoked || node.revoked_at.is_some() {
                revoked += 1;
                continue;
            }
            if now - node.last_heartbeat_at > stale_secs {
                offline_ids.push(node.node_id.clone());
                continue;
            }
            let expected_pol = node
                .target_policy_version
                .as_deref()
                .or(self.enterprise.active_fleet_policy_version.as_deref())
                .and_then(|v| self.enterprise.fleet_policies.get(v));
            let is_drifted = match expected_pol {
                Some(pol) => {
                    node.applied_policy_version.as_deref() != Some(pol.version.as_str())
                        || node.applied_policy_sha256.as_deref()
                            != Some(pol.policy_sha256.as_str())
                }
                None => false,
            };
            if is_drifted {
                drifted_ids.push(node.node_id.clone());
            } else {
                compliant += 1;
            }
        }
        drifted_ids.sort();
        offline_ids.sort();
        Ok(FleetDriftReport {
            total_enrolled: total,
            compliant_nodes: compliant,
            drifted_nodes: drifted_ids.len(),
            offline_nodes: offline_ids.len(),
            revoked_nodes: revoked,
            active_policy_version: self.enterprise.active_fleet_policy_version.clone(),
            drifted_node_ids: drifted_ids,
            offline_node_ids: offline_ids,
        })
    }

    pub fn revoke_fleet_node(
        &mut self,
        node_id: &str,
        reason: &str,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<FleetNodeRecord> {
        self.authorize_principal(actor, EnterprisePermission::FleetWrite, None)?;
        let existing = self
            .enterprise
            .fleet_nodes
            .get(node_id)
            .cloned()
            .ok_or_else(|| HiveError::NotFound(format!("fleet node '{node_id}' not found")))?;
        if !actor.role.is_cross_tenant() && existing.tenant_id != actor.tenant_id {
            return Err(HiveError::NotFound(format!(
                "fleet node '{node_id}' not found"
            )));
        }
        let mut updated = existing;
        updated.status = FleetNodeStatus::Revoked;
        updated.revoked_at = Some(now_unix_secs());
        updated.revoked_reason = Some(reason.trim().to_string());
        if let Some(store) = self.store.as_ref() {
            store.upsert_fleet_node(&updated)?;
        }
        self.enterprise
            .fleet_nodes
            .insert(node_id.to_string(), updated.clone());
        self.record_enterprise_audit(
            &updated.tenant_id,
            &actor.subject,
            actor.role.as_str(),
            "fleet.node.revoke",
            &format!("node:{node_id}"),
            "allowed",
            &serde_json::json!({"reason": reason.trim()}),
        )?;
        Ok(updated)
    }

    pub fn list_fleet_nodes(
        &self,
        actor: &EnterprisePrincipal,
        limit: usize,
        offset: usize,
    ) -> HiveResult<Vec<FleetNodeRecord>> {
        self.authorize_principal(actor, EnterprisePermission::FleetRead, None)?;
        let mut out: Vec<FleetNodeRecord> = self
            .enterprise
            .fleet_nodes
            .values()
            .filter(|n| actor.role.is_cross_tenant() || n.tenant_id == actor.tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        Ok(out
            .into_iter()
            .skip(offset)
            .take(limit.clamp(1, 2000))
            .collect())
    }

    // =====================================================================
    // P2.2: Privacy-Preserving Organizational Learning Analytics (k >= 5)
    // =====================================================================

    pub fn compute_learning_analytics(
        &self,
        actor: &EnterprisePrincipal,
        tenant_filter: Option<&str>,
        requested_k_min: Option<usize>,
    ) -> HiveResult<LearningAnalyticsReport> {
        self.compute_learning_analytics_checked(actor, tenant_filter, requested_k_min, false)
    }

    pub fn compute_learning_analytics_checked(
        &self,
        actor: &EnterprisePrincipal,
        tenant_filter: Option<&str>,
        requested_k_min: Option<usize>,
        require_authenticated_ingested_by: bool,
    ) -> HiveResult<LearningAnalyticsReport> {
        let eff_tenant =
            self.authorize_principal(actor, EnterprisePermission::AnalyticsRead, tenant_filter)?;
        // Fail-closed k-anonymity floor: caller can NEVER lower k below 5!
        let k_min = requested_k_min.unwrap_or(MIN_K_ANONYMITY).max(MIN_K_ANONYMITY);
        let cross_tenant_all = actor.role.is_cross_tenant() && tenant_filter.is_none();

        let mut excluded = 0usize;
        struct Bucket {
            contributors: HashSet<String>,
            engrams: usize,
            reused: usize,
            q_sum: f64,
            q_lift_sum: f64,
            matured: usize,
            engram_ids: HashSet<String>,
        }
        let mut buckets: HashMap<String, Bucket> = HashMap::new();

        for e in self.engrams.values() {
            if !cross_tenant_all && e.tenant_id != eff_tenant {
                continue;
            }
            if e.provenance.revoked || e.deleted_at.is_some() || !e.is_active {
                excluded += 1;
                continue;
            }
            let cohort = e
                .tags
                .first()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "general".to_string());
            // Derive contributor strictly from server-authenticated `ingested_by` principal whenever present.
            // Under --enterprise-auth (`require_authenticated_ingested_by`), unattributed records map to a
            // single fixed "unattributed" bucket so untrusted/legacy `author_agent` strings can never
            // inflate `distinct_contributors` to bypass `k >= 5` (M-03/N6/NEW-M1).
            let contributor = if let Some(auth_subj) = e.ingested_by.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                auth_subj.to_ascii_lowercase()
            } else if require_authenticated_ingested_by {
                "unattributed".to_string()
            } else if !e.provenance.author_agent.trim().is_empty()
                && e.provenance.author_agent != "unknown"
            {
                e.provenance.author_agent.trim().to_ascii_lowercase()
            } else {
                e.provenance.source_id.trim().to_ascii_lowercase()
            };
            let b = buckets.entry(cohort).or_insert_with(|| Bucket {
                contributors: HashSet::new(),
                engrams: 0,
                reused: 0,
                q_sum: 0.0,
                q_lift_sum: 0.0,
                matured: 0,
                engram_ids: HashSet::new(),
            });
            if !contributor.is_empty() {
                b.contributors.insert(contributor);
            }
            b.engrams += 1;
            if e.access_count > 0 || !e.distinct_sessions.is_empty() {
                b.reused += 1;
            }
            b.q_sum += e.q_value as f64;
            b.q_lift_sum += (e.q_value as f64) - 0.60;
            if matches!(e.tier, MemoryTier::Long | MemoryTier::Perm) {
                b.matured += 1;
            }
            b.engram_ids.insert(e.id.clone());
        }

        let mut published = Vec::new();
        let mut suppressed = 0usize;
        let mut keys: Vec<String> = buckets.keys().cloned().collect();
        keys.sort();
        for cohort_tag in keys {
            let b = &buckets[&cohort_tag];
            if b.contributors.len() < k_min {
                suppressed += 1;
                continue;
            }
            let mut total_c = 0usize;
            let mut resolved_c = 0usize;
            for c in self.contradictions.values() {
                if !cross_tenant_all && c.tenant_id != eff_tenant {
                    continue;
                }
                if b.engram_ids.contains(&c.engram_a_id) || b.engram_ids.contains(&c.engram_b_id) {
                    total_c += 1;
                    if c.status != crate::types::ContradictionStatus::Open {
                        resolved_c += 1;
                    }
                }
            }
            let n = b.engrams.max(1) as f64;
            published.push(LearningCohortMetric {
                cohort_tag,
                distinct_contributors: b.contributors.len(),
                active_memories: b.engrams,
                reuse_rate: (b.reused as f64) / n,
                mean_q_value: b.q_sum / n,
                q_value_lift: b.q_lift_sum / n,
                tier_maturation_rate: (b.matured as f64) / n,
                contradiction_resolution_rate: if total_c > 0 {
                    (resolved_c as f64) / (total_c as f64)
                } else {
                    1.0
                },
            });
        }

        Ok(LearningAnalyticsReport {
            tenant_scope: if cross_tenant_all {
                "all_tenants".into()
            } else {
                eff_tenant
            },
            k_anonymity_threshold: k_min,
            published_cohorts: published,
            suppressed_small_cohorts: suppressed,
            excluded_revoked_or_deleted: excluded,
            generated_at: now_unix_secs(),
        })
    }

    // =====================================================================
    // P2.3: Signed Commercial Integration Marketplace + Prometheus /metrics
    // =====================================================================

    /// Returns the 5 curated, Ed25519-signed commercial integration manifests.
    pub fn builtin_marketplace_catalog(&self) -> Vec<MarketplaceIntegrationManifest> {
        let specs = [
            (
                "claude-code-enterprise",
                "Claude Code Enterprise Sync",
                "2.0.0",
                "hive-mind-official",
                "2.0.0",
                "2.99.99",
                vec!["engram:read", "engram:write", "recall:read"],
                "Least-privilege MCP bridge syncing project conventions & failure fixes for Claude Code teams.",
            ),
            (
                "cursor-enterprise",
                "Cursor Rules & Memory Connector",
                "2.0.0",
                "hive-mind-official",
                "2.0.0",
                "2.99.99",
                vec!["engram:read", "engram:write", "migrate:execute"],
                "Bidirectional .cursor/rules/*.mdc sync with privacy-ceiling enforcement and zero credential export.",
            ),
            (
                "github-actions-memory",
                "GitHub Actions CI Failure Learner",
                "2.0.0",
                "hive-mind-official",
                "2.0.0",
                "2.99.99",
                vec!["engram:write", "recall:read", "roi:write"],
                "Records CI failure root causes and verified fixes with provenance commit citations.",
            ),
            (
                "jira-incident-bridge",
                "Jira Incident Postmortem Connector",
                "2.0.0",
                "hive-mind-official",
                "2.0.0",
                "2.99.99",
                vec!["engram:read", "contradiction:read", "provenance:read"],
                "Read-only postmortem citation verifier linking Jira incident IDs to verified HIVE provenance.",
            ),
            (
                "slack-runbook-sync",
                "Slack Runbook Recall Assistant",
                "2.0.0",
                "hive-mind-official",
                "2.0.0",
                "2.99.99",
                vec!["recall:read", "provenance:read"],
                "Least-privilege read-only recall bot surfacing corroborated runbooks with source citations.",
            ),
        ];
        specs
            .into_iter()
            .map(
                |(id, name, ver, pub_name, min_v, max_v, scopes, desc)| {
                    let req_scopes: Vec<String> = scopes.into_iter().map(String::from).collect();
                    let sha = marketplace_manifest_sha256(
                        id,
                        name,
                        ver,
                        pub_name,
                        min_v,
                        max_v,
                        &req_scopes,
                        true,
                        desc,
                    );
                    let sig_bytes =
                        marketplace_manifest_signing_bytes(&sha, id, ver, pub_name);
                    let sig = self.signer.sign_raw_bytes(&sig_bytes);
                    MarketplaceIntegrationManifest {
                        id: id.into(),
                        name: name.into(),
                        version: ver.into(),
                        publisher: pub_name.into(),
                        min_hive_version: min_v.into(),
                        max_hive_version: max_v.into(),
                        required_scopes: req_scopes,
                        least_privilege_only: true,
                        description: desc.into(),
                        manifest_sha256: sha,
                        signer_pubkey: self.signer.public_key_hex().to_string(),
                        ed25519_sig: sig,
                    }
                },
            )
            .collect()
    }

    pub fn verify_marketplace_manifest(
        &self,
        m: &MarketplaceIntegrationManifest,
    ) -> HiveResult<()> {
        if self.enterprise.marketplace_revocations.contains_key(&m.id) {
            return Err(HiveError::Security(format!(
                "marketplace integration '{}' has been revoked",
                m.id
            )));
        }
        if !m.least_privilege_only {
            return Err(HiveError::Security(format!(
                "marketplace integration '{}' does not declare least_privilege_only=true",
                m.id
            )));
        }
        if m.required_scopes.is_empty() {
            return Err(HiveError::Security(format!(
                "marketplace integration '{}' must declare at least one least-privilege scope",
                m.id
            )));
        }
        for req_s in &m.required_scopes {
            validate_marketplace_scope(req_s, &m.id)?;
        }
        let trusted_pub = self
            .enterprise
            .marketplace_publisher_pubkey_hex
            .as_deref()
            .unwrap_or_else(|| self.signer.public_key_hex());
        if m.signer_pubkey != trusted_pub {
            return Err(HiveError::Security(format!(
                "untrusted marketplace signer_pubkey '{}'",
                m.signer_pubkey
            )));
        }
        let expected_sha = marketplace_manifest_sha256(
            &m.id,
            &m.name,
            &m.version,
            &m.publisher,
            &m.min_hive_version,
            &m.max_hive_version,
            &m.required_scopes,
            m.least_privilege_only,
            &m.description,
        );
        if m.manifest_sha256 != expected_sha {
            return Err(HiveError::Security(
                "marketplace manifest_sha256 mismatch (tampered manifest)".into(),
            ));
        }
        let sig_bytes =
            marketplace_manifest_signing_bytes(&m.manifest_sha256, &m.id, &m.version, &m.publisher);
        if !ProvenanceSigner::verify_raw_bytes(trusted_pub, &sig_bytes, &m.ed25519_sig) {
            return Err(HiveError::Security(
                "marketplace manifest Ed25519 signature verification failed".into(),
            ));
        }
        let cur = parse_semver(env!("CARGO_PKG_VERSION")).unwrap_or((2, 0, 1, true));
        let min_v = parse_semver(&m.min_hive_version).ok_or_else(|| {
            HiveError::InvalidTransition("invalid min_hive_version in manifest".into())
        })?;
        let max_v = parse_semver(&m.max_hive_version).ok_or_else(|| {
            HiveError::InvalidTransition("invalid max_hive_version in manifest".into())
        })?;
        if cur < min_v || cur > max_v {
            return Err(HiveError::InvalidTransition(format!(
                "integration '{}' requires HIVE version {}..={}, current is {}",
                m.id,
                m.min_hive_version,
                m.max_hive_version,
                env!("CARGO_PKG_VERSION")
            )));
        }
        Ok(())
    }

    pub fn install_marketplace_integration(
        &mut self,
        manifest: MarketplaceIntegrationManifest,
        granted_scopes: Vec<String>,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<InstalledIntegrationRecord> {
        self.authorize_principal(actor, EnterprisePermission::MarketplaceManage, None)?;
        self.verify_marketplace_manifest(&manifest)?;
        let required_set: HashSet<String> = manifest
            .required_scopes
            .iter()
            .map(|s| validate_marketplace_scope(s, &manifest.id))
            .collect::<HiveResult<_>>()?;
        let mut granted_set: HashSet<String> = HashSet::new();
        // Validate EVERY granted scope against strict least-privilege allowlist BEFORE checking required_set
        // so wildcard/privileged grants always fail with explicit over-broad rejection (H4/M-02).
        for raw_g in &granted_scopes {
            let norm = validate_marketplace_scope(raw_g, &manifest.id)?;
            if !required_set.contains(&norm) {
                return Err(HiveError::Security(format!(
                    "undeclared extra scope '{norm}' forbidden for least-privilege marketplace integration '{}'",
                    manifest.id
                )));
            }
            granted_set.insert(norm);
        }
        for req_s in &required_set {
            if !granted_set.contains(req_s) {
                return Err(HiveError::Security(format!(
                    "missing required entitlement scope '{req_s}' for integration '{}'",
                    manifest.id
                )));
            }
        }
        let mut sorted_granted: Vec<String> = granted_set.into_iter().collect();
        sorted_granted.sort();
        let rec = InstalledIntegrationRecord {
            id: manifest.id.clone(),
            version: manifest.version.clone(),
            granted_scopes: sorted_granted,
            installed_at: now_unix_secs(),
            installed_by: actor.subject.clone(),
            manifest_sha256: manifest.manifest_sha256.clone(),
            enabled: true,
        };
        if let Some(store) = self.store.as_ref() {
            store.upsert_marketplace_install(&rec)?;
        }
        self.enterprise
            .marketplace_installs
            .insert(rec.id.clone(), rec.clone());
        self.record_enterprise_audit(
            &actor.tenant_id,
            &actor.subject,
            actor.role.as_str(),
            "marketplace.install",
            &format!("integration:{}", rec.id),
            "allowed",
            &serde_json::json!({"version": rec.version}),
        )?;
        Ok(rec)
    }

    pub fn uninstall_marketplace_integration(
        &mut self,
        id: &str,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<()> {
        self.authorize_principal(actor, EnterprisePermission::MarketplaceManage, None)?;
        if self.enterprise.marketplace_installs.remove(id).is_none() {
            return Err(HiveError::NotFound(format!(
                "integration '{id}' is not installed"
            )));
        }
        if let Some(store) = self.store.as_ref() {
            store.delete_marketplace_install(id)?;
        }
        self.record_enterprise_audit(
            &actor.tenant_id,
            &actor.subject,
            actor.role.as_str(),
            "marketplace.uninstall",
            &format!("integration:{id}"),
            "allowed",
            &serde_json::json!({}),
        )?;
        Ok(())
    }

    /// Emergency signed revocation: marks integration revoked, disables any existing install,
    /// and blocks all future installations fail-closed.
    pub fn revoke_marketplace_integration(
        &mut self,
        id: &str,
        reason: &str,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<MarketplaceRevocationRecord> {
        self.authorize_principal(actor, EnterprisePermission::MarketplaceManage, None)?;
        let now = now_unix_secs();
        let clean_id = validate_tenant_id(id)?;
        let preimage = serde_json::to_vec(&serde_json::json!([
            "hive-marketplace-revoke-v2",
            clean_id,
            now,
            reason.trim()
        ]))?;
        let sig = self.signer.sign_raw_bytes(&preimage);
        let rec = MarketplaceRevocationRecord {
            id: clean_id.clone(),
            revoked_at: now,
            reason: reason.trim().to_string(),
            actor: actor.subject.clone(),
            ed25519_sig: sig,
        };
        if let Some(inst) = self.enterprise.marketplace_installs.get_mut(&clean_id) {
            inst.enabled = false;
            if let Some(store) = self.store.as_ref() {
                store.upsert_marketplace_install(inst)?;
            }
        }
        if let Some(store) = self.store.as_ref() {
            store.upsert_marketplace_revocation(&rec)?;
        }
        self.enterprise
            .marketplace_revocations
            .insert(clean_id.clone(), rec.clone());
        self.record_enterprise_audit(
            &actor.tenant_id,
            &actor.subject,
            actor.role.as_str(),
            "marketplace.revoke",
            &format!("integration:{clean_id}"),
            "allowed",
            &serde_json::json!({"reason": reason.trim()}),
        )?;
        Ok(rec)
    }

    /// Records per-tenant and global recall request count + latency for tenant-scoped `/metrics` (M2/M-06).
    pub fn record_recall_metric_for_tenant(&mut self, tenant_id: &str, latency_ms: f64) {
        self.enterprise.total_recall_requests =
            self.enterprise.total_recall_requests.saturating_add(1);
        if self.enterprise.recent_recall_latencies_ms.len() >= 1024 {
            self.enterprise.recent_recall_latencies_ms.remove(0);
        }
        self.enterprise.recent_recall_latencies_ms.push(latency_ms);
        let cnt = self
            .enterprise
            .tenant_recall_requests
            .entry(tenant_id.to_string())
            .or_insert(0);
        *cnt = cnt.saturating_add(1);
        let t_lats = self
            .enterprise
            .tenant_recall_latencies_ms
            .entry(tenant_id.to_string())
            .or_default();
        if t_lats.len() >= 1024 {
            t_lats.remove(0);
        }
        t_lats.push(latency_ms);
    }

    /// Renders Prometheus text exposition (`text/plain; version=0.0.4`) operational metrics.
    /// Strictly tenant-scoped for non-`FleetAdmin` principals (zero cross-tenant telemetry leakage, M2/M-06).
    pub fn render_prometheus_metrics(&self, actor: &EnterprisePrincipal) -> HiveResult<String> {
        self.authorize_principal(actor, EnterprisePermission::MetricsRead, None)?;
        let cross = actor.role.is_cross_tenant();
        let total_engrams = self
            .engrams
            .values()
            .filter(|e| cross || e.tenant_id == actor.tenant_id)
            .count();
        let active_engrams = self
            .engrams
            .values()
            .filter(|e| (cross || e.tenant_id == actor.tenant_id) && e.is_active && e.deleted_at.is_none())
            .count();
        let tenants = if cross {
            self.enterprise.tenants.len()
        } else {
            1
        };
        let recall_requests = if cross {
            self.enterprise.total_recall_requests
        } else {
            self.enterprise
                .tenant_recall_requests
                .get(&actor.tenant_id)
                .copied()
                .unwrap_or(0)
        };
        let mut lats = if cross {
            self.enterprise.recent_recall_latencies_ms.clone()
        } else {
            self.enterprise
                .tenant_recall_latencies_ms
                .get(&actor.tenant_id)
                .cloned()
                .unwrap_or_default()
        };
        lats.sort_by(|a, b| a.total_cmp(b));
        let p50 = if lats.is_empty() {
            0.0
        } else {
            lats[lats.len() / 2]
        };
        let p95 = if lats.is_empty() {
            0.0
        } else {
            lats[((lats.len() as f64) * 0.95).floor() as usize % lats.len()]
        };
        let online = self
            .enterprise
            .fleet_nodes
            .values()
            .filter(|n| (cross || n.tenant_id == actor.tenant_id) && n.status == FleetNodeStatus::Online)
            .count();
        let drifted = self
            .enterprise
            .fleet_nodes
            .values()
            .filter(|n| (cross || n.tenant_id == actor.tenant_id) && n.status == FleetNodeStatus::Drifted)
            .count();
        let revoked_nodes = self
            .enterprise
            .fleet_nodes
            .values()
            .filter(|n| (cross || n.tenant_id == actor.tenant_id) && n.status == FleetNodeStatus::Revoked)
            .count();
        let audit_len = if cross {
            self.enterprise.audit_chain_cache.len()
        } else {
            self.enterprise
                .audit_chain_cache
                .iter()
                .filter(|e| e.tenant_id == actor.tenant_id)
                .count()
        };

        let mut out = format!(
            "# HELP hive_engrams_total Total stored engrams visible to caller scope.\n\
             # TYPE hive_engrams_total gauge\n\
             hive_engrams_total {total_engrams}\n\
             # HELP hive_engrams_active Active non-deleted engrams visible to caller scope.\n\
             # TYPE hive_engrams_active gauge\n\
             hive_engrams_active {active_engrams}\n\
             # HELP hive_tenants_total Active enterprise tenants visible to caller scope.\n\
             # TYPE hive_tenants_total gauge\n\
             hive_tenants_total {tenants}\n\
             # HELP hive_recall_requests_total Cumulative recall requests processed in caller scope.\n\
             # TYPE hive_recall_requests_total counter\n\
             hive_recall_requests_total {recall_requests}\n\
             # HELP hive_recall_latency_ms_p50 Recent recall median latency in milliseconds.\n\
             # TYPE hive_recall_latency_ms_p50 gauge\n\
             hive_recall_latency_ms_p50 {p50:.4}\n\
             # HELP hive_recall_latency_ms_p95 Recent recall p95 latency in milliseconds.\n\
             # TYPE hive_recall_latency_ms_p95 gauge\n\
             hive_recall_latency_ms_p95 {p95:.4}\n\
             # HELP hive_audit_chain_length Append-only hash-chained enterprise audit log length in caller scope.\n\
             # TYPE hive_audit_chain_length counter\n\
             hive_audit_chain_length {audit_len}\n\
             # HELP hive_fleet_nodes_online Enrolled online compliant fleet nodes in caller scope.\n\
             # TYPE hive_fleet_nodes_online gauge\n\
             hive_fleet_nodes_online {online}\n\
             # HELP hive_fleet_nodes_drifted Enrolled drifted fleet nodes in caller scope.\n\
             # TYPE hive_fleet_nodes_drifted gauge\n\
             hive_fleet_nodes_drifted {drifted}\n\
             # HELP hive_fleet_nodes_revoked Revoked fleet nodes in caller scope.\n\
             # TYPE hive_fleet_nodes_revoked gauge\n\
             hive_fleet_nodes_revoked {revoked_nodes}\n"
        );
        if cross {
            let installed = self
                .enterprise
                .marketplace_installs
                .values()
                .filter(|m| m.enabled)
                .count();
            out.push_str(&format!(
                "# HELP hive_egress_confirmed_bytes_total Cumulative confirmed outbound egress bytes.\n\
                 # TYPE hive_egress_confirmed_bytes_total counter\n\
                 hive_egress_confirmed_bytes_total {}\n\
                 # HELP hive_marketplace_installed_total Enabled signed commercial marketplace integrations.\n\
                 # TYPE hive_marketplace_installed_total gauge\n\
                 hive_marketplace_installed_total {installed}\n",
                self.egress_stats.confirmed_bytes_sent,
            ));
        }
        Ok(out)
    }
}
