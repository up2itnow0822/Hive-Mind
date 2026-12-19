use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engram::sha256_hex_str;
use crate::enterprise_types::{
    validate_tenant_id, AuditChainVerificationReport, CreatedApiKeyResponse,
    EnterpriseApiKeyRecord, EnterpriseAuditCheckpoint, EnterpriseAuditEntry, EnterprisePermission,
    EnterprisePrincipal, EnterpriseRole, RevokedTokenRecord, TenantRecord, DEFAULT_TENANT_ID,
};
use crate::node::HiveNode;
use crate::security::ProvenanceSigner;
use crate::types::{now_unix_secs, HiveError, HiveResult};

/// Constant-time byte-slice equality (prevents timing leaks on token/hash checks).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const B64URL_ALPHA: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 URL-safe base64 encoder without padding.
pub fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(B64URL_ALPHA[((n >> 18) & 63) as usize] as char);
        out.push(B64URL_ALPHA[((n >> 12) & 63) as usize] as char);
        out.push(B64URL_ALPHA[((n >> 6) & 63) as usize] as char);
        out.push(B64URL_ALPHA[(n & 63) as usize] as char);
    }
    match chunks.remainder() {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(B64URL_ALPHA[((n >> 18) & 63) as usize] as char);
            out.push(B64URL_ALPHA[((n >> 12) & 63) as usize] as char);
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(B64URL_ALPHA[((n >> 18) & 63) as usize] as char);
            out.push(B64URL_ALPHA[((n >> 12) & 63) as usize] as char);
            out.push(B64URL_ALPHA[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Strict RFC 4648 URL-safe base64 decoder without padding (rejects invalid chars/lengths).
pub fn b64url_decode(input: &str) -> HiveResult<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(HiveError::Security("invalid base64url length".into()));
    }
    let mut vals = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(HiveError::Security("invalid base64url character".into())),
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut chunks = vals.chunks_exact(4);
    for c in &mut chunks {
        let n = ((c[0] as u32) << 18)
            | ((c[1] as u32) << 12)
            | ((c[2] as u32) << 6)
            | (c[3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    match chunks.remainder() {
        [a, b] => {
            if (b & 0x0f) != 0 {
                return Err(HiveError::Security("non-canonical base64url trailing bits".into()));
            }
            let n = ((*a as u32) << 18) | ((*b as u32) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        [a, b, c] => {
            if (c & 0x03) != 0 {
                return Err(HiveError::Security("non-canonical base64url trailing bits".into()));
            }
            let n = ((*a as u32) << 18) | ((*b as u32) << 12) | ((*c as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => {}
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcJwtClaims {
    pub sub: String,
    pub jti: String,
    pub tenant_id: String,
    pub role: String,
    pub exp: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub aud: Option<serde_json::Value>,
}

/// Computes canonical collision-free SHA-256 digest of an audit chain entry.
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_entry_hash(
    seq: i64,
    timestamp: i64,
    tenant_id: &str,
    actor: &str,
    role: &str,
    action: &str,
    resource: &str,
    outcome: &str,
    details_json: &str,
    prev_hash: &str,
) -> String {
    let payload = serde_json::json!([
        "hive-audit-v2",
        seq,
        timestamp,
        tenant_id,
        actor,
        role,
        action,
        resource,
        outcome,
        details_json,
        prev_hash,
    ]);
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

pub fn compute_checkpoint_signing_bytes(
    checkpoint_id: &str,
    seq: i64,
    tip_hash: &str,
    created_at: i64,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([
        "hive-audit-checkpoint-v2",
        checkpoint_id,
        seq,
        tip_hash,
        created_at,
    ]))
    .unwrap_or_default()
}

impl HiveNode {
    /// Hydrates all persisted enterprise tables into `self.enterprise` on startup.
    pub(crate) fn hydrate_enterprise_state(&mut self) -> HiveResult<()> {
        let now = now_unix_secs();
        self.enterprise.tenants.entry(DEFAULT_TENANT_ID.into()).or_insert_with(|| TenantRecord {
            tenant_id: DEFAULT_TENANT_ID.into(),
            display_name: "Default Workspace".into(),
            created_at: now,
            active: true,
        });
        let Some(store) = self.store.as_ref() else {
            return Ok(());
        };
        for t in store.load_all_tenants()? {
            self.enterprise.tenants.insert(t.tenant_id.clone(), t);
        }
        for k in store.load_all_enterprise_api_keys()? {
            self.enterprise
                .api_keys_by_hash
                .insert(k.key_hash_sha256.clone(), k.key_id.clone());
            self.enterprise.api_keys_by_id.insert(k.key_id.clone(), k);
        }
        for rt in store.load_all_revoked_tokens()? {
            self.enterprise
                .revoked_tokens
                .insert(rt.token_id.clone(), rt);
        }
        self.enterprise.audit_chain_cache = store.load_all_enterprise_audit()?;
        self.enterprise.audit_checkpoints = store.load_all_audit_checkpoints()?;
        for n in store.load_all_fleet_nodes()? {
            self.enterprise.fleet_nodes.insert(n.node_id.clone(), n);
        }
        for p in store.load_all_fleet_policies()? {
            self.enterprise.fleet_policies.insert(p.version.clone(), p);
        }
        for r in store.load_all_fleet_rollouts()? {
            self.enterprise
                .fleet_rollouts
                .insert(r.rollout_id.clone(), r);
        }
        // Hydrate active_fleet_policy_version ONLY from durable KV (never overwrite with draft/rolled-back policies!)
        self.enterprise.active_fleet_policy_version = store
            .load_enterprise_kv("active_fleet_policy_version")?
            .filter(|v| !v.is_empty() && self.enterprise.fleet_policies.contains_key(v));
        for m in store.load_all_marketplace_installs()? {
            self.enterprise.marketplace_installs.insert(m.id.clone(), m);
        }
        for mr in store.load_all_marketplace_revocations()? {
            self.enterprise
                .marketplace_revocations
                .insert(mr.id.clone(), mr);
        }
        Ok(())
    }

    // =====================================================================
    // E2: Multi-Tenant Lifecycle
    // =====================================================================

    pub fn create_tenant(
        &mut self,
        tenant_id: &str,
        display_name: &str,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<TenantRecord> {
        self.authorize_principal(actor, EnterprisePermission::TenantManage, None)?;
        let tid = validate_tenant_id(tenant_id)?;
        let name = display_name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(HiveError::InvalidTransition(
                "display_name must be 1..=128 characters".into(),
            ));
        }
        let rec = TenantRecord {
            tenant_id: tid.clone(),
            display_name: name.to_string(),
            created_at: now_unix_secs(),
            active: true,
        };
        if let Some(store) = self.store.as_ref() {
            store.upsert_tenant(&rec)?;
        }
        self.enterprise.tenants.insert(tid.clone(), rec.clone());
        self.record_enterprise_audit(
            &tid,
            &actor.subject,
            actor.role.as_str(),
            "tenant.create",
            &format!("tenant:{tid}"),
            "allowed",
            &serde_json::json!({"display_name": name}),
        )?;
        Ok(rec)
    }

    pub fn list_tenants(&self, actor: &EnterprisePrincipal) -> Vec<TenantRecord> {
        let mut out: Vec<TenantRecord> = self
            .enterprise
            .tenants
            .values()
            .filter(|t| actor.role.is_cross_tenant() || t.tenant_id == actor.tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
        out
    }

    pub fn ensure_tenant_active(&self, tenant_id: &str) -> HiveResult<String> {
        let tid = validate_tenant_id(tenant_id)?;
        if tid == DEFAULT_TENANT_ID {
            return Ok(tid);
        }
        match self.enterprise.tenants.get(&tid) {
            Some(t) if t.active => Ok(tid),
            Some(_) => Err(HiveError::Security(format!("tenant '{tid}' is inactive"))),
            None => Err(HiveError::Security(format!("unknown tenant '{tid}'"))),
        }
    }

    // =====================================================================
    // E1: Scoped API Keys, EdDSA OIDC JWTs, Instant Revocation & RBAC
    // =====================================================================

    pub fn set_oidc_issuer_pubkey(&mut self, pubkey_hex: Option<String>) {
        self.enterprise.oidc_issuer_pubkey_hex = pubkey_hex;
    }

    pub fn set_oidc_expected_iss(&mut self, iss: Option<String>) {
        self.enterprise.oidc_expected_iss = iss.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }

    pub fn set_oidc_expected_aud(&mut self, aud: Option<String>) {
        self.enterprise.oidc_expected_aud = aud.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }

    pub fn set_marketplace_publisher_pubkey(&mut self, pubkey_hex: Option<String>) {
        self.enterprise.marketplace_publisher_pubkey_hex =
            pubkey_hex.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    }

    /// Re-verifies that an already-authenticated principal (e.g. long-lived WebSocket session)
    /// has not been revoked, expired, or had its tenant deactivated (H-04).
    pub fn is_principal_still_valid(&self, principal: &EnterprisePrincipal) -> bool {
        if principal.auth_method == "local_unauth" || principal.auth_method == "static_api_token" {
            return true;
        }
        let now = now_unix_secs();
        if let Some(exp) = principal.expires_at {
            if now >= exp {
                return false;
            }
        }
        if self.ensure_tenant_active(&principal.tenant_id).is_err() {
            return false;
        }
        match principal.auth_method.as_str() {
            "api_key" => {
                let Some(kid) = principal.key_id.as_deref() else {
                    return false;
                };
                let Some(rec) = self.enterprise.api_keys_by_id.get(kid) else {
                    return false;
                };
                if rec.revoked_at.is_some()
                    || self.enterprise.revoked_tokens.contains_key(&rec.key_hash_sha256)
                {
                    return false;
                }
                if let Some(exp) = rec.expires_at {
                    if now >= exp {
                        return false;
                    }
                }
                true
            }
            "oidc_jwt" => {
                let Some(jti) = principal
                    .token_jti
                    .as_deref()
                    .or(principal.key_id.as_deref())
                else {
                    return false;
                };
                !self.enterprise.revoked_tokens.contains_key(jti.trim())
            }
            _ => false,
        }
    }

    pub fn create_enterprise_api_key(
        &mut self,
        tenant_id: &str,
        role: EnterpriseRole,
        label: &str,
        ttl_secs: Option<i64>,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<CreatedApiKeyResponse> {
        let tid = self.ensure_tenant_active(tenant_id)?;
        self.authorize_principal(actor, EnterprisePermission::KeyManage, Some(&tid))?;
        // Prevent privilege escalation: TenantAdmin can NEVER mint FleetAdmin keys!
        if actor.role != EnterpriseRole::FleetAdmin && role == EnterpriseRole::FleetAdmin {
            let _ = self.record_enterprise_audit(
                &tid,
                &actor.subject,
                actor.role.as_str(),
                "key.create",
                &format!("tenant:{tid}"),
                "denied",
                &serde_json::json!({"reason": "cannot_escalate_to_fleet_admin"}),
            );
            return Err(HiveError::Security(
                "non-fleet_admin principal cannot create fleet_admin API key".into(),
            ));
        }
        let clean_label = label.trim();
        if clean_label.is_empty() || clean_label.len() > 128 {
            return Err(HiveError::InvalidTransition(
                "API key label must be 1..=128 characters".into(),
            ));
        }
        let mut raw_secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw_secret);
        let secret_hex = hex::encode(raw_secret);
        let prefix = format!("hive_ent_{}", &secret_hex[..8]);
        let plaintext = format!("{prefix}_{secret_hex}");
        let key_hash = sha256_hex_str(&plaintext);
        let now = now_unix_secs();
        let expires_at = ttl_secs.map(|s| now.saturating_add(s.max(1)));
        let key_id = format!("key-{}", uuid::Uuid::new_v4());
        let rec = EnterpriseApiKeyRecord {
            key_id: key_id.clone(),
            key_prefix: prefix,
            key_hash_sha256: key_hash.clone(),
            tenant_id: tid.clone(),
            role,
            label: clean_label.to_string(),
            created_at: now,
            expires_at,
            revoked_at: None,
            revoked_reason: None,
            created_by: actor.subject.clone(),
        };
        if let Some(store) = self.store.as_ref() {
            store.upsert_enterprise_api_key(&rec)?;
        }
        self.enterprise
            .api_keys_by_hash
            .insert(key_hash, key_id.clone());
        self.enterprise
            .api_keys_by_id
            .insert(key_id.clone(), rec.clone());
        self.record_enterprise_audit(
            &tid,
            &actor.subject,
            actor.role.as_str(),
            "key.create",
            &format!("key:{key_id}"),
            "allowed",
            &serde_json::json!({"role": role.as_str(), "label": clean_label}),
        )?;
        Ok(CreatedApiKeyResponse {
            record: rec,
            plaintext_api_key: plaintext,
        })
    }

    pub fn list_enterprise_api_keys(
        &self,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<Vec<EnterpriseApiKeyRecord>> {
        self.authorize_principal(actor, EnterprisePermission::KeyManage, None)?;
        let mut out: Vec<EnterpriseApiKeyRecord> = self
            .enterprise
            .api_keys_by_id
            .values()
            .filter(|k| actor.role.is_cross_tenant() || k.tenant_id == actor.tenant_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(out)
    }

    /// Immediately revokes an enterprise API key in SQLite + RAM (`<1ms`, persistent across restarts).
    /// Returns uniform `NotFound` (`404`) when a non-cross-tenant caller references another tenant's key ID (L-03).
    pub fn revoke_enterprise_api_key(
        &mut self,
        key_id: &str,
        reason: &str,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<EnterpriseApiKeyRecord> {
        self.authorize_principal(actor, EnterprisePermission::KeyManage, None)?;
        let existing = self
            .enterprise
            .api_keys_by_id
            .get(key_id)
            .cloned()
            .ok_or_else(|| HiveError::NotFound(format!("enterprise key '{key_id}' not found")))?;
        if !actor.role.is_cross_tenant() && existing.tenant_id != actor.tenant_id {
            return Err(HiveError::NotFound(format!(
                "enterprise key '{key_id}' not found"
            )));
        }
        let now = now_unix_secs();
        let mut updated = existing;
        updated.revoked_at = Some(now);
        updated.revoked_reason = Some(reason.trim().to_string());
        let rev_tok = RevokedTokenRecord {
            token_id: updated.key_hash_sha256.clone(),
            revoked_at: now,
            reason: reason.trim().to_string(),
        };
        if let Some(store) = self.store.as_ref() {
            store.upsert_enterprise_api_key(&updated)?;
            store.insert_revoked_token(&rev_tok)?;
        }
        self.enterprise
            .revoked_tokens
            .insert(rev_tok.token_id.clone(), rev_tok);
        self.enterprise
            .api_keys_by_id
            .insert(key_id.to_string(), updated.clone());
        self.record_enterprise_audit(
            &updated.tenant_id,
            &actor.subject,
            actor.role.as_str(),
            "key.revoke",
            &format!("key:{key_id}"),
            "allowed",
            &serde_json::json!({"reason": reason.trim()}),
        )?;
        Ok(updated)
    }

    /// Immediately revokes an OIDC JWT `jti` or token SHA-256 hash.
    /// Restricted strictly to `FleetAdmin` so single-tenant admins cannot DoS global/cross-tenant tokens (C-03).
    pub fn revoke_enterprise_token(
        &mut self,
        token_id: &str,
        reason: &str,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<RevokedTokenRecord> {
        self.authorize_principal(actor, EnterprisePermission::KeyManage, None)?;
        if !actor.role.is_cross_tenant() {
            return Err(HiveError::Security(
                "arbitrary token/jti revocation requires fleet_admin role".into(),
            ));
        }
        let tid = token_id.trim();
        if tid.is_empty() {
            return Err(HiveError::InvalidTransition("token_id cannot be empty".into()));
        }
        let rec = RevokedTokenRecord {
            token_id: tid.to_string(),
            revoked_at: now_unix_secs(),
            reason: reason.trim().to_string(),
        };
        if let Some(store) = self.store.as_ref() {
            store.insert_revoked_token(&rec)?;
        }
        self.enterprise.revoked_tokens.insert(tid.to_string(), rec.clone());
        self.record_enterprise_audit(
            &actor.tenant_id,
            &actor.subject,
            actor.role.as_str(),
            "token.revoke",
            &format!("jti:{tid}"),
            "allowed",
            &serde_json::json!({"reason": reason.trim()}),
        )?;
        Ok(rec)
    }

    /// Issues an Ed25519-signed (`EdDSA`) OIDC-compatible JWT using this node's signing key.
    pub fn issue_oidc_jwt(&self, claims: &OidcJwtClaims) -> HiveResult<String> {
        let hdr_b64 = b64url_encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let payload_b64 = b64url_encode(&serde_json::to_vec(claims)?);
        let signing_input = format!("{hdr_b64}.{payload_b64}");
        let sig_hex = self.signer.sign_raw_bytes(signing_input.as_bytes());
        let sig_bytes = hex::decode(&sig_hex)
            .map_err(|e| HiveError::Security(format!("failed to decode signature hex: {e}")))?;
        let sig_b64 = b64url_encode(&sig_bytes);
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    /// Authenticates either a scoped Enterprise API Key (`hive_ent_*`) or a signed `EdDSA` OIDC JWT.
    pub fn authenticate_enterprise_token(&self, raw_token: &str) -> HiveResult<EnterprisePrincipal> {
        let tok = raw_token.trim();
        if tok.is_empty() {
            return Err(HiveError::Security("empty bearer token".into()));
        }
        let now = now_unix_secs();

        // Path 1: Scoped Enterprise API key (`hive_ent_...`)
        if tok.starts_with("hive_ent_") {
            let hash = sha256_hex_str(tok);
            if self.enterprise.revoked_tokens.contains_key(&hash) {
                return Err(HiveError::Security("API key has been revoked".into()));
            }
            let key_id = self
                .enterprise
                .api_keys_by_hash
                .get(&hash)
                .ok_or_else(|| HiveError::Security("invalid enterprise API key".into()))?;
            let rec = self
                .enterprise
                .api_keys_by_id
                .get(key_id)
                .ok_or_else(|| HiveError::Security("invalid enterprise API key".into()))?;
            if !ct_eq(rec.key_hash_sha256.as_bytes(), hash.as_bytes()) {
                return Err(HiveError::Security("invalid enterprise API key".into()));
            }
            if rec.revoked_at.is_some() {
                return Err(HiveError::Security("API key has been revoked".into()));
            }
            if let Some(exp) = rec.expires_at {
                if now >= exp {
                    return Err(HiveError::Security("API key has expired".into()));
                }
            }
            self.ensure_tenant_active(&rec.tenant_id)?;
            return Ok(EnterprisePrincipal {
                subject: format!("apikey:{}", rec.label),
                key_id: Some(rec.key_id.clone()),
                tenant_id: rec.tenant_id.clone(),
                role: rec.role,
                auth_method: "api_key".into(),
                token_jti: None,
                expires_at: rec.expires_at,
            });
        }

        // Path 2: Signed EdDSA OIDC JWT (`header.payload.signature`)
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3 {
            let hdr_bytes = b64url_decode(parts[0])?;
            let hdr: serde_json::Value = serde_json::from_slice(&hdr_bytes)
                .map_err(|_| HiveError::Security("malformed JWT header".into()))?;
            if hdr.get("alg").and_then(|v| v.as_str()) != Some("EdDSA") {
                return Err(HiveError::Security(
                    "unsupported or forged JWT algorithm; only EdDSA is permitted".into(),
                ));
            }
            let sig_bytes = b64url_decode(parts[2])?;
            if sig_bytes.len() != 64 {
                return Err(HiveError::Security("invalid EdDSA JWT signature length".into()));
            }
            let sig_hex = hex::encode(&sig_bytes);
            let signing_input = format!("{}.{}", parts[0], parts[1]);
            // Fail closed: require explicit OIDC issuer public key (never fall back to multi-purpose node signer key) (H-04)
            let pubkey = self
                .enterprise
                .oidc_issuer_pubkey_hex
                .as_deref()
                .ok_or_else(|| {
                    HiveError::Security(
                        "OIDC issuer public key is not configured; JWT authentication is disabled"
                            .into(),
                    )
                })?;
            if !ProvenanceSigner::verify_raw_bytes(pubkey, signing_input.as_bytes(), &sig_hex) {
                return Err(HiveError::Security("invalid EdDSA JWT signature".into()));
            }
            let payload_bytes = b64url_decode(parts[1])?;
            let claims: OidcJwtClaims = serde_json::from_slice(&payload_bytes)
                .map_err(|_| HiveError::Security("malformed JWT claims".into()))?;
            if claims.sub.trim().is_empty() || claims.jti.trim().is_empty() {
                return Err(HiveError::Security("JWT missing sub or jti".into()));
            }
            if let Some(expected_iss) = self.enterprise.oidc_expected_iss.as_deref() {
                if claims.iss.as_deref().map(str::trim) != Some(expected_iss) {
                    return Err(HiveError::Security("JWT iss claim mismatch".into()));
                }
            }
            if let Some(expected_aud) = self.enterprise.oidc_expected_aud.as_deref() {
                let aud_ok = match &claims.aud {
                    Some(serde_json::Value::String(s)) => s.trim() == expected_aud,
                    Some(serde_json::Value::Array(arr)) => arr
                        .iter()
                        .any(|v| v.as_str().map(str::trim) == Some(expected_aud)),
                    _ => false,
                };
                if !aud_ok {
                    return Err(HiveError::Security("JWT aud claim mismatch".into()));
                }
            }
            if now >= claims.exp {
                return Err(HiveError::Security("JWT has expired".into()));
            }
            if let Some(nbf) = claims.nbf {
                if now < nbf {
                    return Err(HiveError::Security("JWT is not yet valid (nbf)".into()));
                }
            }
            if self.enterprise.revoked_tokens.contains_key(claims.jti.trim()) {
                return Err(HiveError::Security("JWT jti has been revoked".into()));
            }
            let role = EnterpriseRole::from_str_strict(&claims.role)?;
            let tid = self.ensure_tenant_active(&claims.tenant_id)?;
            let jti_clean = claims.jti.trim().to_string();
            return Ok(EnterprisePrincipal {
                subject: claims.sub,
                key_id: Some(jti_clean.clone()),
                tenant_id: tid,
                role,
                auth_method: "oidc_jwt".into(),
                token_jti: Some(jti_clean),
                expires_at: Some(claims.exp),
            });
        }

        Err(HiveError::Security("unrecognized bearer token format".into()))
    }

    /// Strict deny-by-default authorization check verifying BOTH role permission AND tenant boundary.
    pub fn authorize_principal(
        &self,
        principal: &EnterprisePrincipal,
        perm: EnterprisePermission,
        target_tenant: Option<&str>,
    ) -> HiveResult<String> {
        if !principal.role.allows(perm) {
            return Err(HiveError::Security(format!(
                "role '{}' denied permission '{}'",
                principal.role.as_str(),
                perm.as_str()
            )));
        }
        let resolved_tenant = match target_tenant {
            Some(req_t) => {
                let clean = validate_tenant_id(req_t)?;
                if !principal.role.is_cross_tenant() && clean != principal.tenant_id {
                    return Err(HiveError::Security(format!(
                        "cross-tenant access denied: principal tenant '{}' cannot access tenant '{}'",
                        principal.tenant_id, clean
                    )));
                }
                clean
            }
            None => principal.tenant_id.clone(),
        };
        Ok(resolved_tenant)
    }

    // =====================================================================
    // E3: Append-Only Tamper-Evident Hash-Chained Audit Log
    // =====================================================================

    #[allow(clippy::too_many_arguments)]
    pub fn record_enterprise_audit(
        &mut self,
        tenant_id: &str,
        actor: &str,
        role: &str,
        action: &str,
        resource: &str,
        outcome: &str,
        details: &serde_json::Value,
    ) -> HiveResult<EnterpriseAuditEntry> {
        let ts = now_unix_secs();
        let details_json = serde_json::to_string(details)?;
        let signer_ref = &self.signer;
        let entry = if let Some(store) = self.store.as_ref() {
            store.append_enterprise_audit_atomic(
                ts,
                tenant_id,
                actor,
                role,
                action,
                resource,
                outcome,
                &details_json,
                |seq, prev_hash| {
                    let h = compute_audit_entry_hash(
                        seq,
                        ts,
                        tenant_id,
                        actor,
                        role,
                        action,
                        resource,
                        outcome,
                        &details_json,
                        prev_hash,
                    );
                    let sig = signer_ref.sign_raw_bytes(h.as_bytes());
                    (h, sig)
                },
            )?
        } else {
            let (seq, prev_hash) = match self.enterprise.audit_chain_cache.last() {
                Some(last) => (last.seq + 1, last.entry_hash.clone()),
                None => (1, "0".repeat(64)),
            };
            let entry_hash = compute_audit_entry_hash(
                seq,
                ts,
                tenant_id,
                actor,
                role,
                action,
                resource,
                outcome,
                &details_json,
                &prev_hash,
            );
            let ed25519_sig = signer_ref.sign_raw_bytes(entry_hash.as_bytes());
            EnterpriseAuditEntry {
                seq,
                timestamp: ts,
                tenant_id: tenant_id.to_string(),
                actor: actor.to_string(),
                role: role.to_string(),
                action: action.to_string(),
                resource: resource.to_string(),
                outcome: outcome.to_string(),
                details_json,
                prev_hash,
                entry_hash,
                ed25519_sig,
            }
        };
        self.enterprise.audit_chain_cache.push(entry.clone());
        Ok(entry)
    }

    pub fn list_enterprise_audit(
        &self,
        actor: &EnterprisePrincipal,
        tenant_filter: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> HiveResult<Vec<EnterpriseAuditEntry>> {
        let eff_tenant = self.authorize_principal(actor, EnterprisePermission::AuditRead, tenant_filter)?;
        let all = if let Some(store) = self.store.as_ref() {
            store.load_all_enterprise_audit()?
        } else {
            self.enterprise.audit_chain_cache.clone()
        };
        let filtered: Vec<EnterpriseAuditEntry> = all
            .into_iter()
            .filter(|e| {
                if actor.role.is_cross_tenant() && tenant_filter.is_none() {
                    true
                } else {
                    e.tenant_id == eff_tenant
                }
            })
            .rev()
            .skip(offset)
            .take(limit.clamp(1, 500))
            .collect();
        Ok(filtered)
    }

    pub fn create_audit_checkpoint(
        &mut self,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<EnterpriseAuditCheckpoint> {
        self.authorize_principal(actor, EnterprisePermission::AuditVerify, None)?;
        if !actor.role.is_cross_tenant() {
            return Err(HiveError::Security(
                "creating global audit checkpoints requires fleet_admin role".into(),
            ));
        }
        let all = if let Some(store) = self.store.as_ref() {
            store.load_all_enterprise_audit()?
        } else {
            self.enterprise.audit_chain_cache.clone()
        };
        let last = all.last().ok_or_else(|| {
            HiveError::InvalidTransition("cannot create checkpoint on empty audit chain".into())
        })?;
        let checkpoint_id = format!("cp-{}", uuid::Uuid::new_v4());
        let created_at = now_unix_secs();
        let signing_bytes =
            compute_checkpoint_signing_bytes(&checkpoint_id, last.seq, &last.entry_hash, created_at);
        let sig = self.signer.sign_raw_bytes(&signing_bytes);
        let cp = EnterpriseAuditCheckpoint {
            checkpoint_id,
            seq: last.seq,
            tip_hash: last.entry_hash.clone(),
            created_at,
            signer_pubkey: self.signer.public_key_hex().to_string(),
            ed25519_sig: sig,
        };
        if let Some(store) = self.store.as_ref() {
            store.insert_audit_checkpoint(&cp)?;
        }
        self.enterprise.audit_checkpoints.push(cp.clone());
        Ok(cp)
    }

    /// Walks the ENTIRE persisted audit chain verifying monotonic `seq`, `prev_hash` linkage,
    /// recomputed SHA-256 `entry_hash`, Ed25519 signatures, and all signed checkpoints (detecting
    /// byte edits, row deletion, reordering, and tail truncation).
    pub fn verify_enterprise_audit_chain(&self) -> HiveResult<AuditChainVerificationReport> {
        let entries = if let Some(store) = self.store.as_ref() {
            store.load_all_enterprise_audit()?
        } else {
            self.enterprise.audit_chain_cache.clone()
        };
        let checkpoints = if let Some(store) = self.store.as_ref() {
            store.load_all_audit_checkpoints()?
        } else {
            self.enterprise.audit_checkpoints.clone()
        };
        let pubkey = self.signer.public_key_hex();
        let mut errors = Vec::new();
        let mut expected_prev = "0".repeat(64);
        let mut expected_seq = 1i64;
        for e in &entries {
            if e.seq != expected_seq {
                errors.push(format!(
                    "sequence discontinuity: expected seq {expected_seq}, found {} (possible deletion or reordering)",
                    e.seq
                ));
            }
            if e.prev_hash != expected_prev {
                errors.push(format!(
                    "hash chain broken at seq {}: prev_hash {} != expected {}",
                    e.seq, e.prev_hash, expected_prev
                ));
            }
            let recomputed = compute_audit_entry_hash(
                e.seq,
                e.timestamp,
                &e.tenant_id,
                &e.actor,
                &e.role,
                &e.action,
                &e.resource,
                &e.outcome,
                &e.details_json,
                &e.prev_hash,
            );
            if e.entry_hash != recomputed {
                errors.push(format!(
                    "entry_hash mismatch at seq {}: stored {} != recomputed {} (tampered content)",
                    e.seq, e.entry_hash, recomputed
                ));
            }
            if !ProvenanceSigner::verify_raw_bytes(
                pubkey,
                e.entry_hash.as_bytes(),
                &e.ed25519_sig,
            ) {
                errors.push(format!(
                    "invalid Ed25519 signature at seq {}",
                    e.seq
                ));
            }
            expected_prev = e.entry_hash.clone();
            expected_seq = e.seq + 1;
        }
        for cp in &checkpoints {
            let signing_bytes = compute_checkpoint_signing_bytes(
                &cp.checkpoint_id,
                cp.seq,
                &cp.tip_hash,
                cp.created_at,
            );
            // Anchor strictly to the node's trusted Ed25519 pubkey — NEVER trust untrusted DB signer_pubkey! (H6/H-02)
            if cp.signer_pubkey != pubkey {
                errors.push(format!(
                    "checkpoint '{}' signer_pubkey mismatch (stored {} != trusted node key {})",
                    cp.checkpoint_id, cp.signer_pubkey, pubkey
                ));
            }
            if !ProvenanceSigner::verify_raw_bytes(
                pubkey,
                &signing_bytes,
                &cp.ed25519_sig,
            ) {
                errors.push(format!(
                    "checkpoint '{}' has invalid Ed25519 signature",
                    cp.checkpoint_id
                ));
            }
            let matched = entries.iter().find(|e| e.seq == cp.seq);
            match matched {
                None => errors.push(format!(
                    "chain truncated before checkpoint '{}' (seq {} missing)",
                    cp.checkpoint_id, cp.seq
                )),
                Some(row) if row.entry_hash != cp.tip_hash => errors.push(format!(
                    "checkpoint '{}' tip_hash mismatch at seq {}",
                    cp.checkpoint_id, cp.seq
                )),
                _ => {}
            }
        }
        let latest_seq = entries.last().map(|e| e.seq).unwrap_or(0);
        let tip_hash = entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        Ok(AuditChainVerificationReport {
            verified: errors.is_empty(),
            entries_checked: entries.len(),
            checkpoints_checked: checkpoints.len(),
            latest_seq,
            tip_hash,
            signer_pubkey: pubkey.to_string(),
            errors,
        })
    }

    /// Tenant-aware audit chain verification wrapper (M-06): verifies the complete underlying
    /// cryptographic chain, then scopes returned operational metadata for non-cross-tenant roles.
    pub fn verify_enterprise_audit_chain_for_principal(
        &self,
        actor: &EnterprisePrincipal,
    ) -> HiveResult<AuditChainVerificationReport> {
        self.authorize_principal(actor, EnterprisePermission::AuditVerify, None)?;
        let full = self.verify_enterprise_audit_chain()?;
        if actor.role.is_cross_tenant() {
            return Ok(full);
        }
        let entries = if let Some(store) = self.store.as_ref() {
            store.load_all_enterprise_audit()?
        } else {
            self.enterprise.audit_chain_cache.clone()
        };
        let tenant_entries: Vec<&EnterpriseAuditEntry> = entries
            .iter()
            .filter(|e| e.tenant_id == actor.tenant_id)
            .collect();
        let tenant_latest_seq = tenant_entries.last().map(|e| e.seq).unwrap_or(0);
        let tenant_tip_hash = tenant_entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let sanitized_errors = if full.errors.is_empty() {
            Vec::new()
        } else {
            vec![format!(
                "audit chain integrity verification failed ({} violation(s) detected; contact fleet_admin)",
                full.errors.len()
            )]
        };
        Ok(AuditChainVerificationReport {
            verified: full.verified,
            entries_checked: tenant_entries.len(),
            checkpoints_checked: full.checkpoints_checked,
            latest_seq: tenant_latest_seq,
            tip_hash: tenant_tip_hash,
            signer_pubkey: full.signer_pubkey,
            errors: sanitized_errors,
        })
    }

    /// Probes SQLite `BEFORE UPDATE` and `BEFORE DELETE` immutability triggers on `enterprise_audit_chain`.
    pub fn probe_audit_chain_sql_immutability(&self) -> (bool, bool) {
        self.store
            .as_ref()
            .map(|s| s.probe_audit_chain_sql_immutability())
            .unwrap_or((false, false))
    }

    /// Probes SQLite `BEFORE UPDATE` and `BEFORE DELETE` immutability triggers on `enterprise_audit_checkpoints`.
    pub fn probe_audit_checkpoints_sql_immutability(&self) -> (bool, bool) {
        self.store
            .as_ref()
            .map(|s| s.probe_audit_checkpoints_sql_immutability())
            .unwrap_or((false, false))
    }
}
