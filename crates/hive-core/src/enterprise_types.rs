use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::types::{FederationMode, HiveError, HiveResult, PrivacyTier};

pub const DEFAULT_TENANT_ID: &str = "default";
pub const MIN_K_ANONYMITY: usize = 5;

pub fn default_tenant_id() -> String {
    DEFAULT_TENANT_ID.to_string()
}

/// Validates and trims a tenant/workspace identifier (`1..=64` ASCII `[a-zA-Z0-9._-]`).
pub fn validate_tenant_id(raw: &str) -> HiveResult<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 64 {
        return Err(HiveError::InvalidTransition(
            "tenant_id must be 1..=64 characters".into(),
        ));
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(HiveError::InvalidTransition(format!(
            "tenant_id '{t}' contains disallowed characters; expected [a-zA-Z0-9._-]"
        )));
    }
    if t == "." || t == ".." {
        return Err(HiveError::InvalidTransition(
            "tenant_id cannot be '.' or '..'".into(),
        ));
    }
    Ok(t.to_string())
}

// =========================================================================
// E1: Enterprise Identity & Deny-by-Default RBAC
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnterpriseRole {
    Viewer,
    Auditor,
    Operator,
    TenantAdmin,
    FleetAdmin,
}

impl EnterpriseRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Auditor => "auditor",
            Self::Operator => "operator",
            Self::TenantAdmin => "tenant_admin",
            Self::FleetAdmin => "fleet_admin",
        }
    }

    pub fn from_str_strict(s: &str) -> HiveResult<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "viewer" => Ok(Self::Viewer),
            "auditor" => Ok(Self::Auditor),
            "operator" => Ok(Self::Operator),
            "tenant_admin" => Ok(Self::TenantAdmin),
            "fleet_admin" => Ok(Self::FleetAdmin),
            other => Err(HiveError::Security(format!(
                "unknown enterprise role '{other}'"
            ))),
        }
    }

    /// Strict deny-by-default capability check for each role.
    pub fn allows(self, perm: EnterprisePermission) -> bool {
        use EnterprisePermission::*;
        match self {
            Self::Viewer => matches!(
                perm,
                StatusRead
                    | EngramRead
                    | RecallRead
                    | ContradictionRead
                    | ProvenanceRead
                    | RoiRead
            ),
            Self::Auditor => matches!(
                perm,
                StatusRead
                    | AuditRead
                    | AuditVerify
                    | MetricsRead
                    | AnalyticsRead
                    | FleetRead
                    | EgressRead
            ),
            Self::Operator => matches!(
                perm,
                StatusRead
                    | EngramRead
                    | EngramWrite
                    | EngramDelete
                    | RecallRead
                    | ContradictionRead
                    | ContradictionWrite
                    | ProvenanceRead
                    | ProvenanceRevoke
                    | RoiRead
                    | RoiWrite
                    | MigrateExecute
                    | SleepRun
                    | MetricsRead
            ),
            Self::TenantAdmin => matches!(
                perm,
                StatusRead
                    | EngramRead
                    | EngramWrite
                    | EngramDelete
                    | RecallRead
                    | ContradictionRead
                    | ContradictionWrite
                    | ProvenanceRead
                    | ProvenanceRevoke
                    | RoiRead
                    | RoiWrite
                    | MigrateExecute
                    | SleepRun
                    | AuditRead
                    | AuditVerify
                    | MetricsRead
                    | AnalyticsRead
                    | EgressRead
                    | KeyManage
                    | MarketplaceRead
            ),
            Self::FleetAdmin => true,
        }
    }

    pub fn is_cross_tenant(self) -> bool {
        matches!(self, Self::FleetAdmin)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnterprisePermission {
    StatusRead,
    EngramRead,
    EngramWrite,
    EngramDelete,
    RecallRead,
    ContradictionRead,
    ContradictionWrite,
    ProvenanceRead,
    ProvenanceRevoke,
    RoiRead,
    RoiWrite,
    MigrateExecute,
    SleepRun,
    AuditRead,
    AuditVerify,
    MetricsRead,
    AnalyticsRead,
    EgressRead,
    KeyManage,
    TenantManage,
    BackupManage,
    FederationManage,
    FleetRead,
    FleetWrite,
    MarketplaceRead,
    MarketplaceManage,
}

impl EnterprisePermission {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StatusRead => "status:read",
            Self::EngramRead => "engram:read",
            Self::EngramWrite => "engram:write",
            Self::EngramDelete => "engram:delete",
            Self::RecallRead => "recall:read",
            Self::ContradictionRead => "contradiction:read",
            Self::ContradictionWrite => "contradiction:write",
            Self::ProvenanceRead => "provenance:read",
            Self::ProvenanceRevoke => "provenance:revoke",
            Self::RoiRead => "roi:read",
            Self::RoiWrite => "roi:write",
            Self::MigrateExecute => "migrate:execute",
            Self::SleepRun => "sleep:run",
            Self::AuditRead => "audit:read",
            Self::AuditVerify => "audit:verify",
            Self::MetricsRead => "metrics:read",
            Self::AnalyticsRead => "analytics:read",
            Self::EgressRead => "egress:read",
            Self::KeyManage => "key:manage",
            Self::TenantManage => "tenant:manage",
            Self::BackupManage => "backup:manage",
            Self::FederationManage => "federation:manage",
            Self::FleetRead => "fleet:read",
            Self::FleetWrite => "fleet:write",
            Self::MarketplaceRead => "marketplace:read",
            Self::MarketplaceManage => "marketplace:manage",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterprisePrincipal {
    pub subject: String,
    pub key_id: Option<String>,
    pub tenant_id: String,
    pub role: EnterpriseRole,
    pub auth_method: String,
    /// OIDC JWT `jti` claim when authenticated via EdDSA JWT (for live WebSocket revocation checks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_jti: Option<String>,
    /// Credential expiration timestamp (unix seconds) when bounded (API key TTL or JWT `exp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

impl EnterprisePrincipal {
    pub fn local_unauthenticated() -> Self {
        Self {
            subject: "local-operator".into(),
            key_id: None,
            tenant_id: DEFAULT_TENANT_ID.into(),
            role: EnterpriseRole::FleetAdmin,
            auth_method: "local_unauth".into(),
            token_jti: None,
            expires_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantRecord {
    pub tenant_id: String,
    pub display_name: String,
    pub created_at: i64,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterpriseApiKeyRecord {
    pub key_id: String,
    pub key_prefix: String,
    #[serde(skip_serializing)]
    pub key_hash_sha256: String,
    pub tenant_id: String,
    pub role: EnterpriseRole,
    pub label: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub revoked_reason: Option<String>,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedApiKeyResponse {
    pub record: EnterpriseApiKeyRecord,
    /// Returned ONCE at creation time; only its SHA-256 hash is persisted.
    pub plaintext_api_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedTokenRecord {
    pub token_id: String,
    pub revoked_at: i64,
    pub reason: String,
}

// =========================================================================
// E3: Append-Only Tamper-Evident Hash-Chained Audit Log
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterpriseAuditEntry {
    pub seq: i64,
    pub timestamp: i64,
    pub tenant_id: String,
    pub actor: String,
    pub role: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub details_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub ed25519_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterpriseAuditCheckpoint {
    pub checkpoint_id: String,
    pub seq: i64,
    pub tip_hash: String,
    pub created_at: i64,
    pub signer_pubkey: String,
    pub ed25519_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditChainVerificationReport {
    pub verified: bool,
    pub entries_checked: usize,
    pub checkpoints_checked: usize,
    pub latest_seq: i64,
    pub tip_hash: String,
    pub signer_pubkey: String,
    pub errors: Vec<String>,
}

// =========================================================================
// P2.1: Managed Fleet Administration
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetNodeStatus {
    Online,
    Drifted,
    Offline,
    Revoked,
}

impl FleetNodeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Drifted => "drifted",
            Self::Offline => "offline",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetNodeRecord {
    pub node_id: String,
    pub tenant_id: String,
    pub pubkey_hex: String,
    pub enrolled_at: i64,
    pub last_heartbeat_at: i64,
    pub applied_policy_version: Option<String>,
    pub applied_policy_sha256: Option<String>,
    pub target_policy_version: Option<String>,
    pub engram_count: u64,
    pub status: FleetNodeStatus,
    pub revoked_at: Option<i64>,
    pub revoked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetEnrollRequest {
    pub node_id: String,
    #[serde(default = "default_tenant_id")]
    pub tenant_id: String,
    pub pubkey_hex: String,
    pub enrolled_at: i64,
    /// Hex Ed25519 signature over canonical JSON array `["hive-fleet-enroll-v2", node_id, tenant_id, pubkey_hex, enrolled_at]`.
    pub enrollment_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetHeartbeatRequest {
    pub node_id: String,
    pub applied_policy_version: Option<String>,
    pub applied_policy_sha256: Option<String>,
    pub engram_count: u64,
    #[serde(default)]
    pub timestamp: Option<i64>,
    /// Optional (required on authenticated HTTP heartbeat) hex Ed25519 signature by the enrolled node's pinned pubkey
    /// over canonical JSON array `["hive-fleet-heartbeat-v2", node_id, applied_policy_version, applied_policy_sha256, engram_count, timestamp]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_sig_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetPolicyBundle {
    pub version: String,
    pub federation_mode: FederationMode,
    pub privacy_ceiling: PrivacyTier,
    pub require_peer_auth: bool,
    pub max_ttl_days: u32,
    pub created_at: i64,
    pub created_by: String,
    pub policy_sha256: String,
    pub signer_pubkey: String,
    pub ed25519_sig: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetRolloutStage {
    Canary,
    Wave,
    Full,
    RolledBack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetRolloutPlan {
    pub rollout_id: String,
    pub target_policy_version: String,
    pub previous_policy_version: Option<String>,
    pub stage: FleetRolloutStage,
    pub target_node_ids: Vec<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetDriftReport {
    pub total_enrolled: usize,
    pub compliant_nodes: usize,
    pub drifted_nodes: usize,
    pub offline_nodes: usize,
    pub revoked_nodes: usize,
    pub active_policy_version: Option<String>,
    pub drifted_node_ids: Vec<String>,
    pub offline_node_ids: Vec<String>,
}

// =========================================================================
// P2.2: Privacy-Preserving Organizational Learning Analytics (k >= 5)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningCohortMetric {
    pub cohort_tag: String,
    pub distinct_contributors: usize,
    pub active_memories: usize,
    pub reuse_rate: f64,
    pub mean_q_value: f64,
    pub q_value_lift: f64,
    pub tier_maturation_rate: f64,
    pub contradiction_resolution_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningAnalyticsReport {
    pub tenant_scope: String,
    pub k_anonymity_threshold: usize,
    pub published_cohorts: Vec<LearningCohortMetric>,
    pub suppressed_small_cohorts: usize,
    pub excluded_revoked_or_deleted: usize,
    pub generated_at: i64,
}

// =========================================================================
// P2.3: Signed Commercial Integration Marketplace
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceIntegrationManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub min_hive_version: String,
    pub max_hive_version: String,
    pub required_scopes: Vec<String>,
    pub least_privilege_only: bool,
    pub description: String,
    pub manifest_sha256: String,
    pub signer_pubkey: String,
    pub ed25519_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledIntegrationRecord {
    pub id: String,
    pub version: String,
    pub granted_scopes: Vec<String>,
    pub installed_at: i64,
    pub installed_by: String,
    pub manifest_sha256: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceRevocationRecord {
    pub id: String,
    pub revoked_at: i64,
    pub reason: String,
    pub actor: String,
    pub ed25519_sig: String,
}

/// Container holding in-memory synchronized enterprise state on `HiveNode`.
#[derive(Debug, Clone, Default)]
pub struct EnterpriseState {
    pub tenants: HashMap<String, TenantRecord>,
    pub api_keys_by_id: HashMap<String, EnterpriseApiKeyRecord>,
    pub api_keys_by_hash: HashMap<String, String>,
    pub revoked_tokens: HashMap<String, RevokedTokenRecord>,
    pub oidc_issuer_pubkey_hex: Option<String>,
    pub oidc_expected_iss: Option<String>,
    pub oidc_expected_aud: Option<String>,
    pub marketplace_publisher_pubkey_hex: Option<String>,
    pub audit_chain_cache: Vec<EnterpriseAuditEntry>,
    pub audit_checkpoints: Vec<EnterpriseAuditCheckpoint>,
    pub fleet_nodes: HashMap<String, FleetNodeRecord>,
    pub fleet_policies: HashMap<String, FleetPolicyBundle>,
    pub fleet_rollouts: HashMap<String, FleetRolloutPlan>,
    pub active_fleet_policy_version: Option<String>,
    pub marketplace_installs: HashMap<String, InstalledIntegrationRecord>,
    pub marketplace_revocations: HashMap<String, MarketplaceRevocationRecord>,
    pub revoked_sources_by_tenant: HashMap<String, HashSet<String>>,
    pub total_recall_requests: u64,
    pub recent_recall_latencies_ms: Vec<f64>,
    pub tenant_recall_requests: HashMap<String, u64>,
    pub tenant_recall_latencies_ms: HashMap<String, Vec<f64>>,
}
