use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::enterprise_types::DEFAULT_TENANT_ID;

pub use super::hooks_adapter::{
    canonical_service_slug, mcp_server_of, normalize_hook_payload, normalize_phrase,
    short_tool_name, slugify_id, HookPlatform, NormalizedHookEvent,
};

pub const ALLOWED_ASSET_KINDS: &[&str] = &[
    "hardware",
    "network",
    "service",
    "app",
    "account",
    "subscription",
    "domain",
    "tool",
    "skill",
];

pub const LEARNABLE_ASSET_KINDS: &[&str] = &[
    "account",
    "api_key",
    "subscription",
    "domain",
    "hardware",
    "network",
    "service",
    "app",
];

pub const ALLOWED_KEY_REF_SCHEMES: &[&str] =
    &["op://", "bw://", "vault://", "infisical://", "env://"];

pub const TARGET_FIELDS: &[&str] = &[
    "service", "vendor", "domain", "item", "provider", "gpu", "plan", "host", "site",
];

pub const URL_FIELDS: &[&str] = &[
    "url",
    "endpoint",
    "href",
    "uri",
    "link",
    "signup_url",
    "target_url",
];

pub const MIN_ALIAS_MATCH_LEN: usize = 3;
pub const PREFLIGHT_BLOCK_MAX_CHARS: usize = 4_800;

fn default_true() -> bool {
    true
}

fn default_route_budget() -> usize {
    14
}

fn default_tenant() -> String {
    DEFAULT_TENANT_ID.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PreflightAsset {
    pub id: String,
    #[serde(default = "default_tenant")]
    pub tenant_id: String,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub key_ref: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub covers: Vec<String>,
    #[serde(default)]
    pub substitute_for: Vec<String>,
    #[serde(default)]
    pub provenance_source: String,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

impl PreflightAsset {
    pub fn display_line(&self) -> String {
        let key_note = if self.key_ref.is_empty() {
            String::new()
        } else {
            format!(" Key: {}.", self.key_ref)
        };
        match self.kind.as_str() {
            "tool" => format!("[tool] {}: {}", self.id, self.desc),
            "skill" => format!("[skill] {}: {}", self.id, self.desc),
            _ => format!("[{}] {}: {}{}", self.kind, self.name, self.desc, key_note),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PreflightRuleCheck {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub when_args: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub block_if_args: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cost_usd: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PreflightRule {
    pub id: String,
    #[serde(default = "default_tenant")]
    pub tenant_id: String,
    pub text: String,
    #[serde(default)]
    pub applies_to: Vec<String>,
    #[serde(default)]
    pub check: PreflightRuleCheck,
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PreflightApprovalRecord {
    pub nonce: String,
    pub turn_sha256: String,
    pub action_kind: String,
    pub target_service: String,
    pub max_cost_usd: Option<f64>,
    #[serde(default)]
    pub consumed: bool,
    #[serde(default)]
    pub created_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PreflightSessionState {
    #[serde(default = "default_tenant")]
    pub tenant_id: String,
    pub session_id: String,
    #[serde(default)]
    pub turn_sha256: String,
    #[serde(default)]
    pub prompt_redacted: String,
    #[serde(default)]
    pub prior_calls: Vec<String>,
    #[serde(default)]
    pub approvals: Vec<PreflightApprovalRecord>,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightRouteRequest {
    #[serde(default = "default_tenant")]
    pub session_id: String,
    pub message: String,
    #[serde(default = "default_route_budget")]
    pub budget: usize,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreflightPick {
    pub id: String,
    pub kind: String,
    pub line: String,
    pub why: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreflightRuleSummary {
    pub id: String,
    pub text: String,
    pub applies_to: Vec<String>,
    pub fail_closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightRouteResponse {
    pub session_id: String,
    pub turn_sha256: String,
    pub engine: String,
    pub elapsed_ms: f64,
    pub picks: Vec<PreflightPick>,
    pub rules: Vec<PreflightRuleSummary>,
    pub block: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightCheckRequest {
    #[serde(default = "default_tenant")]
    pub session_id: String,
    pub tool_name: String,
    #[serde(default)]
    pub arguments: Value,
    #[serde(default)]
    pub user_message: Option<String>,
    #[serde(default)]
    pub prior_calls: Vec<String>,
    #[serde(default)]
    pub explicit_go_token: Option<String>,
    #[serde(default)]
    pub cost_cap_usd: Option<f64>,
    #[serde(default)]
    pub estimated_cost_usd: Option<f64>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreflightReuseAsset {
    pub id: String,
    pub name: String,
    pub desc: String,
    pub key_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreflightCheckResponse {
    pub allowed: bool,
    pub fail_closed: bool,
    pub rule_id: String,
    pub reuse_asset: Option<PreflightReuseAsset>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightRecordRequest {
    #[serde(default = "default_tenant")]
    pub session_id: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default)]
    pub arguments: Value,
    #[serde(default)]
    pub tool_response: Value,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub desc: Option<String>,
    #[serde(default)]
    pub key_ref: Option<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub covers: Vec<String>,
    #[serde(default)]
    pub substitute_for: Vec<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightRecordResponse {
    pub status: String,
    pub asset: Option<PreflightAsset>,
    pub inbox_item_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreflightInventoryQuery {
    pub kind: Option<String>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightInventoryResponse {
    pub tenant_id: String,
    pub assets: Vec<PreflightAsset>,
    pub rules: Vec<PreflightRule>,
    pub total_assets: usize,
    pub total_rules: usize,
    pub corrupt_rules: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreflightAssetInput {
    #[serde(default)]
    pub id: Option<String>,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub key_ref: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub covers: Vec<String>,
    #[serde(default)]
    pub substitute_for: Vec<String>,
    #[serde(default)]
    pub provenance_source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreflightRuleInput {
    pub id: String,
    pub text: String,
    #[serde(default)]
    pub applies_to: Vec<String>,
    #[serde(default)]
    pub check: PreflightRuleCheck,
    #[serde(default = "default_true")]
    pub fail_closed: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreflightInventoryPutRequest {
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default, alias = "yaml")]
    pub raw_yaml: Option<String>,
    #[serde(default)]
    pub assets: Vec<PreflightAssetInput>,
    #[serde(default)]
    pub rules: Vec<PreflightRuleInput>,
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightInventoryPutResponse {
    pub tenant_id: String,
    pub upserted_assets: usize,
    pub upserted_rules: usize,
    pub total_assets: usize,
    pub total_rules: usize,
    pub assets: Vec<PreflightAsset>,
    pub rules: Vec<PreflightRule>,
}
