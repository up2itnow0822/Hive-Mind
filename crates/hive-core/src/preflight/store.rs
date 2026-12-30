use rusqlite::{params, Connection, OptionalExtension};

use crate::types::{now_unix_secs, HiveError, HiveResult};

use super::approval::validate_rule_regexes;
use super::types::{
    canonical_service_slug, PreflightApprovalRecord, PreflightAsset, PreflightRule,
    PreflightRuleCheck, PreflightSessionState,
};
pub use super::yaml_parser::{
    materialize_asset, materialize_rule, parse_inventory_yaml_strict, validate_asset_fields,
    validate_rule_fields,
};

pub fn init_schema(conn: &Connection) -> HiveResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cortex_inventory_assets (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            id TEXT NOT NULL,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            service TEXT NOT NULL,
            desc TEXT NOT NULL,
            key_ref TEXT NOT NULL,
            aliases_json TEXT NOT NULL,
            covers_json TEXT NOT NULL,
            substitute_for_json TEXT NOT NULL,
            provenance_source TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (tenant_id, id)
        );
        CREATE INDEX IF NOT EXISTS idx_preflight_assets_tenant_kind
            ON cortex_inventory_assets(tenant_id, kind);

        CREATE TABLE IF NOT EXISTS cortex_preflight_rules (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            id TEXT NOT NULL,
            text TEXT NOT NULL,
            applies_to_json TEXT NOT NULL,
            check_json TEXT NOT NULL,
            fail_closed INTEGER NOT NULL DEFAULT 1,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (tenant_id, id)
        );
        CREATE INDEX IF NOT EXISTS idx_preflight_rules_tenant
            ON cortex_preflight_rules(tenant_id, enabled);

        CREATE TABLE IF NOT EXISTS cortex_preflight_sessions (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            session_id TEXT NOT NULL,
            turn_sha256 TEXT NOT NULL,
            prompt_redacted TEXT NOT NULL,
            prior_calls_json TEXT NOT NULL,
            approvals_json TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (tenant_id, session_id)
        );",
    )
    .map_err(|e| HiveError::Storage(format!("init preflight schema failed: {e}")))
}

pub fn init_preflight_schema(conn: &Connection) -> HiveResult<()> {
    init_schema(conn)
}

pub struct PreflightStore<'a> {
    conn: &'a Connection,
}

impl<'a> PreflightStore<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    pub fn init_schema(&self) -> HiveResult<()> {
        init_schema(self.conn)
    }

    pub fn list_assets(
        &self,
        tenant_scope: Option<&str>,
        kind: Option<&str>,
    ) -> HiveResult<Vec<PreflightAsset>> {
        let mut stmt = self.conn.prepare(
            "SELECT tenant_id, id, kind, name, service, desc, key_ref,
                    aliases_json, covers_json, substitute_for_json, provenance_source,
                    created_at, updated_at
             FROM cortex_inventory_assets
             WHERE (?1 IS NULL OR tenant_id = ?1) AND (?2 IS NULL OR kind = ?2)
             ORDER BY tenant_id, kind, id",
        )?;
        let rows = stmt.query_map(params![tenant_scope, kind], |r| {
            let aliases_s: String = r.get(7)?;
            let covers_s: String = r.get(8)?;
            let subs_s: String = r.get(9)?;
            Ok(PreflightAsset {
                tenant_id: r.get(0)?,
                id: r.get(1)?,
                kind: r.get(2)?,
                name: r.get(3)?,
                service: r.get(4)?,
                desc: r.get(5)?,
                key_ref: r.get(6)?,
                aliases: serde_json::from_str(&aliases_s).unwrap_or_default(),
                covers: serde_json::from_str(&covers_s).unwrap_or_default(),
                substitute_for: serde_json::from_str(&subs_s).unwrap_or_default(),
                provenance_source: r.get(10)?,
                created_at: r.get(11)?,
                updated_at: r.get(12)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_rules(
        &self,
        tenant_scope: Option<&str>,
    ) -> HiveResult<(Vec<PreflightRule>, Vec<String>)> {
        let mut stmt = self.conn.prepare(
            "SELECT tenant_id, id, text, applies_to_json, check_json,
                    fail_closed, enabled, created_at, updated_at
             FROM cortex_preflight_rules
             WHERE (?1 IS NULL OR tenant_id = ?1)
             ORDER BY tenant_id, id",
        )?;
        let mut valid = Vec::new();
        let mut corrupt = Vec::new();
        let mut rows = stmt.query(params![tenant_scope])?;
        while let Some(r) = rows.next()? {
            let tenant_id: String = r.get(0)?;
            let id: String = r.get(1)?;
            let text: String = r.get(2)?;
            let applies_s: String = r.get(3)?;
            let check_s: String = r.get(4)?;
            let fail_closed: i64 = r.get(5)?;
            let enabled: i64 = r.get(6)?;
            let created_at: i64 = r.get(7)?;
            let updated_at: i64 = r.get(8)?;

            let applies_to: Vec<String> = match serde_json::from_str(&applies_s) {
                Ok(v) => v,
                Err(e) => {
                    corrupt.push(format!("rule '{id}' corrupt applies_to_json: {e}"));
                    continue;
                }
            };
            let check: PreflightRuleCheck = match serde_json::from_str(&check_s) {
                Ok(v) => v,
                Err(e) => {
                    corrupt.push(format!("rule '{id}' corrupt check_json: {e}"));
                    continue;
                }
            };
            let rule = PreflightRule {
                id,
                tenant_id,
                text,
                applies_to,
                check,
                fail_closed: fail_closed != 0,
                enabled: enabled != 0,
                created_at,
                updated_at,
            };
            if let Err(e) = validate_rule_regexes(&rule) {
                corrupt.push(e);
                continue;
            }
            valid.push(rule);
        }
        Ok((valid, corrupt))
    }

    pub fn upsert_asset(&self, asset: &PreflightAsset) -> HiveResult<()> {
        validate_asset_fields(asset)?;
        self.conn.execute(
            "INSERT INTO cortex_inventory_assets (
                tenant_id, id, kind, name, service, desc, key_ref,
                aliases_json, covers_json, substitute_for_json, provenance_source,
                created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(tenant_id, id) DO UPDATE SET
                kind = excluded.kind, name = excluded.name, service = excluded.service,
                desc = excluded.desc, key_ref = excluded.key_ref,
                aliases_json = excluded.aliases_json, covers_json = excluded.covers_json,
                substitute_for_json = excluded.substitute_for_json,
                provenance_source = excluded.provenance_source, updated_at = excluded.updated_at",
            params![
                asset.tenant_id,
                asset.id,
                asset.kind,
                asset.name,
                asset.service,
                asset.desc,
                asset.key_ref,
                serde_json::to_string(&asset.aliases)?,
                serde_json::to_string(&asset.covers)?,
                serde_json::to_string(&asset.substitute_for)?,
                asset.provenance_source,
                asset.created_at,
                asset.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn upsert_rule(&self, rule: &PreflightRule) -> HiveResult<()> {
        validate_rule_fields(rule)?;
        self.conn.execute(
            "INSERT INTO cortex_preflight_rules (
                tenant_id, id, text, applies_to_json, check_json,
                fail_closed, enabled, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(tenant_id, id) DO UPDATE SET
                text = excluded.text, applies_to_json = excluded.applies_to_json,
                check_json = excluded.check_json, fail_closed = excluded.fail_closed,
                enabled = excluded.enabled, updated_at = excluded.updated_at",
            params![
                rule.tenant_id,
                rule.id,
                rule.text,
                serde_json::to_string(&rule.applies_to)?,
                serde_json::to_string(&rule.check)?,
                if rule.fail_closed { 1 } else { 0 },
                if rule.enabled { 1 } else { 0 },
                rule.created_at,
                rule.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn apply_inventory_batch_atomic(
        &self,
        tenant_id: &str,
        assets: &[PreflightAsset],
        rules: &[PreflightRule],
        replace: bool,
    ) -> HiveResult<()> {
        for a in assets {
            validate_asset_fields(a)?;
        }
        for r in rules {
            validate_rule_fields(r)?;
        }
        self.conn.execute_batch("SAVEPOINT preflight_inv_batch")?;
        let res = (|| -> HiveResult<()> {
            if replace {
                self.conn.execute(
                    "DELETE FROM cortex_inventory_assets WHERE tenant_id = ?1",
                    params![tenant_id],
                )?;
                self.conn.execute(
                    "DELETE FROM cortex_preflight_rules WHERE tenant_id = ?1",
                    params![tenant_id],
                )?;
            }
            for a in assets {
                self.upsert_asset(a)?;
            }
            for r in rules {
                self.upsert_rule(r)?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.conn
                    .execute_batch("RELEASE SAVEPOINT preflight_inv_batch")?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch(
                    "ROLLBACK TO SAVEPOINT preflight_inv_batch; RELEASE SAVEPOINT preflight_inv_batch",
                );
                Err(e)
            }
        }
    }

    pub fn load_session(
        &self,
        tenant_id: &str,
        session_id: &str,
    ) -> HiveResult<Option<PreflightSessionState>> {
        self.conn
            .query_row(
                "SELECT tenant_id, session_id, turn_sha256, prompt_redacted,
                        prior_calls_json, approvals_json, updated_at
                 FROM cortex_preflight_sessions WHERE tenant_id = ?1 AND session_id = ?2",
                params![tenant_id, session_id],
                |r| {
                    let calls_s: String = r.get(4)?;
                    let appr_s: String = r.get(5)?;
                    Ok(PreflightSessionState {
                        tenant_id: r.get(0)?,
                        session_id: r.get(1)?,
                        turn_sha256: r.get(2)?,
                        prompt_redacted: r.get(3)?,
                        prior_calls: serde_json::from_str(&calls_s).unwrap_or_default(),
                        approvals: serde_json::from_str(&appr_s).unwrap_or_default(),
                        updated_at: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))
    }

    pub fn upsert_session(&self, state: &PreflightSessionState) -> HiveResult<()> {
        self.conn.execute(
            "INSERT INTO cortex_preflight_sessions (
                tenant_id, session_id, turn_sha256, prompt_redacted,
                prior_calls_json, approvals_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(tenant_id, session_id) DO UPDATE SET
                turn_sha256 = excluded.turn_sha256,
                prompt_redacted = excluded.prompt_redacted,
                prior_calls_json = excluded.prior_calls_json,
                approvals_json = excluded.approvals_json,
                updated_at = excluded.updated_at",
            params![
                state.tenant_id,
                state.session_id,
                state.turn_sha256,
                state.prompt_redacted,
                serde_json::to_string(&state.prior_calls)?,
                serde_json::to_string(&state.approvals)?,
                state.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn record_session_call(
        &self,
        tenant_id: &str,
        session_id: &str,
        tool_id: &str,
    ) -> HiveResult<PreflightSessionState> {
        let mut st = self
            .load_session(tenant_id, session_id)?
            .unwrap_or_else(|| PreflightSessionState {
                tenant_id: tenant_id.to_string(),
                session_id: session_id.to_string(),
                ..Default::default()
            });
        if !tool_id.is_empty() {
            st.prior_calls.push(tool_id.to_string());
            if st.prior_calls.len() > 200 {
                st.prior_calls.drain(..st.prior_calls.len() - 200);
            }
        }
        st.updated_at = now_unix_secs();
        self.upsert_session(&st)?;
        Ok(st)
    }

    pub fn register_approval_nonce(
        &self,
        tenant_id: &str,
        session_id: &str,
        rec: PreflightApprovalRecord,
    ) -> HiveResult<()> {
        let mut st = self
            .load_session(tenant_id, session_id)?
            .unwrap_or_else(|| PreflightSessionState {
                tenant_id: tenant_id.to_string(),
                session_id: session_id.to_string(),
                ..Default::default()
            });
        st.approvals.push(rec);
        if st.approvals.len() > 64 {
            st.approvals.drain(..st.approvals.len() - 64);
        }
        st.updated_at = now_unix_secs();
        self.upsert_session(&st)
    }

    pub fn find_existing_asset(
        &self,
        tenant_id: &str,
        kind: &str,
        service_or_name: &str,
    ) -> HiveResult<Option<PreflightAsset>> {
        let target_slug = canonical_service_slug(service_or_name);
        if target_slug.is_empty() {
            return Ok(None);
        }
        let all = self.list_assets(Some(tenant_id), Some(kind))?;
        Ok(all.into_iter().find(|a| {
            let candidate = if a.service.is_empty() {
                &a.name
            } else {
                &a.service
            };
            canonical_service_slug(candidate) == target_slug
        }))
    }
}
