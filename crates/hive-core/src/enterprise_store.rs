use rusqlite::{params, OptionalExtension};

use crate::enterprise_types::{
    EnterpriseApiKeyRecord, EnterpriseAuditCheckpoint, EnterpriseAuditEntry, EnterpriseRole,
    FleetNodeRecord, FleetNodeStatus, FleetPolicyBundle, FleetRolloutPlan,
    InstalledIntegrationRecord, MarketplaceRevocationRecord, RevokedTokenRecord, TenantRecord,
    DEFAULT_TENANT_ID,
};
use crate::store::HiveStore;
use crate::types::{now_unix_secs, HiveError, HiveResult};

impl HiveStore {
    /// Idempotent atomic `enterprise_v2_0` (v2) SQLite migration adding multi-tenant partitioning,
    /// composite-PK tenant-safe `revoked_sources`/`usage_telemetry`, hashed RBAC API keys, instant
    /// token revocation, append-only hash-chained audit logs & checkpoints (enforced by SQLite
    /// `BEFORE UPDATE` / `BEFORE DELETE` triggers on both tables), durable `enterprise_kv` state,
    /// fleet administration, and signed marketplace persistence.
    pub(crate) fn init_enterprise_schema(&self) -> HiveResult<()> {
        let mut conn = self.lock_conn()?;
        let now = now_unix_secs();
        let tx = conn.transaction()?;

        // 1. Add tenant_id column idempotently to core & commercial tables (fail-closed PRAGMA)
        for (tbl, idx_sql) in [
            (
                "engrams",
                "CREATE INDEX IF NOT EXISTS idx_engrams_tenant_id ON engrams(tenant_id)",
            ),
            (
                "contradiction_resolutions",
                "CREATE INDEX IF NOT EXISTS idx_contradictions_tenant ON contradiction_resolutions(tenant_id)",
            ),
            (
                "revoked_sources",
                "CREATE INDEX IF NOT EXISTS idx_revoked_sources_tenant ON revoked_sources(tenant_id)",
            ),
            (
                "usage_telemetry",
                "CREATE INDEX IF NOT EXISTS idx_usage_telemetry_tenant ON usage_telemetry(tenant_id)",
            ),
            (
                "migration_jobs",
                "CREATE INDEX IF NOT EXISTS idx_migration_jobs_tenant ON migration_jobs(tenant_id)",
            ),
        ] {
            let has_col: bool = {
                let mut stmt = tx.prepare(&format!("PRAGMA table_info({tbl})"))?;
                let cols: Vec<String> = stmt
                    .query_map([], |r| r.get::<_, String>(1))?
                    .collect::<Result<Vec<_>, _>>()?;
                cols.iter().any(|c| c == "tenant_id")
            };
            if !has_col {
                tx.execute(
                    &format!(
                        "ALTER TABLE {tbl} ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '{DEFAULT_TENANT_ID}'"
                    ),
                    [],
                )?;
            }
            tx.execute(idx_sql, [])?;
        }

        // 1b. Migrate `revoked_sources` to collision-free composite PK (tenant_id, source_id) (H3/H-05)
        let rev_pk_count: usize = {
            let mut stmt = tx.prepare("PRAGMA table_info(revoked_sources)")?;
            let pks: Vec<i64> = stmt
                .query_map([], |r| r.get::<_, i64>(5))?
                .collect::<Result<Vec<_>, _>>()?;
            pks.into_iter().filter(|&pk| pk > 0).count()
        };
        if rev_pk_count < 2 {
            tx.execute_batch(
                "
                CREATE TABLE revoked_sources_v201 (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    source_id TEXT NOT NULL,
                    revoked_at INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, source_id)
                );
                ",
            )?;
            let legacy_rows: Vec<(String, i64, String, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT source_id, revoked_at, payload_json, tenant_id FROM revoked_sources",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            for (raw_key, revoked_at, payload_json, col_tid) in legacy_rows {
                let (tid, clean_source_id) =
                    if let Ok(rec) = serde_json::from_str::<crate::types::SourceRevocationRecord>(&payload_json) {
                        (rec.tenant_id, rec.source_id)
                    } else {
                        let prefix = format!("tenant:{col_tid}::");
                        let sid = raw_key.strip_prefix(&prefix).unwrap_or(&raw_key).to_string();
                        (col_tid, sid)
                    };
                tx.execute(
                    "INSERT INTO revoked_sources_v201 (tenant_id, source_id, revoked_at, payload_json)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(tenant_id, source_id) DO UPDATE SET
                       revoked_at = excluded.revoked_at,
                       payload_json = excluded.payload_json",
                    params![tid, clean_source_id, revoked_at, payload_json],
                )?;
            }
            tx.execute_batch(
                "
                DROP TABLE revoked_sources;
                ALTER TABLE revoked_sources_v201 RENAME TO revoked_sources;
                CREATE INDEX IF NOT EXISTS idx_revoked_sources_tenant ON revoked_sources(tenant_id);
                ",
            )?;
        }

        // 1c. Migrate `usage_telemetry` to collision-free composite PK (tenant_id, task_id, arm) (H3/H-05)
        let tel_pk_count: usize = {
            let mut stmt = tx.prepare("PRAGMA table_info(usage_telemetry)")?;
            let pks: Vec<i64> = stmt
                .query_map([], |r| r.get::<_, i64>(5))?
                .collect::<Result<Vec<_>, _>>()?;
            pks.into_iter().filter(|&pk| pk > 0).count()
        };
        if tel_pk_count < 3 {
            tx.execute_batch(
                "
                CREATE TABLE usage_telemetry_v201 (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    task_id TEXT NOT NULL,
                    arm TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, task_id, arm)
                );
                ",
            )?;
            let legacy_rows: Vec<(String, String, i64, String, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT task_id, arm, timestamp, payload_json, tenant_id FROM usage_telemetry",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            for (raw_task, arm, ts, payload_json, col_tid) in legacy_rows {
                let (tid, clean_task_id) =
                    if let Ok(rec) = serde_json::from_str::<crate::types::UsageTelemetryRecord>(&payload_json) {
                        (rec.tenant_id, rec.task_id)
                    } else {
                        let prefix = format!("tenant:{col_tid}::");
                        let tid_clean = raw_task.strip_prefix(&prefix).unwrap_or(&raw_task).to_string();
                        (col_tid, tid_clean)
                    };
                tx.execute(
                    "INSERT INTO usage_telemetry_v201 (tenant_id, task_id, arm, timestamp, payload_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(tenant_id, task_id, arm) DO UPDATE SET
                       timestamp = excluded.timestamp,
                       payload_json = excluded.payload_json",
                    params![tid, clean_task_id, arm, ts, payload_json],
                )?;
            }
            tx.execute_batch(
                "
                DROP TABLE usage_telemetry;
                ALTER TABLE usage_telemetry_v201 RENAME TO usage_telemetry;
                CREATE INDEX IF NOT EXISTS idx_usage_telemetry_tenant ON usage_telemetry(tenant_id);
                ",
            )?;
        }

        // 1d. Upgrade `migration_jobs` PK from (job_id) -> composite (tenant_id, job_id) (N4/NEW-L1)
        // so separate tenants can never collide or infer each other's job IDs at any resume_offset.
        let mig_pk_cols: Vec<String> = {
            let mut stmt = tx.prepare("PRAGMA table_info(migration_jobs)")?;
            let mut pk_pairs: Vec<(i64, String)> = stmt
                .query_map([], |r| Ok((r.get::<_, i64>(5)?, r.get::<_, String>(1)?)))?
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|(pk, _)| *pk > 0)
                .collect();
            pk_pairs.sort_by_key(|(pk, _)| *pk);
            pk_pairs.into_iter().map(|(_, name)| name).collect()
        };
        if mig_pk_cols != vec!["tenant_id".to_string(), "job_id".to_string()] {
            tx.execute_batch(
                "
                CREATE TABLE migration_jobs_v202 (
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    job_id TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, job_id)
                );
                ",
            )?;
            let legacy_migs: Vec<(String, i64, String, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT job_id, updated_at, payload_json, tenant_id FROM migration_jobs",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            for (jid, updated_at, payload_json, col_tid) in legacy_migs {
                let tid = serde_json::from_str::<crate::types::MigrationJobRecord>(&payload_json)
                    .map(|j| j.tenant_id)
                    .unwrap_or(col_tid);
                tx.execute(
                    "INSERT INTO migration_jobs_v202 (tenant_id, job_id, updated_at, payload_json)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(tenant_id, job_id) DO UPDATE SET
                       updated_at = excluded.updated_at,
                       payload_json = excluded.payload_json",
                    params![tid, jid, updated_at, payload_json],
                )?;
            }
            tx.execute_batch(
                "
                DROP TABLE migration_jobs;
                ALTER TABLE migration_jobs_v202 RENAME TO migration_jobs;
                CREATE INDEX IF NOT EXISTS idx_migration_jobs_ts ON migration_jobs(updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_migration_jobs_tenant ON migration_jobs(tenant_id);
                ",
            )?;
        }

        // 2. Enterprise control-plane tables + append-only triggers (on BOTH audit chain AND checkpoints!)
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS enterprise_kv (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS enterprise_tenants (
                tenant_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS enterprise_api_keys (
                key_id TEXT PRIMARY KEY,
                key_prefix TEXT NOT NULL,
                key_hash_sha256 TEXT NOT NULL UNIQUE,
                tenant_id TEXT NOT NULL,
                role TEXT NOT NULL,
                label TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER,
                revoked_at INTEGER,
                revoked_reason TEXT,
                created_by TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ent_keys_tenant ON enterprise_api_keys(tenant_id);

            CREATE TABLE IF NOT EXISTS enterprise_revoked_tokens (
                token_id TEXT PRIMARY KEY,
                revoked_at INTEGER NOT NULL,
                reason TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS enterprise_audit_chain (
                seq INTEGER PRIMARY KEY,
                timestamp INTEGER NOT NULL,
                tenant_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                outcome TEXT NOT NULL,
                details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                ed25519_sig TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ent_audit_tenant ON enterprise_audit_chain(tenant_id, seq);

            CREATE TRIGGER IF NOT EXISTS trg_enterprise_audit_no_update
            BEFORE UPDATE ON enterprise_audit_chain
            BEGIN
                SELECT RAISE(ABORT, 'enterprise_audit_chain is strictly append-only (UPDATE forbidden)');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_enterprise_audit_no_delete
            BEFORE DELETE ON enterprise_audit_chain
            BEGIN
                SELECT RAISE(ABORT, 'enterprise_audit_chain is strictly append-only (DELETE forbidden)');
            END;

            CREATE TABLE IF NOT EXISTS enterprise_audit_checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                seq INTEGER NOT NULL,
                tip_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                signer_pubkey TEXT NOT NULL,
                ed25519_sig TEXT NOT NULL
            );

            CREATE TRIGGER IF NOT EXISTS trg_enterprise_audit_cp_no_update
            BEFORE UPDATE ON enterprise_audit_checkpoints
            BEGIN
                SELECT RAISE(ABORT, 'enterprise_audit_checkpoints is strictly append-only (UPDATE forbidden)');
            END;

            CREATE TRIGGER IF NOT EXISTS trg_enterprise_audit_cp_no_delete
            BEFORE DELETE ON enterprise_audit_checkpoints
            BEGIN
                SELECT RAISE(ABORT, 'enterprise_audit_checkpoints is strictly append-only (DELETE forbidden)');
            END;

            CREATE TABLE IF NOT EXISTS fleet_nodes (
                node_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_fleet_nodes_tenant ON fleet_nodes(tenant_id);

            CREATE TABLE IF NOT EXISTS fleet_policies (
                version TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fleet_rollouts (
                rollout_id TEXT PRIMARY KEY,
                updated_at INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS marketplace_installations (
                id TEXT PRIMARY KEY,
                installed_at INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS marketplace_revocations (
                id TEXT PRIMARY KEY,
                revoked_at INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );
            ",
        )?;

        // Seed default tenant idempotently inside the same atomic transaction
        tx.execute(
            "INSERT OR IGNORE INTO enterprise_tenants (tenant_id, display_name, created_at, active)
             VALUES (?1, 'Default Workspace', ?2, 1)",
            params![DEFAULT_TENANT_ID, now],
        )?;

        tx.execute(
            "INSERT INTO schema_migrations (name, version) VALUES ('enterprise_v2_0', 2)
             ON CONFLICT(name) DO UPDATE SET version = excluded.version",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_tenant(&self, t: &TenantRecord) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO enterprise_tenants (tenant_id, display_name, created_at, active)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(tenant_id) DO UPDATE SET
               display_name = excluded.display_name,
               active = excluded.active",
            params![t.tenant_id, t.display_name, t.created_at, i32::from(t.active)],
        )?;
        Ok(())
    }

    pub fn load_all_tenants(&self) -> HiveResult<Vec<TenantRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT tenant_id, display_name, created_at, active FROM enterprise_tenants ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(TenantRecord {
                tenant_id: r.get(0)?,
                display_name: r.get(1)?,
                created_at: r.get(2)?,
                active: r.get::<_, i32>(3)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_enterprise_api_key(&self, rec: &EnterpriseApiKeyRecord) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO enterprise_api_keys (
                key_id, key_prefix, key_hash_sha256, tenant_id, role, label,
                created_at, expires_at, revoked_at, revoked_reason, created_by
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(key_id) DO UPDATE SET
                revoked_at = excluded.revoked_at,
                revoked_reason = excluded.revoked_reason,
                expires_at = excluded.expires_at",
            params![
                rec.key_id,
                rec.key_prefix,
                rec.key_hash_sha256,
                rec.tenant_id,
                rec.role.as_str(),
                rec.label,
                rec.created_at,
                rec.expires_at,
                rec.revoked_at,
                rec.revoked_reason,
                rec.created_by,
            ],
        )?;
        Ok(())
    }

    pub fn load_all_enterprise_api_keys(&self) -> HiveResult<Vec<EnterpriseApiKeyRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT key_id, key_prefix, key_hash_sha256, tenant_id, role, label,
                    created_at, expires_at, revoked_at, revoked_reason, created_by
             FROM enterprise_api_keys ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, Option<i64>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, String>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                key_id,
                key_prefix,
                key_hash_sha256,
                tenant_id,
                role_s,
                label,
                created_at,
                expires_at,
                revoked_at,
                revoked_reason,
                created_by,
            ) = row?;
            let role = EnterpriseRole::from_str_strict(&role_s)?;
            out.push(EnterpriseApiKeyRecord {
                key_id,
                key_prefix,
                key_hash_sha256,
                tenant_id,
                role,
                label,
                created_at,
                expires_at,
                revoked_at,
                revoked_reason,
                created_by,
            });
        }
        Ok(out)
    }

    pub fn insert_revoked_token(&self, rec: &RevokedTokenRecord) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO enterprise_revoked_tokens (token_id, revoked_at, reason)
             VALUES (?1, ?2, ?3)",
            params![rec.token_id, rec.revoked_at, rec.reason],
        )?;
        Ok(())
    }

    pub fn load_all_revoked_tokens(&self) -> HiveResult<Vec<RevokedTokenRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT token_id, revoked_at, reason FROM enterprise_revoked_tokens ORDER BY revoked_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(RevokedTokenRecord {
                token_id: r.get(0)?,
                revoked_at: r.get(1)?,
                reason: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Atomically appends a strictly monotonic hash-chained Ed25519-signed entry under an
    /// IMMEDIATE SQLite transaction so concurrent writers can never fork `prev_hash`.
    #[allow(clippy::too_many_arguments)]
    pub fn append_enterprise_audit_atomic<F>(
        &self,
        timestamp: i64,
        tenant_id: &str,
        actor: &str,
        role: &str,
        action: &str,
        resource: &str,
        outcome: &str,
        details_json: &str,
        hash_and_sign: F,
    ) -> HiveResult<EnterpriseAuditEntry>
    where
        F: FnOnce(i64, &str) -> (String, String),
    {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prev: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM enterprise_audit_chain ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (seq, prev_hash) = match prev {
            Some((last_seq, last_hash)) => (last_seq + 1, last_hash),
            None => (1, "0".repeat(64)),
        };
        let (entry_hash, ed25519_sig) = hash_and_sign(seq, &prev_hash);
        let inserted = tx.execute(
            "INSERT INTO enterprise_audit_chain (
                seq, timestamp, tenant_id, actor, role, action, resource,
                outcome, details_json, prev_hash, entry_hash, ed25519_sig
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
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
                entry_hash,
                ed25519_sig,
            ],
        )?;
        if inserted != 1 {
            return Err(HiveError::Storage(format!(
                "expected 1 inserted enterprise_audit_chain row, got {inserted}"
            )));
        }
        tx.commit()?;
        Ok(EnterpriseAuditEntry {
            seq,
            timestamp,
            tenant_id: tenant_id.to_string(),
            actor: actor.to_string(),
            role: role.to_string(),
            action: action.to_string(),
            resource: resource.to_string(),
            outcome: outcome.to_string(),
            details_json: details_json.to_string(),
            prev_hash,
            entry_hash,
            ed25519_sig,
        })
    }

    pub fn load_all_enterprise_audit(&self) -> HiveResult<Vec<EnterpriseAuditEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT seq, timestamp, tenant_id, actor, role, action, resource,
                    outcome, details_json, prev_hash, entry_hash, ed25519_sig
             FROM enterprise_audit_chain ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(EnterpriseAuditEntry {
                seq: r.get(0)?,
                timestamp: r.get(1)?,
                tenant_id: r.get(2)?,
                actor: r.get(3)?,
                role: r.get(4)?,
                action: r.get(5)?,
                resource: r.get(6)?,
                outcome: r.get(7)?,
                details_json: r.get(8)?,
                prev_hash: r.get(9)?,
                entry_hash: r.get(10)?,
                ed25519_sig: r.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn insert_audit_checkpoint(&self, cp: &EnterpriseAuditCheckpoint) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO enterprise_audit_checkpoints (
                checkpoint_id, seq, tip_hash, created_at, signer_pubkey, ed25519_sig
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                cp.checkpoint_id,
                cp.seq,
                cp.tip_hash,
                cp.created_at,
                cp.signer_pubkey,
                cp.ed25519_sig,
            ],
        )?;
        Ok(())
    }

    pub fn load_all_audit_checkpoints(&self) -> HiveResult<Vec<EnterpriseAuditCheckpoint>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT checkpoint_id, seq, tip_hash, created_at, signer_pubkey, ed25519_sig
             FROM enterprise_audit_checkpoints ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(EnterpriseAuditCheckpoint {
                checkpoint_id: r.get(0)?,
                seq: r.get(1)?,
                tip_hash: r.get(2)?,
                created_at: r.get(3)?,
                signer_pubkey: r.get(4)?,
                ed25519_sig: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_fleet_node(&self, rec: &FleetNodeRecord) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        let payload = serde_json::to_string(rec)?;
        conn.execute(
            "INSERT INTO fleet_nodes (node_id, tenant_id, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(node_id) DO UPDATE SET tenant_id = excluded.tenant_id, payload_json = excluded.payload_json",
            params![rec.node_id, rec.tenant_id, payload],
        )?;
        Ok(())
    }

    pub fn load_all_fleet_nodes(&self) -> HiveResult<Vec<FleetNodeRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT payload_json FROM fleet_nodes")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r?;
            out.push(serde_json::from_str(&s)?);
        }
        Ok(out)
    }

    pub fn upsert_fleet_policy(&self, p: &FleetPolicyBundle) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        let payload = serde_json::to_string(p)?;
        conn.execute(
            "INSERT INTO fleet_policies (version, created_at, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(version) DO UPDATE SET payload_json = excluded.payload_json",
            params![p.version, p.created_at, payload],
        )?;
        Ok(())
    }

    pub fn load_all_fleet_policies(&self) -> HiveResult<Vec<FleetPolicyBundle>> {
        let conn = self.lock_conn()?;
        let mut stmt =
            conn.prepare("SELECT payload_json FROM fleet_policies ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r?;
            out.push(serde_json::from_str(&s)?);
        }
        Ok(out)
    }

    pub fn upsert_fleet_rollout(&self, r: &FleetRolloutPlan) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        let payload = serde_json::to_string(r)?;
        conn.execute(
            "INSERT INTO fleet_rollouts (rollout_id, updated_at, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(rollout_id) DO UPDATE SET updated_at = excluded.updated_at, payload_json = excluded.payload_json",
            params![r.rollout_id, r.updated_at, payload],
        )?;
        Ok(())
    }

    pub fn load_all_fleet_rollouts(&self) -> HiveResult<Vec<FleetRolloutPlan>> {
        let conn = self.lock_conn()?;
        let mut stmt =
            conn.prepare("SELECT payload_json FROM fleet_rollouts ORDER BY updated_at ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r?;
            out.push(serde_json::from_str(&s)?);
        }
        Ok(out)
    }

    pub fn upsert_marketplace_install(&self, rec: &InstalledIntegrationRecord) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        let payload = serde_json::to_string(rec)?;
        conn.execute(
            "INSERT INTO marketplace_installations (id, installed_at, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET installed_at = excluded.installed_at, payload_json = excluded.payload_json",
            params![rec.id, rec.installed_at, payload],
        )?;
        Ok(())
    }

    pub fn delete_marketplace_install(&self, id: &str) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM marketplace_installations WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn load_all_marketplace_installs(&self) -> HiveResult<Vec<InstalledIntegrationRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT payload_json FROM marketplace_installations")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r?;
            out.push(serde_json::from_str(&s)?);
        }
        Ok(out)
    }

    pub fn upsert_marketplace_revocation(
        &self,
        rec: &MarketplaceRevocationRecord,
    ) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        let payload = serde_json::to_string(rec)?;
        conn.execute(
            "INSERT INTO marketplace_revocations (id, revoked_at, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET revoked_at = excluded.revoked_at, payload_json = excluded.payload_json",
            params![rec.id, rec.revoked_at, payload],
        )?;
        Ok(())
    }

    pub fn load_all_marketplace_revocations(&self) -> HiveResult<Vec<MarketplaceRevocationRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT payload_json FROM marketplace_revocations")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r?;
            out.push(serde_json::from_str(&s)?);
        }
        Ok(out)
    }

    /// Updates the `tenant_id` column on an existing engram row cleanly.
    pub fn set_engram_tenant_id(&self, engram_id: &str, tenant_id: &str) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE engrams SET tenant_id = ?1 WHERE id = ?2",
            params![tenant_id, engram_id],
        )?;
        Ok(())
    }

    pub fn save_enterprise_kv(&self, key: &str, value: &str) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO enterprise_kv (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn load_enterprise_kv(&self, key: &str) -> HiveResult<Option<String>> {
        let conn = self.lock_conn()?;
        let val = conn
            .query_row(
                "SELECT value FROM enterprise_kv WHERE key = ?1",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn delete_enterprise_kv(&self, key: &str) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM enterprise_kv WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// Helper used by tests/benchmarks to prove SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers block mutation
    /// on BOTH `enterprise_audit_chain` and `enterprise_audit_checkpoints`.
    pub fn probe_audit_chain_sql_immutability(&self) -> (bool, bool) {
        let Ok(conn) = self.lock_conn() else {
            return (false, false);
        };
        let upd_blocked = conn
            .execute(
                "UPDATE enterprise_audit_chain SET outcome = 'tampered' WHERE seq = 1",
                [],
            )
            .is_err();
        let del_blocked = conn
            .execute("DELETE FROM enterprise_audit_chain WHERE seq = 1", [])
            .is_err();
        (upd_blocked, del_blocked)
    }

    pub fn probe_audit_checkpoints_sql_immutability(&self) -> (bool, bool) {
        let Ok(conn) = self.lock_conn() else {
            return (false, false);
        };
        let upd_blocked = conn
            .execute(
                "UPDATE enterprise_audit_checkpoints SET tip_hash = 'tampered'",
                [],
            )
            .is_err();
        let del_blocked = conn
            .execute("DELETE FROM enterprise_audit_checkpoints", [])
            .is_err();
        (upd_blocked, del_blocked)
    }

    /// Helper returning active fleet status counts directly for metrics.
    pub fn count_fleet_status(&self) -> (usize, usize, usize) {
        let Ok(nodes) = self.load_all_fleet_nodes() else {
            return (0, 0, 0);
        };
        let online = nodes
            .iter()
            .filter(|n| n.status == FleetNodeStatus::Online)
            .count();
        let drifted = nodes
            .iter()
            .filter(|n| n.status == FleetNodeStatus::Drifted)
            .count();
        let revoked = nodes
            .iter()
            .filter(|n| n.status == FleetNodeStatus::Revoked)
            .count();
        (online, drifted, revoked)
    }
}
