use std::path::Path;
use std::sync::Mutex;

use rusqlite::types::Value as SqlValue;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

use crate::engram::EngramActor;
use crate::security::DefensiveAntibody;
use crate::stigmergy::StigmergyField;
use crate::types::{
    ContradictionResolution, EgressAuditEntry, EgressLifetimeStats, EngramListPage,
    EngramQueryFilter, EngramSummary, FederationPolicy, HiveError, HiveResult, MemoryKind,
    MemoryMutationAudit, MemoryTier, MigrationJobRecord, PrivacyTier, SourceRevocationRecord,
    UsageTelemetryRecord, FEATURE_DIM,
};
use crate::vaccine::{VaccinePackage, VaccineRevocation};

/// Persistent SQLite storage (WAL mode) backing a sovereign `HiveNode`'s hot RAM arena.
pub struct HiveStore {
    conn: Mutex<Connection>,
}

pub fn migration_job_map_key(tenant_id: &str, job_id: &str) -> String {
    format!("{}:{tenant_id}:{job_id}", tenant_id.len())
}

impl HiveStore {
    pub(crate) fn lock_conn(&self) -> HiveResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))
    }

    pub fn open(path: impl AsRef<Path>) -> HiveResult<Self> {
        let conn = Connection::open(path).map_err(|e| HiveError::Storage(e.to_string()))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> HiveResult<Self> {
        let conn = Connection::open_in_memory().map_err(|e| HiveError::Storage(e.to_string()))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Verifies via SQLite runtime PRAGMAs AND OS filesystem metadata that this store is backed
    /// by a real on-disk regular file (rejecting `:memory:`, empty paths, URI `mode=memory`,
    /// `journal_mode=memory`/`off`, and missing/non-regular paths).
    pub fn verify_durable_file_backed(&self) -> HiveResult<std::path::PathBuf> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;

        let mut stmt = conn
            .prepare("PRAGMA database_list")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut main_file: Option<String> = None;
        while let Some(row) = rows
            .next()
            .map_err(|e| HiveError::Storage(e.to_string()))?
        {
            let name: String = row.get(1).map_err(|e| HiveError::Storage(e.to_string()))?;
            let file: String = row.get(2).map_err(|e| HiveError::Storage(e.to_string()))?;
            if name == "main" {
                main_file = Some(file);
                break;
            }
        }
        drop(rows);
        drop(stmt);

        let file = main_file.unwrap_or_default();
        let trimmed = file.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty()
            || lower == ":memory:"
            || lower.contains("mode=memory")
            || lower.starts_with("file::memory:")
        {
            return Err(HiveError::Storage(
                "SQLite main database is transient or memory-backed (PRAGMA database_list file is empty/in-memory)".into(),
            ));
        }

        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let jm_lower = journal_mode.trim().to_ascii_lowercase();
        if jm_lower == "memory" || jm_lower == "off" {
            return Err(HiveError::Storage(format!(
                "SQLite journal_mode '{journal_mode}' is non-durable"
            )));
        }

        let pb = std::path::PathBuf::from(trimmed);
        let meta = std::fs::symlink_metadata(&pb).map_err(|e| {
            HiveError::Storage(format!(
                "SQLite file '{}' metadata check failed: {e}",
                pb.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(HiveError::Storage(format!(
                "SQLite path '{}' is not a regular file",
                pb.display()
            )));
        }
        Ok(pb)
    }

    fn init_schema(&self) -> HiveResult<()> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=NORMAL;
                 CREATE TABLE IF NOT EXISTS engrams (
                     id TEXT PRIMARY KEY,
                     payload_json TEXT NOT NULL,
                     tier TEXT NOT NULL,
                     is_active INTEGER NOT NULL DEFAULT 1,
                     updated_at INTEGER NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS idx_engrams_tier_active ON engrams(tier, is_active);

                 CREATE TABLE IF NOT EXISTS fl_state (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     round INTEGER NOT NULL,
                     theta_json TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS antibodies (
                     id TEXT PRIMARY KEY,
                     payload_json TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS vaccines (
                     id TEXT PRIMARY KEY,
                     payload_json TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS revocations (
                     vaccine_id TEXT PRIMARY KEY,
                     payload_json TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS peers (
                     node_id TEXT PRIMARY KEY,
                     public_key_hex TEXT NOT NULL,
                     reputation REAL NOT NULL DEFAULT 0.65,
                     trusted INTEGER NOT NULL DEFAULT 0,
                     shunned INTEGER NOT NULL DEFAULT 0,
                     endpoint TEXT
                 );

                 CREATE TABLE IF NOT EXISTS stigmergy_state (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     payload_json TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS federation_consent (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     payload_json TEXT NOT NULL
                 );

                 CREATE TABLE IF NOT EXISTS egress_audit (
                     id TEXT PRIMARY KEY,
                     timestamp INTEGER NOT NULL,
                     payload_json TEXT NOT NULL,
                     outcome TEXT NOT NULL DEFAULT 'sent'
                 );
                 CREATE INDEX IF NOT EXISTS idx_egress_audit_ts ON egress_audit(timestamp DESC);

                 CREATE TABLE IF NOT EXISTS egress_lifetime_stats (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     total_events INTEGER NOT NULL DEFAULT 0,
                     allowed_events INTEGER NOT NULL DEFAULT 0,
                     blocked_events INTEGER NOT NULL DEFAULT 0,
                     total_bytes_sent INTEGER NOT NULL DEFAULT 0,
                     confirmed_bytes_sent INTEGER NOT NULL DEFAULT 0
                 );",
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        // Atomic, fail-closed, idempotent schema-versioned migration transaction (egress_audit v2).
        // Uses explicit `schema_migrations` tracking (NO JSON-formatting-sensitive `LIKE` heuristics),
        // inspects `PRAGMA table_info` explicitly instead of swallowing DDL errors, unconditionally
        // validates and normalizes every historical `egress_audit` row (independent of JSON whitespace
        // or preexisting `egress_lifetime_stats`), requires exactly 1 affected row on every
        // normalization UPDATE, singleton stats INSERT, and schema_migrations upsert (rolling back
        // completely on any suppressed write or corrupt row), and preserves preexisting elevated
        // lifetime counters that may exceed the retained 5,000-row audit window.
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;

        tx.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                 name TEXT PRIMARY KEY,
                 version INTEGER NOT NULL
             )",
            [],
        )
        .map_err(|e| HiveError::Storage(format!("schema_migrations table creation failed: {e}")))?;

        let current_migration_version: i64 = tx
            .query_row(
                "SELECT version FROM schema_migrations WHERE name = 'egress_audit'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?
            .unwrap_or(0);

        let audit_cols: Vec<String> = {
            let mut stmt = tx
                .prepare("PRAGMA table_info(egress_audit)")
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            let iter = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            iter.collect::<Result<Vec<_>, _>>()
                .map_err(|e| HiveError::Storage(e.to_string()))?
        };
        if !audit_cols.iter().any(|c| c == "outcome") {
            tx.execute(
                "ALTER TABLE egress_audit ADD COLUMN outcome TEXT NOT NULL DEFAULT 'sent'",
                [],
            )
            .map_err(|e| HiveError::Storage(format!("egress_audit migration ALTER TABLE failed: {e}")))?;
        }
        tx.execute(
            "CREATE INDEX IF NOT EXISTS idx_egress_audit_outcome ON egress_audit(outcome)",
            [],
        )
        .map_err(|e| HiveError::Storage(format!("egress_audit migration CREATE INDEX failed: {e}")))?;

        let stats_cols: Vec<String> = {
            let mut stmt = tx
                .prepare("PRAGMA table_info(egress_lifetime_stats)")
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            let iter = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            iter.collect::<Result<Vec<_>, _>>()
                .map_err(|e| HiveError::Storage(e.to_string()))?
        };
        if !stats_cols.iter().any(|c| c == "confirmed_bytes_sent") {
            tx.execute(
                "ALTER TABLE egress_lifetime_stats ADD COLUMN confirmed_bytes_sent INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(|e| {
                HiveError::Storage(format!(
                    "egress_lifetime_stats migration ALTER TABLE failed: {e}"
                ))
            })?;
        }

        let stats_exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM egress_lifetime_stats WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;

        // Unconditionally validate & normalize every historical `egress_audit` row whenever
        // `schema_migrations('egress_audit') < 2` OR `egress_lifetime_stats` is missing.
        // Preexisting lifetime counters (`stats_exists == 1`) are preserved untouched so elevated
        // historical totals beyond the retained 5,000-row audit window are never overwritten.
        if current_migration_version < 2 || stats_exists == 0 {
            let existing_rows: Vec<(String, String, String)> = {
                let mut stmt = tx
                    .prepare("SELECT id, payload_json, outcome FROM egress_audit ORDER BY rowid ASC")
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                let iter = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                iter.collect::<Result<Vec<_>, _>>()
                    .map_err(|e| HiveError::Storage(e.to_string()))?
            };
            let mut total_events: i64 = 0;
            let mut allowed_events: i64 = 0;
            let mut blocked_events: i64 = 0;
            let mut total_bytes_sent: i64 = 0;
            let mut confirmed_bytes_sent: i64 = 0;

            for (row_id, raw_json, col_outcome) in existing_rows {
                let raw_val: serde_json::Value =
                    serde_json::from_str(&raw_json).map_err(|e| {
                        HiveError::Storage(format!(
                            "corrupt/malformed historical egress_audit JSON for id '{row_id}': {e}"
                        ))
                    })?;
                if !raw_val.is_object() {
                    return Err(HiveError::Storage(format!(
                        "invalid historical egress_audit JSON root for id '{row_id}': expected object"
                    )));
                }
                let has_explicit_outcome = raw_val
                    .get("outcome")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                let mut entry: EgressAuditEntry =
                    serde_json::from_str(&raw_json).map_err(|e| {
                        HiveError::Storage(format!(
                            "invalid historical EgressAuditEntry schema for id '{row_id}': {e}"
                        ))
                    })?;
                if entry.id != row_id {
                    return Err(HiveError::Storage(format!(
                        "historical egress_audit id mismatch: row id '{row_id}' != payload id '{}'",
                        entry.id
                    )));
                }
                let mut needs_write = false;
                if !entry.allowed && (!has_explicit_outcome || entry.outcome == "sent") {
                    entry.outcome = "blocked".to_string();
                    needs_write = true;
                }
                if !matches!(entry.outcome.as_str(), "sent" | "blocked" | "pending" | "failed") {
                    return Err(HiveError::Storage(format!(
                        "invalid historical egress_audit outcome '{}' for id '{row_id}'",
                        entry.outcome
                    )));
                }
                if col_outcome != entry.outcome {
                    needs_write = true;
                }
                if needs_write {
                    let normalized_json = serde_json::to_string(&entry)?;
                    let updated_rows = tx
                        .execute(
                            "UPDATE egress_audit SET payload_json = ?1, outcome = ?2 WHERE id = ?3",
                            params![normalized_json, entry.outcome, row_id],
                        )
                        .map_err(|e| HiveError::Storage(e.to_string()))?;
                    if updated_rows != 1 {
                        return Err(HiveError::Storage(format!(
                            "egress_audit migration normalization updated {updated_rows} rows for id '{row_id}' (expected 1); rolling back migration"
                        )));
                    }
                }
                total_events += 1;
                if entry.allowed {
                    allowed_events += 1;
                    total_bytes_sent += entry.bytes_sent as i64;
                    if entry.outcome == "sent" {
                        confirmed_bytes_sent += entry.bytes_sent as i64;
                    }
                } else {
                    blocked_events += 1;
                }
            }
            if stats_exists == 0 {
                let inserted_stats = tx
                    .execute(
                        "INSERT INTO egress_lifetime_stats (id, total_events, allowed_events, blocked_events, total_bytes_sent, confirmed_bytes_sent)
                         VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                        params![
                            total_events,
                            allowed_events,
                            blocked_events,
                            total_bytes_sent,
                            confirmed_bytes_sent
                        ],
                    )
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                if inserted_stats != 1 {
                    return Err(HiveError::Storage(format!(
                        "egress_lifetime_stats migration initialization inserted {inserted_stats} rows (expected 1); rolling back migration"
                    )));
                }
            }
            let mig_rows = tx
                .execute(
                    "INSERT INTO schema_migrations (name, version) VALUES ('egress_audit', 2)
                     ON CONFLICT(name) DO UPDATE SET version = excluded.version",
                    [],
                )
                .map_err(|e| {
                    HiveError::Storage(format!("egress_audit schema_migrations upsert failed: {e}"))
                })?;
            if mig_rows != 1 {
                return Err(HiveError::Storage(format!(
                    "egress_audit schema_migrations upsert affected {mig_rows} rows (expected 1); rolling back migration"
                )));
            }
        }
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;

        // Atomic v1.2.0 commercial schema migration (runs in its own transaction strictly AFTER
        // egress_audit v2 succeeds so historical fault-injection rollback guarantees remain intact).
        let tx2 = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;

        let v12_version: i64 = tx2
            .query_row(
                "SELECT version FROM schema_migrations WHERE name = 'commercial_v1_2'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?
            .unwrap_or(0);

        let engram_cols: Vec<String> = {
            let mut stmt = tx2
                .prepare("PRAGMA table_info(engrams)")
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            let iter = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            iter.collect::<Result<Vec<_>, _>>()
                .map_err(|e| HiveError::Storage(e.to_string()))?
        };
        let needed_engram_cols: &[(&str, &str)] = &[
            ("kind", "TEXT NOT NULL DEFAULT 'fact'"),
            ("privacy_tier", "TEXT NOT NULL DEFAULT 'local_only'"),
            ("quarantined", "INTEGER NOT NULL DEFAULT 0"),
            ("pinned", "INTEGER NOT NULL DEFAULT 0"),
            ("deleted_at", "INTEGER"),
            ("revoked", "INTEGER NOT NULL DEFAULT 0"),
            ("superseded_by", "TEXT"),
            ("source_id", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("source_type", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("author_agent", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("confidence", "REAL NOT NULL DEFAULT 0.5"),
            ("created_at", "INTEGER NOT NULL DEFAULT 0"),
            ("owner_migration_job_id", "TEXT"),
        ];
        for (col_name, col_def) in needed_engram_cols {
            if !engram_cols.iter().any(|c| c == col_name) {
                tx2.execute(
                    &format!("ALTER TABLE engrams ADD COLUMN {col_name} {col_def}"),
                    [],
                )
                .map_err(|e| {
                    HiveError::Storage(format!(
                        "commercial_v1_2 migration ALTER TABLE engrams ADD {col_name} failed: {e}"
                    ))
                })?;
            }
        }

        tx2.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_engrams_active_updated
                 ON engrams(deleted_at, revoked, updated_at DESC, id);
             CREATE INDEX IF NOT EXISTS idx_engrams_active_created
                 ON engrams(deleted_at, revoked, created_at DESC, id);
             CREATE INDEX IF NOT EXISTS idx_engrams_active_confidence
                 ON engrams(deleted_at, revoked, confidence DESC, id);
             CREATE INDEX IF NOT EXISTS idx_engrams_filter
                 ON engrams(deleted_at, revoked, quarantined, tier, privacy_tier, kind);
             CREATE INDEX IF NOT EXISTS idx_engrams_source_id
                 ON engrams(source_id);

             CREATE VIRTUAL TABLE IF NOT EXISTS engrams_fts USING fts5(
                 engram_id UNINDEXED,
                 content,
                 tags,
                 source_id
             );

             CREATE TABLE IF NOT EXISTS memory_mutation_audit (
                 id TEXT PRIMARY KEY,
                 timestamp INTEGER NOT NULL,
                 engram_id TEXT NOT NULL,
                 action TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_mutation_audit_engram
                 ON memory_mutation_audit(engram_id, timestamp DESC);
             CREATE INDEX IF NOT EXISTS idx_mutation_audit_ts
                 ON memory_mutation_audit(timestamp DESC);

             CREATE TABLE IF NOT EXISTS contradiction_resolutions (
                 id TEXT PRIMARY KEY,
                 status TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_contradictions_status
                 ON contradiction_resolutions(status, updated_at DESC);

             CREATE TABLE IF NOT EXISTS revoked_sources (
                 source_id TEXT PRIMARY KEY,
                 revoked_at INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS usage_telemetry (
                 task_id TEXT NOT NULL,
                 arm TEXT NOT NULL,
                 timestamp INTEGER NOT NULL,
                 payload_json TEXT NOT NULL,
                 PRIMARY KEY (task_id, arm)
             );
             CREATE INDEX IF NOT EXISTS idx_usage_telemetry_ts
                 ON usage_telemetry(timestamp DESC);

             CREATE TABLE IF NOT EXISTS migration_jobs (
                 job_id TEXT PRIMARY KEY,
                 updated_at INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_migration_jobs_ts
                 ON migration_jobs(updated_at DESC);

             CREATE INDEX IF NOT EXISTS idx_engrams_owner_mig
                 ON engrams(owner_migration_job_id);

             CREATE TABLE IF NOT EXISTS migration_id_reservations (
                 engram_id TEXT PRIMARY KEY,
                 job_id TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_mig_res_job
                 ON migration_id_reservations(job_id);",
        )
        .map_err(|e| HiveError::Storage(format!("commercial_v1_2 schema creation failed: {e}")))?;

        if v12_version < 2 {
            let existing_engrams: Vec<(i64, String, String)> = {
                let mut stmt = tx2
                    .prepare("SELECT rowid, id, payload_json FROM engrams")
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                let iter = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                iter.collect::<Result<Vec<_>, _>>()
                    .map_err(|e| HiveError::Storage(e.to_string()))?
            };
            if !existing_engrams.is_empty() {
                tx2.execute("DELETE FROM engrams_fts", [])
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                let mut upd = tx2
                    .prepare_cached(
                        "UPDATE engrams SET
                           kind = ?1,
                           privacy_tier = ?2,
                           quarantined = ?3,
                           pinned = ?4,
                           deleted_at = ?5,
                           revoked = ?6,
                           superseded_by = ?7,
                           source_id = ?8,
                           source_type = ?9,
                           author_agent = ?10,
                           confidence = ?11,
                           created_at = ?12
                         WHERE id = ?13",
                    )
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                let mut fts_ins = tx2
                    .prepare_cached(
                        "INSERT INTO engrams_fts (rowid, engram_id, content, tags, source_id)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                    )
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                for (rowid, id, payload) in existing_engrams {
                    if let Ok(actor) = serde_json::from_str::<EngramActor>(&payload) {
                        upd.execute(params![
                            actor.kind.as_str(),
                            actor.privacy_tier.as_str(),
                            if actor.quarantined { 1 } else { 0 },
                            if actor.tier_locked { 1 } else { 0 },
                            actor.deleted_at,
                            if actor.provenance.revoked { 1 } else { 0 },
                            actor.superseded_by,
                            actor.provenance.source_id,
                            actor.provenance.source_type.as_str(),
                            actor.provenance.author_agent,
                            actor.q_value as f64,
                            actor.created_at,
                            id
                        ])
                        .map_err(|e| HiveError::Storage(e.to_string()))?;
                        if actor.deleted_at.is_none() && !actor.provenance.revoked {
                            fts_ins
                                .execute(params![
                                    rowid,
                                    actor.id,
                                    actor.content,
                                    actor.tags.join(" "),
                                    actor.provenance.source_id
                                ])
                                .map_err(|e| HiveError::Storage(e.to_string()))?;
                        }
                    }
                }
            }
            tx2.execute(
                "INSERT INTO schema_migrations (name, version) VALUES ('commercial_v1_2', 2)
                 ON CONFLICT(name) DO UPDATE SET version = excluded.version",
                [],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        }

        // Idempotent v1.2.3/v1.2.4 migration ownership & durable ID reservation backfill (F4 closure):
        // - Fails closed on corrupt/unparseable `migration_jobs.payload_json` rows.
        // - Counts ALL non-rolled-back claimants per engram ID before updating `engrams`:
        //   ONLY backfills `owner_migration_job_id` when an engram has a UNIQUE claimant (leaving
        //   multi-claimant legacy rows `NULL` so an older superseded job can NEVER steal ownership
        //   of a newer job's live engram and delete it on rollback).
        let mig_own_ver: i64 = tx2
            .query_row(
                "SELECT version FROM schema_migrations WHERE name = 'migration_ownership_v1'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?
            .unwrap_or(0);
        if mig_own_ver < 1 {
            let legacy_jobs: Vec<MigrationJobRecord> = {
                let mut stmt = tx2
                    .prepare("SELECT job_id, payload_json FROM migration_jobs ORDER BY updated_at ASC")
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                let iter = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                let mut out = Vec::new();
                for row in iter {
                    let (jid, s) = row.map_err(|e| HiveError::Storage(e.to_string()))?;
                    let j: MigrationJobRecord = serde_json::from_str(&s).map_err(|e| {
                        HiveError::Storage(format!(
                            "corrupt/malformed historical migration_jobs JSON for job_id '{jid}': {e}"
                        ))
                    })?;
                    out.push(j);
                }
                out
            };
            let mut claimants: std::collections::HashMap<String, std::collections::HashSet<String>> =
                std::collections::HashMap::new();
            for job in &legacy_jobs {
                if job.status == "in_progress" || job.status == "completed" {
                    for eid in &job.imported_engram_ids {
                        claimants
                            .entry(eid.clone())
                            .or_default()
                            .insert(job.job_id.clone());
                    }
                }
            }
            for (eid, owners) in &claimants {
                if owners.len() == 1 {
                    let unique_job_id = owners.iter().next().unwrap();
                    tx2.execute(
                        "UPDATE engrams SET owner_migration_job_id = ?1
                         WHERE id = ?2 AND owner_migration_job_id IS NULL",
                        params![unique_job_id, eid],
                    )
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                }
            }
            for job in &legacy_jobs {
                if job.status == "in_progress" {
                    for assigned_id in job.id_mappings.values() {
                        let foreign_owner: Option<Option<String>> = tx2
                            .query_row(
                                "SELECT owner_migration_job_id FROM engrams WHERE id = ?1",
                                params![assigned_id],
                                |r| r.get::<_, Option<String>>(0),
                            )
                            .optional()
                            .map_err(|e| HiveError::Storage(e.to_string()))?;
                        let can_reserve = match foreign_owner {
                            None => true,
                            Some(Some(ref owner)) if owner == &job.job_id => true,
                            _ => false,
                        };
                        if can_reserve {
                            tx2.execute(
                                "INSERT OR IGNORE INTO migration_id_reservations (engram_id, job_id, created_at)
                                 VALUES (?1, ?2, ?3)",
                                params![assigned_id, job.job_id, job.created_at],
                            )
                            .map_err(|e| HiveError::Storage(e.to_string()))?;
                        }
                    }
                }
            }
            tx2.execute(
                "INSERT INTO schema_migrations (name, version) VALUES ('migration_ownership_v1', 1)
                 ON CONFLICT(name) DO UPDATE SET version = excluded.version",
                [],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        }
        tx2.commit()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        drop(conn);
        self.init_enterprise_schema()?;
        self.init_cortex_schema()?;
        self.init_sota_schema()?;
        Ok(())
    }

    pub fn with_conn<F, T>(&self, f: F) -> HiveResult<T>
    where
        F: FnOnce(&mut Connection) -> HiveResult<T>,
    {
        let mut conn = self.lock_conn()?;
        f(&mut conn)
    }

    fn init_sota_schema(&self) -> HiveResult<()> {
        let mut conn = self.lock_conn()?;
        crate::store_sota::init_sota_schema(&mut conn)
    }

    fn init_cortex_schema(&self) -> HiveResult<()> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let cortex_ver: i64 = tx
            .query_row(
                "SELECT version FROM schema_migrations WHERE name = 'v2.1.0_cortex'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?
            .unwrap_or(0);

        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS cortex_inbox_items (
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 id TEXT NOT NULL,
                 category TEXT NOT NULL,
                 status TEXT NOT NULL,
                 title TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 confidence REAL NOT NULL,
                 engram_ids_json TEXT NOT NULL,
                 evidence_sha256 TEXT NOT NULL,
                 payload_json TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 snoozed_until INTEGER,
                 decided_by TEXT,
                 decided_at INTEGER,
                 PRIMARY KEY (tenant_id, id)
             );
             CREATE INDEX IF NOT EXISTS idx_cortex_inbox_tenant_status
                 ON cortex_inbox_items(tenant_id, status, created_at DESC);

             CREATE TABLE IF NOT EXISTS cortex_vault_links (
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 engram_id TEXT NOT NULL,
                 vault_path TEXT NOT NULL,
                 content_sha256 TEXT NOT NULL,
                 last_synced_at INTEGER NOT NULL,
                 PRIMARY KEY (tenant_id, engram_id)
             );

             CREATE TABLE IF NOT EXISTS cortex_serendipity_bridges (
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 id TEXT NOT NULL,
                 mode TEXT NOT NULL,
                 score REAL NOT NULL,
                 graph_distance INTEGER NOT NULL,
                 payload_json TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 PRIMARY KEY (tenant_id, id)
             );
             CREATE INDEX IF NOT EXISTS idx_cortex_serendipity_tenant_score
                 ON cortex_serendipity_bridges(tenant_id, score DESC);

             CREATE TABLE IF NOT EXISTS self_improve_cycles (
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 id TEXT NOT NULL,
                 timestamp INTEGER NOT NULL,
                 payload_json TEXT NOT NULL,
                 PRIMARY KEY (tenant_id, id)
             );
             CREATE INDEX IF NOT EXISTS idx_self_improve_cycles_ts
                 ON self_improve_cycles(tenant_id, timestamp DESC);

             CREATE TABLE IF NOT EXISTS reuse_tracker (
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 task_key TEXT NOT NULL,
                 count INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (tenant_id, task_key)
             );

             CREATE TABLE IF NOT EXISTS self_improve_undo_archive (
                 tenant_id TEXT NOT NULL DEFAULT 'default',
                 id TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 payload_json TEXT NOT NULL,
                 PRIMARY KEY (tenant_id, id)
             );

             CREATE TABLE IF NOT EXISTS embedding_cache (
                 model_id TEXT NOT NULL,
                 text_sha256 TEXT NOT NULL,
                 dim INTEGER NOT NULL,
                 vec_blob BLOB NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (model_id, text_sha256)
             );",
        )
        .map_err(|e| HiveError::Storage(format!("v2.1.0_cortex schema creation failed: {e}")))?;

        if cortex_ver < 1 {
            tx.execute(
                "INSERT INTO schema_migrations (name, version) VALUES ('v2.1.0_cortex', 1)
                 ON CONFLICT(name) DO UPDATE SET version = excluded.version",
                [],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_cached_embedding(
        &self,
        model_id: &str,
        text_sha256: &str,
    ) -> HiveResult<Option<Vec<f32>>> {
        let conn = self.lock_conn()?;
        let row: Option<(i64, Vec<u8>)> = conn
            .query_row(
                "SELECT dim, vec_blob FROM embedding_cache WHERE model_id = ?1 AND text_sha256 = ?2",
                params![model_id, text_sha256],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let Some((dim, blob)) = row else {
            return Ok(None);
        };
        let dim_u = usize::try_from(dim).unwrap_or(0);
        if dim_u == 0 || blob.len() != dim_u * 4 {
            return Ok(None);
        }
        let vec = blob
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        Ok(Some(vec))
    }

    pub fn put_cached_embedding(
        &self,
        model_id: &str,
        text_sha256: &str,
        vec: &[f32],
    ) -> HiveResult<()> {
        if vec.is_empty() {
            return Ok(());
        }
        let mut blob = Vec::with_capacity(vec.len() * 4);
        for &v in vec {
            blob.extend_from_slice(&v.to_le_bytes());
        }
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO embedding_cache (model_id, text_sha256, dim, vec_blob, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(model_id, text_sha256) DO UPDATE SET
               dim = excluded.dim,
               vec_blob = excluded.vec_blob,
               updated_at = excluded.updated_at",
            params![
                model_id,
                text_sha256,
                vec.len() as i64,
                blob,
                crate::types::now_unix_secs()
            ],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn upsert_engram(&self, actor: &EngramActor) -> HiveResult<()> {
        let json = serde_json::to_string(actor)?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rowid: i64 = tx
            .query_row(
                "INSERT INTO engrams (
                     id, payload_json, tier, is_active, updated_at,
                     kind, privacy_tier, quarantined, pinned, deleted_at,
                     revoked, superseded_by, source_id, source_type, author_agent, confidence, created_at,
                     owner_migration_job_id, tenant_id,
                     valid_from, valid_to, recorded_at, invalidated_at, vault_rel_path
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)
                 ON CONFLICT(id) DO UPDATE SET
                   payload_json = excluded.payload_json,
                   tier = excluded.tier,
                   is_active = excluded.is_active,
                   updated_at = excluded.updated_at,
                   kind = excluded.kind,
                   privacy_tier = excluded.privacy_tier,
                   quarantined = excluded.quarantined,
                   pinned = excluded.pinned,
                   deleted_at = excluded.deleted_at,
                   revoked = excluded.revoked,
                   superseded_by = excluded.superseded_by,
                   source_id = excluded.source_id,
                   source_type = excluded.source_type,
                   author_agent = excluded.author_agent,
                   confidence = excluded.confidence,
                   created_at = excluded.created_at,
                   owner_migration_job_id = excluded.owner_migration_job_id,
                   tenant_id = excluded.tenant_id,
                   valid_from = excluded.valid_from,
                   valid_to = excluded.valid_to,
                   recorded_at = excluded.recorded_at,
                   invalidated_at = excluded.invalidated_at,
                   vault_rel_path = excluded.vault_rel_path
                 RETURNING rowid",
                params![
                    actor.id,
                    json,
                    actor.tier.as_str(),
                    if actor.is_active { 1 } else { 0 },
                    actor.last_activated_at,
                    actor.kind.as_str(),
                    actor.privacy_tier.as_str(),
                    if actor.quarantined { 1 } else { 0 },
                    if actor.tier_locked { 1 } else { 0 },
                    actor.deleted_at,
                    if actor.provenance.revoked { 1 } else { 0 },
                    actor.superseded_by,
                    actor.provenance.source_id,
                    actor.provenance.source_type.as_str(),
                    actor.provenance.author_agent,
                    actor.q_value as f64,
                    actor.created_at,
                    actor.owner_migration_job_id,
                    actor.tenant_id,
                    actor.valid_from,
                    actor.valid_to,
                    actor.effective_recorded_at(),
                    actor.invalidated_at,
                    actor.vault_rel_path
                ],
                |r| r.get(0),
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        tx.execute("DELETE FROM engrams_fts WHERE rowid = ?1", params![rowid])
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        if actor.deleted_at.is_none() && !actor.provenance.revoked {
            tx.execute(
                "INSERT INTO engrams_fts (rowid, engram_id, content, tags, source_id)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    rowid,
                    actor.id,
                    actor.content,
                    actor.tags.join(" "),
                    actor.provenance.source_id
                ],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        }
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn upsert_engrams_batch(&self, actors: &[&EngramActor]) -> HiveResult<()> {
        if actors.is_empty() {
            return Ok(());
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO engrams (
                         id, payload_json, tier, is_active, updated_at,
                         kind, privacy_tier, quarantined, pinned, deleted_at,
                         revoked, superseded_by, source_id, source_type, author_agent, confidence, created_at,
                         owner_migration_job_id, tenant_id,
                         valid_from, valid_to, recorded_at, invalidated_at, vault_rel_path
                     )
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)
                     ON CONFLICT(id) DO UPDATE SET
                       payload_json = excluded.payload_json,
                       tier = excluded.tier,
                       is_active = excluded.is_active,
                       updated_at = excluded.updated_at,
                       kind = excluded.kind,
                       privacy_tier = excluded.privacy_tier,
                       quarantined = excluded.quarantined,
                       pinned = excluded.pinned,
                       deleted_at = excluded.deleted_at,
                       revoked = excluded.revoked,
                       superseded_by = excluded.superseded_by,
                       source_id = excluded.source_id,
                       source_type = excluded.source_type,
                       author_agent = excluded.author_agent,
                       confidence = excluded.confidence,
                       created_at = excluded.created_at,
                       owner_migration_job_id = excluded.owner_migration_job_id,
                       tenant_id = excluded.tenant_id,
                       valid_from = excluded.valid_from,
                       valid_to = excluded.valid_to,
                       recorded_at = excluded.recorded_at,
                       invalidated_at = excluded.invalidated_at,
                       vault_rel_path = excluded.vault_rel_path
                     RETURNING rowid",
                )
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            let mut fts_del = tx
                .prepare_cached("DELETE FROM engrams_fts WHERE rowid = ?1")
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            let mut fts_ins = tx
                .prepare_cached(
                    "INSERT INTO engrams_fts (rowid, engram_id, content, tags, source_id)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            for actor in actors {
                let json = serde_json::to_string(actor)?;
                let rowid: i64 = stmt
                    .query_row(
                        params![
                            actor.id,
                            json,
                            actor.tier.as_str(),
                            if actor.is_active { 1 } else { 0 },
                            actor.last_activated_at,
                            actor.kind.as_str(),
                            actor.privacy_tier.as_str(),
                            if actor.quarantined { 1 } else { 0 },
                            if actor.tier_locked { 1 } else { 0 },
                            actor.deleted_at,
                            if actor.provenance.revoked { 1 } else { 0 },
                            actor.superseded_by,
                            actor.provenance.source_id,
                            actor.provenance.source_type.as_str(),
                            actor.provenance.author_agent,
                            actor.q_value as f64,
                            actor.created_at,
                            actor.owner_migration_job_id,
                            actor.tenant_id,
                            actor.valid_from,
                            actor.valid_to,
                            actor.effective_recorded_at(),
                            actor.invalidated_at,
                            actor.vault_rel_path
                        ],
                        |r| r.get(0),
                    )
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                fts_del
                    .execute(params![rowid])
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                if actor.deleted_at.is_none() && !actor.provenance.revoked {
                    fts_ins
                        .execute(params![
                            rowid,
                            actor.id,
                            actor.content,
                            actor.tags.join(" "),
                            actor.provenance.source_id
                        ])
                        .map_err(|e| HiveError::Storage(e.to_string()))?;
                }
            }
        }
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn delete_engram_hard(&self, id: &str) -> HiveResult<bool> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        tx.execute(
            "DELETE FROM engrams_fts WHERE rowid IN (SELECT rowid FROM engrams WHERE id = ?1)",
            params![id],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        let deleted = tx
            .execute("DELETE FROM engrams WHERE id = ?1", params![id])
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(deleted > 0)
    }

    pub fn fts_contains_engram(&self, id: &str) -> HiveResult<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM engrams_fts WHERE engram_id = ?1",
                params![id],
                |r| r.get(0),
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(count > 0)
    }

    /// Server-side paginated, filtered, full-text searchable inspection across the entire dataset.
    pub fn query_engrams_page(&self, filter: &EngramQueryFilter) -> HiveResult<EngramListPage> {
        let started = std::time::Instant::now();
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;

        let limit = filter.limit.unwrap_or(50).clamp(1, 500);
        let offset = filter.offset.unwrap_or(0);

        let fts_query = filter.q.as_deref().and_then(build_safe_fts5_query);
        let has_fts = fts_query.is_some();

        let mut from_clause = String::from("FROM engrams e");
        if has_fts {
            from_clause.push_str(" JOIN engrams_fts f ON f.rowid = e.rowid");
        }

        let mut where_parts: Vec<String> = Vec::new();
        let mut bind_values: Vec<SqlValue> = Vec::new();

        if let Some(ref fq) = fts_query {
            bind_values.push(SqlValue::Text(fq.clone()));
            where_parts.push(format!("engrams_fts MATCH ?{}", bind_values.len()));
        }
        if !filter.include_deleted {
            where_parts.push("e.deleted_at IS NULL".to_string());
            where_parts.push("e.revoked = 0".to_string());
        }
        if !filter.include_archived {
            where_parts.push("e.tier != 'archived'".to_string());
        }
        if let Some(ref tier) = filter.tier {
            let t = tier.trim().to_ascii_lowercase();
            if !t.is_empty() && t != "all" {
                bind_values.push(SqlValue::Text(t));
                where_parts.push(format!("e.tier = ?{}", bind_values.len()));
            }
        }
        if let Some(ref privacy) = filter.privacy {
            let p = privacy.trim().to_ascii_lowercase();
            if !p.is_empty() && p != "all" {
                bind_values.push(SqlValue::Text(p));
                where_parts.push(format!("e.privacy_tier = ?{}", bind_values.len()));
            }
        }
        if let Some(ref kind) = filter.kind {
            let k = kind.trim().to_ascii_lowercase();
            if !k.is_empty() && k != "all" {
                bind_values.push(SqlValue::Text(k));
                where_parts.push(format!("e.kind = ?{}", bind_values.len()));
            }
        }
        if let Some(q_flag) = filter.quarantined {
            bind_values.push(SqlValue::Integer(if q_flag { 1 } else { 0 }));
            where_parts.push(format!("e.quarantined = ?{}", bind_values.len()));
        }
        if let Some(ref src_id) = filter.source_id {
            if !src_id.trim().is_empty() {
                bind_values.push(SqlValue::Text(src_id.trim().to_string()));
                where_parts.push(format!("e.source_id = ?{}", bind_values.len()));
            }
        }
        if let Some(ref author) = filter.author {
            if !author.trim().is_empty() {
                bind_values.push(SqlValue::Text(author.trim().to_string()));
                where_parts.push(format!("e.author_agent = ?{}", bind_values.len()));
            }
        }
        if let Some(ref tid) = filter.tenant_id {
            if !tid.trim().is_empty() {
                bind_values.push(SqlValue::Text(tid.trim().to_string()));
                where_parts.push(format!("e.tenant_id = ?{}", bind_values.len()));
            }
        }

        let where_sql = if where_parts.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", where_parts.join(" AND "))
        };

        let order_sql = match filter.sort_by.as_deref() {
            Some("created_at") | Some("created_desc") => "ORDER BY e.created_at DESC, e.id ASC",
            Some("created_asc") => "ORDER BY e.created_at ASC, e.id ASC",
            Some("confidence") | Some("q_value") | Some("q_desc") => {
                "ORDER BY e.confidence DESC, e.id ASC"
            }
            Some("q_asc") => "ORDER BY e.confidence ASC, e.id ASC",
            Some("id") => "ORDER BY e.id ASC",
            _ => "ORDER BY e.updated_at DESC, e.id ASC",
        };

        let count_sql = format!("SELECT COUNT(*) {from_clause}{where_sql}");
        let total_matching: i64 = conn
            .query_row(
                &count_sql,
                rusqlite::params_from_iter(bind_values.iter()),
                |r| r.get(0),
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;

        let total_in_store: i64 = if let Some(ref tid) = filter.tenant_id {
            conn.query_row(
                "SELECT COUNT(*) FROM engrams WHERE tenant_id = ?1",
                params![tid.trim()],
                |r| r.get(0),
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?
        } else {
            conn.query_row("SELECT COUNT(*) FROM engrams", [], |r| r.get(0))
                .map_err(|e| HiveError::Storage(e.to_string()))?
        };

        let mut page_binds = bind_values;
        page_binds.push(SqlValue::Integer(limit as i64));
        let limit_idx = page_binds.len();
        page_binds.push(SqlValue::Integer(offset as i64));
        let offset_idx = page_binds.len();

        let select_sql = format!(
            "SELECT e.payload_json {from_clause}{where_sql} {order_sql} LIMIT ?{limit_idx} OFFSET ?{offset_idx}"
        );
        let mut stmt = conn
            .prepare(&select_sql)
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(page_binds.iter()), |r| {
                r.get::<_, String>(0)
            })
            .map_err(|e| HiveError::Storage(e.to_string()))?;

        let mut items = Vec::with_capacity(limit.min(64));
        for r in rows {
            let raw = r.map_err(|e| HiveError::Storage(e.to_string()))?;
            let actor: EngramActor = serde_json::from_str(&raw)?;
            items.push(EngramSummary {
                id: actor.id,
                node_id: actor.node_id,
                tenant_id: actor.tenant_id,
                kind: actor.kind,
                tier: actor.tier,
                tier_locked: actor.tier_locked,
                privacy_tier: actor.privacy_tier,
                content: actor.content,
                tags: actor.tags,
                importance: actor.importance,
                q_value: actor.q_value,
                access_count: actor.access_count,
                corroboration_count: actor.corroboration_count,
                quarantined: actor.quarantined,
                is_active: actor.is_active,
                deleted_at: actor.deleted_at,
                superseded_by: actor.superseded_by,
                created_at: actor.created_at,
                last_activated_at: actor.last_activated_at,
                provenance: actor.provenance,
                edge_count: actor.edges.len(),
            });
        }

        let returned = items.len();
        let total_matching_usize = total_matching.max(0) as usize;
        Ok(EngramListPage {
            items,
            total_matching: total_matching_usize,
            total_in_store: total_in_store.max(0) as usize,
            offset,
            limit,
            has_more: offset.saturating_add(returned) < total_matching_usize,
            query_ms: started.elapsed().as_secs_f64() * 1000.0,
        })
    }

    pub fn load_all_engrams(&self) -> HiveResult<Vec<EngramActor>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json, owner_migration_job_id, tenant_id FROM engrams")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let (s, col_owner, col_tenant) = r.map_err(|e| HiveError::Storage(e.to_string()))?;
            let mut actor: EngramActor = serde_json::from_str(&s)?;
            if actor.owner_migration_job_id.is_none() && col_owner.is_some() {
                actor.owner_migration_job_id = col_owner;
            }
            if let Some(tid) = col_tenant {
                if !tid.trim().is_empty() {
                    actor.tenant_id = tid;
                }
            }
            out.push(actor);
        }
        Ok(out)
    }

    pub fn load_migration_reservations(
        &self,
    ) -> HiveResult<std::collections::HashMap<String, String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT engram_id, job_id FROM migration_id_reservations")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = std::collections::HashMap::new();
        for r in rows {
            let (eid, jid) = r.map_err(|e| HiveError::Storage(e.to_string()))?;
            out.insert(eid, jid);
        }
        Ok(out)
    }

    pub fn save_fl_state(&self, round: u64, theta: &[f32; FEATURE_DIM]) -> HiveResult<()> {
        let json = serde_json::to_string(theta)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO fl_state (id, round, theta_json) VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET round = excluded.round, theta_json = excluded.theta_json",
            params![round as i64, json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_fl_state(&self) -> HiveResult<Option<(u64, [f32; FEATURE_DIM])>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let row: Option<(i64, String)> = conn
            .query_row(
                "SELECT round, theta_json FROM fl_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        match row {
            Some((round, json)) => {
                let theta: [f32; FEATURE_DIM] = serde_json::from_str(&json)?;
                Ok(Some((round.max(0) as u64, theta)))
            }
            None => Ok(None),
        }
    }

    pub fn save_antibody(&self, ab: &DefensiveAntibody) -> HiveResult<()> {
        let json = serde_json::to_string(ab)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO antibodies (id, payload_json) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET payload_json = excluded.payload_json",
            params![ab.antibody_id, json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn save_vaccine(&self, pkg: &VaccinePackage) -> HiveResult<()> {
        let json = serde_json::to_string(pkg)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO vaccines (id, payload_json) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET payload_json = excluded.payload_json",
            params![pkg.vaccine_id, json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_all_antibodies(&self) -> HiveResult<Vec<DefensiveAntibody>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM antibodies")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r.map_err(|e| HiveError::Storage(e.to_string()))?)?);
        }
        Ok(out)
    }

    pub fn load_all_vaccines(&self) -> HiveResult<Vec<VaccinePackage>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM vaccines")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r.map_err(|e| HiveError::Storage(e.to_string()))?)?);
        }
        Ok(out)
    }

    pub fn save_revocation(&self, rev: &VaccineRevocation) -> HiveResult<()> {
        let json = serde_json::to_string(rev)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO revocations (vaccine_id, payload_json) VALUES (?1, ?2)
                 ON CONFLICT(vaccine_id) DO UPDATE SET payload_json = excluded.payload_json",
            params![rev.vaccine_id, json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_all_revocations(&self) -> HiveResult<Vec<VaccineRevocation>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM revocations")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r.map_err(|e| HiveError::Storage(e.to_string()))?)?);
        }
        Ok(out)
    }

    pub fn upsert_peer_record(
        &self,
        node_id: &str,
        public_key_hex: &str,
        reputation: f32,
        trusted: bool,
        shunned: bool,
        endpoint: Option<&str>,
    ) -> HiveResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO peers (node_id, public_key_hex, reputation, trusted, shunned, endpoint)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(node_id) DO UPDATE SET
               public_key_hex = CASE WHEN excluded.public_key_hex != '' THEN excluded.public_key_hex ELSE peers.public_key_hex END,
               reputation = excluded.reputation,
               trusted = excluded.trusted,
               shunned = excluded.shunned,
               endpoint = COALESCE(excluded.endpoint, peers.endpoint)",
            params![
                node_id,
                public_key_hex,
                reputation,
                if trusted { 1 } else { 0 },
                if shunned { 1 } else { 0 },
                endpoint
            ],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_all_peers(&self) -> HiveResult<Vec<(String, String, f32, bool, bool, Option<String>)>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT node_id, public_key_hex, reputation, trusted, shunned, endpoint FROM peers")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f32>(2)?,
                    r.get::<_, i64>(3)? != 0,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| HiveError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn save_stigmergy(&self, stig: &StigmergyField) -> HiveResult<()> {
        // Store compact topic pheromones + waggle board (avoiding tuple-key JSON issues)
        let json = serde_json::json!({
            "topic_pheromones": stig.topic_pheromones,
            "edge_pheromones": stig.edge_pheromones.iter().map(|((a, b), v)| (format!("{a}|{b}"), *v)).collect::<std::collections::HashMap<String, f32>>(),
        })
        .to_string();
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO stigmergy_state (id, payload_json) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET payload_json = excluded.payload_json",
            params![json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_stigmergy(&self) -> HiveResult<Option<StigmergyField>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let raw: Option<String> = conn
            .query_row("SELECT payload_json FROM stigmergy_state WHERE id = 1", [], |r| r.get(0))
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let Some(json) = raw else { return Ok(None); };
        let val: serde_json::Value = serde_json::from_str(&json)?;
        let mut field = StigmergyField::default();
        if let Some(obj) = val.get("topic_pheromones").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let Some(f) = v.as_f64() {
                    field.topic_pheromones.insert(k.clone(), f as f32);
                }
            }
        }
        if let Some(obj) = val.get("edge_pheromones").and_then(|v| v.as_object()) {
            for (k, v) in obj {
                if let (Some((a, b)), Some(f)) = (k.split_once('|'), v.as_f64()) {
                    field.edge_pheromones.insert((a.to_string(), b.to_string()), f as f32);
                }
            }
        }
        Ok(Some(field))
    }

    pub fn save_federation_policy(&self, policy: &FederationPolicy) -> HiveResult<()> {
        let json = serde_json::to_string(policy)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO federation_consent (id, payload_json) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET payload_json = excluded.payload_json",
            params![json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_federation_policy(&self) -> HiveResult<Option<FederationPolicy>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM federation_consent WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    pub fn append_egress_audit(&self, entry: &EgressAuditEntry) -> HiveResult<()> {
        let json = serde_json::to_string(entry)?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let inserted_rows = tx
            .execute(
                "INSERT INTO egress_audit (id, timestamp, payload_json, outcome) VALUES (?1, ?2, ?3, ?4)",
                params![entry.id, entry.timestamp, json, entry.outcome],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        if inserted_rows != 1 {
            return Err(HiveError::Storage(format!(
                "egress_audit append inserted {inserted_rows} rows for id '{}' (expected 1); rolling back transaction",
                entry.id
            )));
        }
        let inc_allowed: i64 = if entry.allowed { 1 } else { 0 };
        let inc_blocked: i64 = if entry.allowed { 0 } else { 1 };
        let inc_bytes: i64 = if entry.allowed { entry.bytes_sent as i64 } else { 0 };
        let stats_updated = tx
            .execute(
                "UPDATE egress_lifetime_stats
                 SET total_events = total_events + 1,
                     allowed_events = allowed_events + ?1,
                     blocked_events = blocked_events + ?2,
                     total_bytes_sent = total_bytes_sent + ?3
                 WHERE id = 1",
                params![inc_allowed, inc_blocked, inc_bytes],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        if stats_updated != 1 {
            return Err(HiveError::Storage(format!(
                "egress_lifetime_stats singleton row missing during append (updated {stats_updated} rows)"
            )));
        }
        // Retain latest 5,000 COMPLETED detail rows while NEVER evicting unfinished (`pending`) entries!
        tx.execute(
            "DELETE FROM egress_audit
             WHERE outcome != 'pending'
               AND id NOT IN (
                   SELECT id FROM egress_audit
                   WHERE outcome != 'pending'
                   ORDER BY timestamp DESC, rowid DESC
                   LIMIT 5000
               )",
            [],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn update_egress_audit_outcome(
        &self,
        id: &str,
        outcome: &str,
        http_status: Option<u16>,
    ) -> HiveResult<()> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM egress_audit WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let Some(raw) = existing else {
            return Err(HiveError::Storage(format!(
                "egress audit record '{id}' not found for outcome update to '{outcome}'"
            )));
        };
        let mut entry: EgressAuditEntry = serde_json::from_str(&raw)?;
        let newly_confirmed_bytes: i64 =
            if outcome == "sent" && entry.outcome != "sent" && entry.allowed {
                entry.bytes_sent as i64
            } else {
                0
            };
        entry.outcome = outcome.to_string();
        entry.http_status = http_status;
        let updated = serde_json::to_string(&entry)?;
        let audit_rows = tx
            .execute(
                "UPDATE egress_audit SET payload_json = ?1, outcome = ?2 WHERE id = ?3",
                params![updated, outcome, id],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        if audit_rows != 1 {
            return Err(HiveError::Storage(format!(
                "egress audit outcome update affected {audit_rows} rows for id '{id}' (expected 1)"
            )));
        }
        if newly_confirmed_bytes > 0 {
            let stats_rows = tx
                .execute(
                    "UPDATE egress_lifetime_stats
                     SET confirmed_bytes_sent = confirmed_bytes_sent + ?1
                     WHERE id = 1",
                    params![newly_confirmed_bytes],
                )
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            if stats_rows != 1 {
                return Err(HiveError::Storage(format!(
                    "egress_lifetime_stats singleton row missing during confirmed_bytes_sent update (updated {stats_rows} rows)"
                )));
            }
        }
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_egress_lifetime_stats(&self) -> HiveResult<EgressLifetimeStats> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let row = conn
            .query_row(
                "SELECT total_events, allowed_events, blocked_events, total_bytes_sent, confirmed_bytes_sent
                 FROM egress_lifetime_stats WHERE id = 1",
                [],
                |r| {
                    Ok(EgressLifetimeStats {
                        total_events: r.get::<_, i64>(0)?.max(0) as u64,
                        allowed_events: r.get::<_, i64>(1)?.max(0) as u64,
                        blocked_events: r.get::<_, i64>(2)?.max(0) as u64,
                        total_bytes_sent: r.get::<_, i64>(3)?.max(0) as u64,
                        confirmed_bytes_sent: r.get::<_, i64>(4)?.max(0) as u64,
                    })
                },
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(row.unwrap_or_default())
    }

    pub fn load_recent_egress_audit(&self, limit: usize) -> HiveResult<Vec<EgressAuditEntry>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM egress_audit ORDER BY timestamp DESC, rowid DESC LIMIT ?1")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 5000) as i64], |r| r.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r.map_err(|e| HiveError::Storage(e.to_string()))?)?);
        }
        Ok(out)
    }

    /// Loads up to `limit` most-recent egress audit rows scoped strictly to `tenant_id` BEFORE
    /// applying the page limit, returning `(entries, total_matching_in_ledger)` so pagination and
    /// `truncated` are accurate even under heavy sibling-tenant traffic (N7).
    pub fn load_recent_egress_audit_for_tenant(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> HiveResult<(Vec<EgressAuditEntry>, usize)> {
        let cap = limit.clamp(1, 5000);
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM egress_audit ORDER BY timestamp DESC, rowid DESC")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        let mut total_matching = 0usize;
        for r in rows {
            let entry: EgressAuditEntry =
                serde_json::from_str(&r.map_err(|e| HiveError::Storage(e.to_string()))?)?;
            if entry.tenant_id.as_deref() == Some(tenant_id) {
                total_matching += 1;
                if out.len() < cap {
                    out.push(entry);
                }
            }
        }
        Ok((out, total_matching))
    }

    /// Executes SQLite's native Online Backup API into `dest_path`, yielding a transactionally
    /// consistent, WAL-safe snapshot even while readers and writers are active.
    pub fn online_backup_to(&self, dest_path: impl AsRef<Path>) -> HiveResult<()> {
        let src = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut dst = Connection::open(dest_path).map_err(|e| HiveError::Storage(e.to_string()))?;
        {
            let backup = rusqlite::backup::Backup::new(&src, &mut dst)
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            backup
                .run_to_completion(128, std::time::Duration::from_millis(5), None)
                .map_err(|e| HiveError::Storage(e.to_string()))?;
        }
        let integrity: String = dst
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        if integrity.trim().to_ascii_lowercase() != "ok" {
            return Err(HiveError::Storage(format!(
                "backup integrity_check failed: {integrity}"
            )));
        }
        Ok(())
    }

    pub fn append_mutation_audit(&self, entry: &MemoryMutationAudit) -> HiveResult<()> {
        let json = serde_json::to_string(entry)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO memory_mutation_audit (id, timestamp, engram_id, action, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                entry.id,
                entry.timestamp,
                entry.engram_id,
                entry.action,
                json
            ],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_mutation_audit(
        &self,
        engram_id: Option<&str>,
        limit: usize,
    ) -> HiveResult<Vec<MemoryMutationAudit>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let capped = limit.clamp(1, 5000) as i64;
        let mut out = Vec::new();
        if let Some(eid) = engram_id {
            let mut stmt = conn
                .prepare(
                    "SELECT payload_json FROM memory_mutation_audit
                     WHERE engram_id = ?1
                     ORDER BY timestamp DESC, rowid DESC
                     LIMIT ?2",
                )
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![eid, capped], |r| r.get::<_, String>(0))
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            for r in rows {
                out.push(serde_json::from_str(
                    &r.map_err(|e| HiveError::Storage(e.to_string()))?,
                )?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT payload_json FROM memory_mutation_audit
                     ORDER BY timestamp DESC, rowid DESC
                     LIMIT ?1",
                )
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![capped], |r| r.get::<_, String>(0))
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            for r in rows {
                out.push(serde_json::from_str(
                    &r.map_err(|e| HiveError::Storage(e.to_string()))?,
                )?);
            }
        }
        Ok(out)
    }

    pub fn upsert_contradiction(&self, item: &ContradictionResolution) -> HiveResult<()> {
        let json = serde_json::to_string(item)?;
        let updated_at = item.resolved_at.unwrap_or(item.detected_at);
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO contradiction_resolutions (id, status, updated_at, payload_json, tenant_id)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               status = excluded.status,
               updated_at = excluded.updated_at,
               payload_json = excluded.payload_json,
               tenant_id = excluded.tenant_id",
            params![item.id, item.status.as_str(), updated_at, json, item.tenant_id],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn delete_contradiction(&self, id: &str) -> HiveResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute("DELETE FROM contradiction_resolutions WHERE id = ?1", params![id])
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_all_contradictions(&self) -> HiveResult<Vec<ContradictionResolution>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM contradiction_resolutions ORDER BY updated_at DESC")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(
                &r.map_err(|e| HiveError::Storage(e.to_string()))?,
            )?);
        }
        Ok(out)
    }

    pub fn save_revoked_source(&self, rec: &SourceRevocationRecord) -> HiveResult<()> {
        let json = serde_json::to_string(rec)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO revoked_sources (tenant_id, source_id, revoked_at, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(tenant_id, source_id) DO UPDATE SET
               revoked_at = excluded.revoked_at,
               payload_json = excluded.payload_json",
            params![rec.tenant_id, rec.source_id, rec.revoked_at, json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_all_revoked_sources(&self) -> HiveResult<Vec<SourceRevocationRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM revoked_sources ORDER BY revoked_at DESC")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(
                &r.map_err(|e| HiveError::Storage(e.to_string()))?,
            )?);
        }
        Ok(out)
    }

    pub fn upsert_usage_telemetry(&self, rec: &UsageTelemetryRecord) -> HiveResult<()> {
        let json = serde_json::to_string(rec)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO usage_telemetry (tenant_id, task_id, arm, timestamp, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(tenant_id, task_id, arm) DO UPDATE SET
               timestamp = excluded.timestamp,
               payload_json = excluded.payload_json",
            params![rec.tenant_id, rec.task_id, rec.arm, rec.timestamp, json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_all_usage_telemetry(&self) -> HiveResult<Vec<UsageTelemetryRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM usage_telemetry ORDER BY timestamp ASC")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(
                &r.map_err(|e| HiveError::Storage(e.to_string()))?,
            )?);
        }
        Ok(out)
    }

    pub fn upsert_migration_job(&self, job: &MigrationJobRecord) -> HiveResult<()> {
        let json = serde_json::to_string(job)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO migration_jobs (tenant_id, job_id, updated_at, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(tenant_id, job_id) DO UPDATE SET
               updated_at = excluded.updated_at,
               payload_json = excluded.payload_json",
            params![job.tenant_id, job.job_id, job.updated_at, json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_all_migration_jobs(&self) -> HiveResult<Vec<MigrationJobRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM migration_jobs ORDER BY updated_at DESC")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(
                &r.map_err(|e| HiveError::Storage(e.to_string()))?,
            )?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // v1.2.1 Single-Transaction Atomic Commercial Persistence Helpers
    // -------------------------------------------------------------------------

    fn upsert_engram_in_tx(tx: &rusqlite::Transaction<'_>, actor: &EngramActor) -> HiveResult<()> {
        let json = serde_json::to_string(actor)?;
        let rowid: i64 = tx
            .query_row(
                "INSERT INTO engrams (
                     id, payload_json, tier, is_active, updated_at,
                     kind, privacy_tier, quarantined, pinned, deleted_at,
                     revoked, superseded_by, source_id, source_type, author_agent, confidence, created_at,
                     owner_migration_job_id, tenant_id,
                     valid_from, valid_to, recorded_at, invalidated_at, vault_rel_path
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)
                 ON CONFLICT(id) DO UPDATE SET
                   payload_json = excluded.payload_json,
                   tier = excluded.tier,
                   is_active = excluded.is_active,
                   updated_at = excluded.updated_at,
                   kind = excluded.kind,
                   privacy_tier = excluded.privacy_tier,
                   quarantined = excluded.quarantined,
                   pinned = excluded.pinned,
                   deleted_at = excluded.deleted_at,
                   revoked = excluded.revoked,
                   superseded_by = excluded.superseded_by,
                   source_id = excluded.source_id,
                   source_type = excluded.source_type,
                   author_agent = excluded.author_agent,
                   confidence = excluded.confidence,
                   created_at = excluded.created_at,
                   owner_migration_job_id = excluded.owner_migration_job_id,
                   tenant_id = excluded.tenant_id,
                   valid_from = excluded.valid_from,
                   valid_to = excluded.valid_to,
                   recorded_at = excluded.recorded_at,
                   invalidated_at = excluded.invalidated_at,
                   vault_rel_path = excluded.vault_rel_path
                 RETURNING rowid",
                params![
                    actor.id,
                    json,
                    actor.tier.as_str(),
                    if actor.is_active { 1 } else { 0 },
                    actor.last_activated_at,
                    actor.kind.as_str(),
                    actor.privacy_tier.as_str(),
                    if actor.quarantined { 1 } else { 0 },
                    if actor.tier_locked { 1 } else { 0 },
                    actor.deleted_at,
                    if actor.provenance.revoked { 1 } else { 0 },
                    actor.superseded_by,
                    actor.provenance.source_id,
                    actor.provenance.source_type.as_str(),
                    actor.provenance.author_agent,
                    actor.q_value as f64,
                    actor.created_at,
                    actor.owner_migration_job_id,
                    actor.tenant_id,
                    actor.valid_from,
                    actor.valid_to,
                    actor.effective_recorded_at(),
                    actor.invalidated_at,
                    actor.vault_rel_path
                ],
                |r| r.get(0),
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        tx.execute("DELETE FROM engrams_fts WHERE rowid = ?1", params![rowid])
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        if actor.deleted_at.is_none() && !actor.provenance.revoked {
            tx.execute(
                "INSERT INTO engrams_fts (rowid, engram_id, content, tags, source_id)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    rowid,
                    actor.id,
                    actor.content,
                    actor.tags.join(" "),
                    actor.provenance.source_id
                ],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    /// Strict INSERT-ONLY migration record persistence (B10 ownership isolation):
    /// Verifies inside the active SQLite transaction that (1) `actor.owner_migration_job_id`
    /// matches `expected_job_id`, (2) `actor.id` is NOT already present in `engrams`, and
    /// (3) `actor.id` is NOT reserved by any different active migration job, then performs a
    /// plain `INSERT INTO engrams` (NO `ON CONFLICT DO UPDATE`) so a migration can NEVER silently
    /// overwrite another job's or non-migration record.
    fn insert_new_migration_engram_in_tx(
        tx: &rusqlite::Transaction<'_>,
        actor: &EngramActor,
        expected_job_id: &str,
    ) -> HiveResult<()> {
        if actor.owner_migration_job_id.as_deref() != Some(expected_job_id) {
            return Err(HiveError::Security(format!(
                "migration insert rejected for engram '{}': owner_migration_job_id ({:?}) != job '{}'",
                actor.id, actor.owner_migration_job_id, expected_job_id
            )));
        }
        let existing_owner: Option<Option<String>> = tx
            .query_row(
                "SELECT owner_migration_job_id FROM engrams WHERE id = ?1",
                params![actor.id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        if let Some(owner) = existing_owner {
            return Err(HiveError::InvalidTransition(format!(
                "migration job '{expected_job_id}' refused overwrite of occupied destination engram ID '{}' (current owner: '{}')",
                actor.id,
                owner.as_deref().unwrap_or("non_migration")
            )));
        }
        let reserved_by: Option<String> = tx
            .query_row(
                "SELECT job_id FROM migration_id_reservations WHERE engram_id = ?1",
                params![actor.id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let expected_res_key = migration_job_map_key(&actor.tenant_id, expected_job_id);
        if let Some(holder) = reserved_by {
            let legacy_match = actor.tenant_id == crate::enterprise_types::DEFAULT_TENANT_ID
                && holder == expected_job_id;
            if holder != expected_res_key && !legacy_match {
                return Err(HiveError::InvalidTransition(format!(
                    "migration job '{expected_job_id}' cannot claim destination engram ID '{}' reserved by active job '{holder}'",
                    actor.id
                )));
            }
        }

        let json = serde_json::to_string(actor)?;
        let rowid: i64 = tx
            .query_row(
                "INSERT INTO engrams (
                     id, payload_json, tier, is_active, updated_at,
                     kind, privacy_tier, quarantined, pinned, deleted_at,
                     revoked, superseded_by, source_id, source_type, author_agent, confidence, created_at,
                     owner_migration_job_id, tenant_id
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
                 RETURNING rowid",
                params![
                    actor.id,
                    json,
                    actor.tier.as_str(),
                    if actor.is_active { 1 } else { 0 },
                    actor.last_activated_at,
                    actor.kind.as_str(),
                    actor.privacy_tier.as_str(),
                    if actor.quarantined { 1 } else { 0 },
                    if actor.tier_locked { 1 } else { 0 },
                    actor.deleted_at,
                    if actor.provenance.revoked { 1 } else { 0 },
                    actor.superseded_by,
                    actor.provenance.source_id,
                    actor.provenance.source_type.as_str(),
                    actor.provenance.author_agent,
                    actor.q_value as f64,
                    actor.created_at,
                    actor.owner_migration_job_id,
                    actor.tenant_id
                ],
                |r| r.get(0),
            )
            .map_err(|e| {
                HiveError::InvalidTransition(format!(
                    "insert-only migration persistence failed for '{}': {e}",
                    actor.id
                ))
            })?;
        if actor.deleted_at.is_none() && !actor.provenance.revoked {
            tx.execute(
                "INSERT INTO engrams_fts (rowid, engram_id, content, tags, source_id)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    rowid,
                    actor.id,
                    actor.content,
                    actor.tags.join(" "),
                    actor.provenance.source_id
                ],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    fn delete_engram_hard_in_tx(tx: &rusqlite::Transaction<'_>, id: &str) -> HiveResult<bool> {
        tx.execute(
            "DELETE FROM engrams_fts WHERE rowid IN (SELECT rowid FROM engrams WHERE id = ?1)",
            params![id],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        let deleted = tx
            .execute("DELETE FROM engrams WHERE id = ?1", params![id])
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(deleted > 0)
    }

    fn append_mutation_audit_in_tx(
        tx: &rusqlite::Transaction<'_>,
        entry: &MemoryMutationAudit,
    ) -> HiveResult<()> {
        let json = serde_json::to_string(entry)?;
        tx.execute(
            "INSERT INTO memory_mutation_audit (id, timestamp, engram_id, action, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                entry.id,
                entry.timestamp,
                entry.engram_id,
                entry.action,
                json
            ],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    fn upsert_contradiction_in_tx(
        tx: &rusqlite::Transaction<'_>,
        item: &ContradictionResolution,
    ) -> HiveResult<()> {
        let json = serde_json::to_string(item)?;
        let updated_at = item.resolved_at.unwrap_or(item.detected_at);
        tx.execute(
            "INSERT INTO contradiction_resolutions (id, status, updated_at, payload_json, tenant_id)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               status = excluded.status,
               updated_at = excluded.updated_at,
               payload_json = excluded.payload_json,
               tenant_id = excluded.tenant_id",
            params![item.id, item.status.as_str(), updated_at, json, item.tenant_id],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    fn upsert_migration_job_in_tx(
        tx: &rusqlite::Transaction<'_>,
        job: &MigrationJobRecord,
    ) -> HiveResult<()> {
        let json = serde_json::to_string(job)?;
        tx.execute(
            "INSERT INTO migration_jobs (tenant_id, job_id, updated_at, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(tenant_id, job_id) DO UPDATE SET
               updated_at = excluded.updated_at,
               payload_json = excluded.payload_json",
            params![job.tenant_id, job.job_id, job.updated_at, json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Atomically updates all surviving neighbor actors, deletes the target engram from SQLite + FTS5,
    /// and appends the mutation audit entry in one transaction (B11 closure).
    pub fn hard_delete_engram_atomic(
        &self,
        id: &str,
        updated_neighbors: &[&EngramActor],
        audit: &MemoryMutationAudit,
    ) -> HiveResult<bool> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        for neighbor in updated_neighbors {
            Self::upsert_engram_in_tx(&tx, neighbor)?;
        }
        let deleted = Self::delete_engram_hard_in_tx(&tx, id)?;
        if !deleted {
            return Err(HiveError::Storage(format!(
                "hard_delete_engram_atomic: target engram '{id}' matched 0 rows in SQLite"
            )));
        }
        Self::append_mutation_audit_in_tx(&tx, audit)?;
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(deleted)
    }

    /// Loads every persisted primary engram ID and every FTS5 engram_id in one locked read
    /// for exhaustive (zero-sampling) secondary-index verification (B09 closure).
    pub fn load_all_engram_ids_and_fts_ids(
        &self,
    ) -> HiveResult<(std::collections::HashSet<String>, std::collections::HashSet<String>)> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut primary = std::collections::HashSet::new();
        {
            let mut stmt = conn
                .prepare("SELECT id FROM engrams")
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            for r in rows {
                primary.insert(r.map_err(|e| HiveError::Storage(e.to_string()))?);
            }
        }
        let mut fts = std::collections::HashSet::new();
        {
            let mut stmt = conn
                .prepare("SELECT engram_id FROM engrams_fts")
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            for r in rows {
                fts.insert(r.map_err(|e| HiveError::Storage(e.to_string()))?);
            }
        }
        Ok((primary, fts))
    }

    /// Atomically persists contradiction resolution updates (parent/merged engrams + contradiction row + audits)
    /// in a single SQLite transaction so any persistence fault rolls back completely (B07/B08 closure).
    pub fn persist_contradiction_resolution_atomic(
        &self,
        updated_engrams: &[&EngramActor],
        contradiction: &ContradictionResolution,
        audits: &[MemoryMutationAudit],
    ) -> HiveResult<()> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        for actor in updated_engrams {
            Self::upsert_engram_in_tx(&tx, actor)?;
        }
        Self::upsert_contradiction_in_tx(&tx, contradiction)?;
        for audit in audits {
            Self::append_mutation_audit_in_tx(&tx, audit)?;
        }
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Atomically persists source revocation record, all redacted primary + derived engrams (and FTS5 purge),
    /// and mutation audit records in a single SQLite transaction (B05 closure).
    pub fn persist_revocation_atomic(
        &self,
        rec: &SourceRevocationRecord,
        updated_engrams: &[&EngramActor],
        audits: &[MemoryMutationAudit],
    ) -> HiveResult<()> {
        let rec_json = serde_json::to_string(rec)?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO revoked_sources (tenant_id, source_id, revoked_at, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(tenant_id, source_id) DO UPDATE SET
               revoked_at = excluded.revoked_at,
               payload_json = excluded.payload_json",
            params![rec.tenant_id, rec.source_id, rec.revoked_at, rec_json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        for actor in updated_engrams {
            Self::upsert_engram_in_tx(&tx, actor)?;
        }
        for audit in audits {
            Self::append_mutation_audit_in_tx(&tx, audit)?;
        }
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Atomically persists a migration batch (durable destination-ID reservations + insert-only
    /// owned engrams + FTS5 + contradictions + job progress + reservation release on completion)
    /// in a single SQLite transaction (B09/B10 closure).
    pub fn persist_migration_batch_atomic(
        &self,
        actors: &[&EngramActor],
        contradictions: &[&ContradictionResolution],
        job: &MigrationJobRecord,
        reserve_ids: &[String],
        release_reservations_on_complete: bool,
    ) -> HiveResult<()> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let res_key = migration_job_map_key(&job.tenant_id, &job.job_id);
        let legacy_default = job.tenant_id == crate::enterprise_types::DEFAULT_TENANT_ID;
        for rid in reserve_ids {
            let existing_owner: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT tenant_id, owner_migration_job_id FROM engrams WHERE id = ?1",
                    params![rid],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                )
                .optional()
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            if let Some((owner_tid, owner)) = existing_owner {
                if owner_tid != job.tenant_id || owner.as_deref() != Some(job.job_id.as_str()) {
                    return Err(HiveError::InvalidTransition(format!(
                        "migration job '{}' cannot reserve already-occupied engram ID '{}' (owner: '{}')",
                        job.job_id,
                        rid,
                        owner.as_deref().unwrap_or("non_migration")
                    )));
                }
            }
            let existing_holder: Option<String> = tx
                .query_row(
                    "SELECT job_id FROM migration_id_reservations WHERE engram_id = ?1",
                    params![rid],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            match existing_holder {
                Some(holder)
                    if holder != res_key && !(legacy_default && holder == job.job_id) =>
                {
                    return Err(HiveError::InvalidTransition(format!(
                        "migration job '{}' cannot reserve engram ID '{}' already reserved by active job '{holder}'",
                        job.job_id, rid
                    )));
                }
                Some(_) => {}
                None => {
                    tx.execute(
                        "INSERT INTO migration_id_reservations (engram_id, job_id, created_at)
                         VALUES (?1, ?2, ?3)",
                        params![rid, res_key, job.created_at],
                    )
                    .map_err(|e| {
                        HiveError::InvalidTransition(format!(
                            "failed reserving destination engram ID '{}' for job '{}': {e}",
                            rid, job.job_id
                        ))
                    })?;
                }
            }
        }
        for actor in actors {
            Self::insert_new_migration_engram_in_tx(&tx, actor, &job.job_id)?;
        }
        for c in contradictions {
            Self::upsert_contradiction_in_tx(&tx, c)?;
        }
        Self::upsert_migration_job_in_tx(&tx, job)?;
        if release_reservations_on_complete {
            if legacy_default {
                tx.execute(
                    "DELETE FROM migration_id_reservations WHERE job_id = ?1 OR job_id = ?2",
                    params![res_key, job.job_id],
                )
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            } else {
                tx.execute(
                    "DELETE FROM migration_id_reservations WHERE job_id = ?1",
                    params![res_key],
                )
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            }
        }
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Atomically rolls back a migration job across SQLite, FTS5, surviving graph references,
    /// imported contradictions, destination-ID reservations, job status, and audit trail in one
    /// transaction after verifying exclusive `tenant_id == job.tenant_id && owner_migration_job_id == job.job_id`
    /// ownership on every existing target engram (B09/B10/N4 closure).
    pub fn rollback_migration_atomic(
        &self,
        delete_engram_ids: &[String],
        updated_survivors: &[&EngramActor],
        delete_contradiction_ids: &[String],
        job: &MigrationJobRecord,
        audit: &MemoryMutationAudit,
    ) -> HiveResult<()> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let res_key = migration_job_map_key(&job.tenant_id, &job.job_id);
        let legacy_default = job.tenant_id == crate::enterprise_types::DEFAULT_TENANT_ID;
        // Verify exclusive tenant + job ownership in SQLite BEFORE modifying or deleting any row!
        for eid in delete_engram_ids {
            let owner_opt: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT tenant_id, owner_migration_job_id FROM engrams WHERE id = ?1",
                    params![eid],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                )
                .optional()
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            if let Some((row_tid, owner)) = owner_opt {
                if row_tid != job.tenant_id || owner.as_deref() != Some(job.job_id.as_str()) {
                    return Err(HiveError::Security(format!(
                        "refused migration rollback for job '{}': engram '{}' is owned by '{}' rather than '{}'",
                        job.job_id,
                        eid,
                        owner.as_deref().unwrap_or("non_migration"),
                        job.job_id
                    )));
                }
            }
        }
        for survivor in updated_survivors {
            Self::upsert_engram_in_tx(&tx, survivor)?;
        }
        for eid in delete_engram_ids {
            Self::delete_engram_hard_in_tx(&tx, eid)?;
        }
        for cid in delete_contradiction_ids {
            tx.execute(
                "DELETE FROM contradiction_resolutions WHERE id = ?1 AND tenant_id = ?2",
                params![cid, job.tenant_id],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        }
        if legacy_default {
            tx.execute(
                "DELETE FROM migration_id_reservations WHERE job_id = ?1 OR job_id = ?2",
                params![res_key, job.job_id],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        } else {
            tx.execute(
                "DELETE FROM migration_id_reservations WHERE job_id = ?1",
                params![res_key],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        }
        Self::upsert_migration_job_in_tx(&tx, job)?;
        Self::append_mutation_audit_in_tx(&tx, audit)?;
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }
}

/// Converts arbitrary user search text into a safe, injection-proof FTS5 prefix query.
fn build_safe_fts5_query(raw: &str) -> Option<String> {
    let tokens: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
        .take(12)
        .map(|tok| format!("\"{}\"*", tok.replace('"', "")))
        .collect();
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" AND "))
    }
}

/// Non-destructive entry extracted from an existing `memory-system` SQLite `memory_entries` DB
/// or `MEMORY.md` file.
#[derive(Debug, Clone)]
pub struct ImportedMemoryEntry {
    pub content: String,
    pub kind: MemoryKind,
    pub tier: MemoryTier,
    pub privacy_tier: PrivacyTier,
    pub importance: u8,
    pub is_active: bool,
    pub tags: Vec<String>,
}

/// Reads entries strictly read-only from a `memory-system` SQLite database (`data/memory.db`).
pub fn read_memory_system_db(path: impl AsRef<Path>) -> HiveResult<Vec<ImportedMemoryEntry>> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| HiveError::Storage(e.to_string()))?;
    let mut stmt = conn
        .prepare(
            "SELECT content, COALESCE(entry_type, 'fact'), COALESCE(importance, 5), COALESCE(is_active, 1)
             FROM memory_entries",
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
    let rows = stmt
        .query_map([], |row| {
            let content: String = row.get(0)?;
            let entry_type: String = row.get(1)?;
            let importance: i64 = row.get(2)?;
            let is_active: i64 = row.get(3)?;
            Ok((content, entry_type, importance, is_active))
        })
        .map_err(|e| HiveError::Storage(e.to_string()))?;

    let mut out = Vec::new();
    for r in rows {
        let (content, entry_type, imp_raw, active_raw) =
            r.map_err(|e| HiveError::Storage(e.to_string()))?;
        let importance = imp_raw.clamp(1, 10) as u8;
        let is_active = active_raw != 0;
        let tier = if !is_active {
            MemoryTier::Archived
        } else if importance == 10 {
            MemoryTier::Perm
        } else if importance >= 7 {
            MemoryTier::Long
        } else if importance >= 4 {
            MemoryTier::Medium
        } else {
            MemoryTier::Short
        };
        out.push(ImportedMemoryEntry {
            content,
            kind: MemoryKind::from_str_lossy(&entry_type),
            tier,
            // Strict default: imported personal entries stay LocalOnly unless explicitly promoted
            privacy_tier: PrivacyTier::LocalOnly,
            importance,
            is_active,
            tags: vec!["imported:memory-system".into(), entry_type],
        });
    }
    Ok(out)
}

/// Parses curated bullet points from a `memory-system` `MEMORY.md` file into `Perm`/`Long` entries.
pub fn parse_memory_md(markdown: &str) -> Vec<ImportedMemoryEntry> {
    let mut section = "fact".to_string();
    let mut out = Vec::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if let Some(heading) = trimmed.strip_prefix("## ") {
            section = heading.trim().to_ascii_lowercase();
            continue;
        }
        if let Some(bullet) = trimmed.strip_prefix("- ") {
            let text = bullet.trim();
            if text.is_empty() || (text.starts_with('(') && text.ends_with(')')) {
                continue;
            }
            let kind = if section.contains("preference") {
                MemoryKind::Preference
            } else if section.contains("learned") || section.contains("behavior") {
                MemoryKind::Insight
            } else if section.contains("project") {
                MemoryKind::Task
            } else {
                MemoryKind::Fact
            };
            out.push(ImportedMemoryEntry {
                content: text.to_string(),
                kind,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::LocalOnly,
                importance: 10,
                is_active: true,
                tags: vec!["imported:MEMORY.md".into(), section.clone()],
            });
        }
    }
    out
}

/// Renders `Perm` and top `Long` engrams back into clean `MEMORY.md` format.
pub fn render_memory_md(engrams: &[&EngramActor]) -> String {
    let mut prefs = Vec::new();
    let mut facts = Vec::new();
    let mut learned = Vec::new();
    let mut tasks = Vec::new();

    for e in engrams {
        if !e.is_active || e.quarantined {
            continue;
        }
        if e.tier != MemoryTier::Perm && e.tier != MemoryTier::Long {
            continue;
        }
        match e.kind {
            MemoryKind::Preference => prefs.push(e.content.as_str()),
            MemoryKind::Insight | MemoryKind::Procedural => learned.push(e.content.as_str()),
            MemoryKind::Task => tasks.push(e.content.as_str()),
            _ => facts.push(e.content.as_str()),
        }
    }

    let fmt_list = |items: &[&str]| -> String {
        if items.is_empty() {
            "- (None yet)".to_string()
        } else {
            items
                .iter()
                .map(|s| format!("- {s}"))
                .collect::<Vec<_>>()
                .join("\n")
        }
    };

    format!(
        "# Persistent Memory (Synced from HIVE MIND)\n\n\
         > Curated `Perm` and `Long` engrams mirrored from sovereign HiveNode.\n\n\
         ## User Preferences\n\n{}\n\n\
         ## Key Facts\n\n{}\n\n\
         ## Learned Behaviors\n\n{}\n\n\
         ## Current Projects\n\n{}\n",
        fmt_list(&prefs),
        fmt_list(&facts),
        fmt_list(&learned),
        fmt_list(&tasks),
    )
}

impl HiveStore {
    pub fn upsert_cortex_inbox_item(&self, item: &crate::inbox::InboxItem) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        let engram_ids_json = serde_json::to_string(&item.engram_ids)?;
        let payload_json = serde_json::to_string(&item.payload)?;
        conn.execute(
            "INSERT INTO cortex_inbox_items (
                 tenant_id, id, category, status, title, summary, confidence,
                 engram_ids_json, evidence_sha256, payload_json,
                 created_at, updated_at, snoozed_until, decided_by, decided_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(tenant_id, id) DO UPDATE SET
                 category = excluded.category,
                 status = excluded.status,
                 title = excluded.title,
                 summary = excluded.summary,
                 confidence = excluded.confidence,
                 engram_ids_json = excluded.engram_ids_json,
                 evidence_sha256 = excluded.evidence_sha256,
                 payload_json = excluded.payload_json,
                 updated_at = excluded.updated_at,
                 snoozed_until = excluded.snoozed_until,
                 decided_by = excluded.decided_by,
                 decided_at = excluded.decided_at",
            params![
                item.tenant_id,
                item.id,
                item.category,
                item.status,
                item.title,
                item.summary,
                item.confidence,
                engram_ids_json,
                item.evidence_sha256,
                payload_json,
                item.created_at,
                item.updated_at,
                item.snoozed_until,
                item.decided_by,
                item.decided_at,
            ],
        )?;
        Ok(())
    }

    pub fn load_cortex_inbox_items(&self) -> HiveResult<Vec<crate::inbox::InboxItem>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT tenant_id, id, category, status, title, summary, confidence,
                    engram_ids_json, evidence_sha256, payload_json,
                    created_at, updated_at, snoozed_until, decided_by, decided_at
             FROM cortex_inbox_items",
        )?;
        let rows = stmt.query_map([], |r| {
            let tenant_id: String = r.get(0)?;
            let id: String = r.get(1)?;
            let category: String = r.get(2)?;
            let status: String = r.get(3)?;
            let title: String = r.get(4)?;
            let summary: String = r.get(5)?;
            let confidence: f64 = r.get(6)?;
            let engram_ids_json: String = r.get(7)?;
            let evidence_sha256: String = r.get(8)?;
            let payload_json: String = r.get(9)?;
            let created_at: i64 = r.get(10)?;
            let updated_at: i64 = r.get(11)?;
            let snoozed_until: Option<i64> = r.get(12)?;
            let decided_by: Option<String> = r.get(13)?;
            let decided_at: Option<i64> = r.get(14)?;
            let engram_ids: Vec<String> =
                serde_json::from_str(&engram_ids_json).unwrap_or_default();
            let payload: serde_json::Value =
                serde_json::from_str(&payload_json).unwrap_or(serde_json::json!({}));
            Ok(crate::inbox::InboxItem {
                id,
                tenant_id,
                allowed_actions: crate::inbox::allowed_actions_for_category(&category),
                category,
                status,
                title,
                summary,
                confidence,
                created_at,
                updated_at,
                snoozed_until,
                engram_ids,
                evidence_sha256,
                payload,
                decided_by,
                decided_at,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_cortex_vault_link(
        &self,
        tenant_id: &str,
        engram_id: &str,
        vault_path: &str,
        content_sha256: &str,
        last_synced_at: i64,
    ) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO cortex_vault_links (tenant_id, engram_id, vault_path, content_sha256, last_synced_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(tenant_id, engram_id) DO UPDATE SET
                 vault_path = excluded.vault_path,
                 content_sha256 = excluded.content_sha256,
                 last_synced_at = excluded.last_synced_at",
            params![tenant_id, engram_id, vault_path, content_sha256, last_synced_at],
        )?;
        Ok(())
    }

    pub fn load_cortex_vault_links(
        &self,
        tenant_scope: Option<&str>,
    ) -> HiveResult<std::collections::HashMap<String, String>> {
        let conn = self.lock_conn()?;
        let mut map = std::collections::HashMap::new();
        if let Some(tid) = tenant_scope {
            let mut stmt = conn.prepare(
                "SELECT engram_id, vault_path FROM cortex_vault_links WHERE tenant_id = ?1",
            )?;
            let rows = stmt.query_map(params![tid], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for r in rows {
                let (k, v) = r?;
                map.insert(k, v);
            }
        } else {
            let mut stmt = conn.prepare("SELECT engram_id, vault_path FROM cortex_vault_links")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for r in rows {
                let (k, v) = r?;
                map.insert(k, v);
            }
        }
        Ok(map)
    }

    pub fn upsert_cortex_serendipity_bridge(
        &self,
        tenant_id: &str,
        bridge: &crate::serendipity::SerendipityBridge,
        created_at: i64,
    ) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        let payload_json = serde_json::to_string(bridge)?;
        conn.execute(
            "INSERT INTO cortex_serendipity_bridges (
                 tenant_id, id, mode, score, graph_distance, payload_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(tenant_id, id) DO UPDATE SET
                 mode = excluded.mode,
                 score = excluded.score,
                 graph_distance = excluded.graph_distance,
                 payload_json = excluded.payload_json,
                 created_at = excluded.created_at",
            params![
                tenant_id,
                bridge.id,
                bridge.mode,
                bridge.score,
                bridge.graph_distance as i64,
                payload_json,
                created_at,
            ],
        )?;
        Ok(())
    }

    pub fn insert_self_improve_cycle(
        &self,
        rec: &crate::self_improve::SelfImproveCycleRecord,
    ) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        let payload_json = serde_json::to_string(rec)?;
        conn.execute(
            "INSERT OR REPLACE INTO self_improve_cycles (tenant_id, id, timestamp, payload_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![rec.tenant_id, rec.id, rec.timestamp, payload_json],
        )?;
        Ok(())
    }

    pub fn load_self_improve_cycles(
        &self,
    ) -> HiveResult<Vec<crate::self_improve::SelfImproveCycleRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT payload_json FROM self_improve_cycles ORDER BY timestamp ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(rec) = serde_json::from_str(&row?) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn upsert_reuse_tracker(
        &self,
        tenant_id: &str,
        task_key: &str,
        count: u64,
        updated_at: i64,
    ) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO reuse_tracker (tenant_id, task_key, count, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(tenant_id, task_key) DO UPDATE SET
                 count = excluded.count,
                 updated_at = excluded.updated_at",
            params![tenant_id, task_key, count as i64, updated_at],
        )?;
        Ok(())
    }

    pub fn load_reuse_tracker(&self) -> HiveResult<std::collections::HashMap<String, u64>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT task_key, count FROM reuse_tracker")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut map = std::collections::HashMap::new();
        for row in rows {
            let (k, c) = row?;
            let entry = map.entry(k).or_insert(0u64);
            *entry = (*entry).max(c.max(0) as u64);
        }
        Ok(map)
    }

    pub fn insert_self_improve_undo(
        &self,
        entry: &crate::self_improve::UndoArchiveEntry,
    ) -> HiveResult<()> {
        let conn = self.lock_conn()?;
        let payload_json = serde_json::to_string(entry)?;
        conn.execute(
            "INSERT OR REPLACE INTO self_improve_undo_archive (tenant_id, id, created_at, payload_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![entry.tenant_id, entry.id, entry.created_at, payload_json],
        )?;
        Ok(())
    }

    pub fn load_self_improve_undo(
        &self,
    ) -> HiveResult<Vec<crate::self_improve::UndoArchiveEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT payload_json FROM self_improve_undo_archive ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(rec) = serde_json::from_str(&row?) {
                out.push(rec);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_system_db_and_markdown_bridge_work() {
        let dir = std::env::temp_dir().join(format!("hive_bridge_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("memory.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "CREATE TABLE memory_entries (
                    id INTEGER PRIMARY KEY,
                    content TEXT NOT NULL,
                    entry_type TEXT DEFAULT 'fact',
                    importance INTEGER DEFAULT 5,
                    is_active INTEGER DEFAULT 1
                )",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO memory_entries (content, entry_type, importance, is_active) VALUES
                 ('Prefers Rust and TypeScript', 'preference', 10, 1),
                 ('Old archived note', 'fact', 3, 0)",
                [],
            )
            .unwrap();
        }
        let entries = read_memory_system_db(&db_path).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].tier, MemoryTier::Perm);
        assert_eq!(entries[0].privacy_tier, PrivacyTier::LocalOnly);
        assert_eq!(entries[1].tier, MemoryTier::Archived);
        assert!(!entries[1].is_active);

        let md = "# Persistent Memory\n## User Preferences\n- Use strict TS\n- (Add preferences here)\n## Key Facts\n- Uses SQLite WAL\n";
        let md_entries = parse_memory_md(md);
        assert_eq!(md_entries.len(), 2);
        assert_eq!(md_entries[0].kind, MemoryKind::Preference);
        assert_eq!(md_entries[1].kind, MemoryKind::Fact);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upgrades_v111_egress_lifetime_stats_schema_cleanly() {
        let dir = std::env::temp_dir().join(format!("hive_upgrade_v111_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("legacy-v111.db");
        {
            // Simulate a v1.1.1 database whose egress_lifetime_stats lacks confirmed_bytes_sent.
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE egress_lifetime_stats (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    total_events INTEGER NOT NULL DEFAULT 0,
                    allowed_events INTEGER NOT NULL DEFAULT 0,
                    blocked_events INTEGER NOT NULL DEFAULT 0,
                    total_bytes_sent INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO egress_lifetime_stats
                    (id, total_events, allowed_events, blocked_events, total_bytes_sent)
                VALUES (1, 12, 5, 7, 1024);",
            )
            .unwrap();
        }

        let store = HiveStore::open(&db_path).expect("v1.1.1 schema must upgrade cleanly");
        let stats = store.load_egress_lifetime_stats().unwrap();
        assert_eq!(stats.total_events, 12);
        assert_eq!(stats.allowed_events, 5);
        assert_eq!(stats.blocked_events, 7);
        assert_eq!(stats.total_bytes_sent, 1024);
        assert_eq!(stats.confirmed_bytes_sent, 0);

        let entry = EgressAuditEntry {
            id: "audit-upgrade-1".to_string(),
            timestamp: 1_700_000_000,
            direction: "outbound".to_string(),
            kind: "peer_recall".to_string(),
            target_peer: "peer-1".to_string(),
            endpoint: "http://peer:7701/v1/peer/bid".to_string(),
            bytes_sent: 256,
            fields_sent: vec!["query_text".to_string()],
            payload_preview: "sanitized query".to_string(),
            metadata_stripped: true,
            allowed: true,
            outcome: "pending".to_string(),
            http_status: None,
            reason: None,
            tenant_id: None,
        };
        store.append_egress_audit(&entry).unwrap();
        store
            .update_egress_audit_outcome(&entry.id, "sent", Some(200))
            .unwrap();
        let after = store.load_egress_lifetime_stats().unwrap();
        assert_eq!(after.total_events, 13);
        assert_eq!(after.total_bytes_sent, 1280);
        assert_eq!(after.confirmed_bytes_sent, 256);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_egress_audit_survives_retention_pressure_and_missing_rows_fail_loudly() {
        let dir = std::env::temp_dir().join(format!("hive_audit_retention_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("retention.db");
        let store = HiveStore::open(&db_path).unwrap();

        // 1. Insert 1 unfinished 'pending' entry at an old timestamp
        let pending_entry = EgressAuditEntry {
            id: "inflight-pending-1".to_string(),
            timestamp: 1_600_000_000,
            direction: "outbound".to_string(),
            kind: "peer_recall".to_string(),
            target_peer: "peer-slow".to_string(),
            endpoint: "http://peer:7701/v1/federation/auction".to_string(),
            bytes_sent: 333,
            fields_sent: vec!["query_text(scrubbed)".to_string()],
            payload_preview: "slow inflight".to_string(),
            metadata_stripped: true,
            allowed: true,
            outcome: "pending".to_string(),
            http_status: None,
            reason: None,
            tenant_id: None,
        };
        store.append_egress_audit(&pending_entry).unwrap();

        // 2. Bulk-seed 5,010 completed rows directly + append 1 more via append_egress_audit to trigger retention pruning
        {
            let conn = store.conn.lock().unwrap();
            let tx = conn.unchecked_transaction().unwrap();
            for i in 0..5010i64 {
                let id = format!("done-{i}");
                let json = format!(
                    "{{\"id\":\"{id}\",\"timestamp\":{},\"direction\":\"outbound\",\"kind\":\"peer_recall\",\"target_peer\":\"p\",\"endpoint\":\"http://p\",\"bytes_sent\":10,\"fields_sent\":[],\"payload_preview\":\"x\",\"metadata_stripped\":true,\"allowed\":true,\"outcome\":\"sent\",\"http_status\":200}}",
                    1_700_000_000 + i
                );
                tx.execute(
                    "INSERT INTO egress_audit (id, timestamp, payload_json, outcome) VALUES (?1, ?2, ?3, 'sent')",
                    params![id, 1_700_000_000 + i, json],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        store
            .append_egress_audit(&EgressAuditEntry {
                id: "done-trigger".to_string(),
                timestamp: 1_700_099_999,
                direction: "outbound".to_string(),
                kind: "peer_recall".to_string(),
                target_peer: "p".to_string(),
                endpoint: "http://p".to_string(),
                bytes_sent: 10,
                fields_sent: vec![],
                payload_preview: "trigger".to_string(),
                metadata_stripped: true,
                allowed: true,
                outcome: "sent".to_string(),
                http_status: Some(200),
                reason: None,
                tenant_id: None,
            })
            .unwrap();

        // 3. The unfinished 'pending' entry MUST have survived pruning and finalize confirmed_bytes_sent cleanly!
        store
            .update_egress_audit_outcome("inflight-pending-1", "sent", Some(200))
            .expect("pending entry must survive retention pressure and accept outcome finalization");
        let stats = store.load_egress_lifetime_stats().unwrap();
        assert_eq!(stats.confirmed_bytes_sent, 333);

        // 4. Updating a nonexistent audit record MUST return Err (zero silent Ok(()))!
        let missing_err = store
            .update_egress_audit_outcome("does-not-exist-id", "sent", Some(200))
            .unwrap_err();
        assert!(missing_err.to_string().contains("not found"));

        // 5. Deleting the egress_lifetime_stats singleton row MUST cause append to fail AND roll back atomically!
        {
            let conn = store.conn.lock().unwrap();
            conn.execute("DELETE FROM egress_lifetime_stats", []).unwrap();
        }
        let mut rollback_entry = pending_entry.clone();
        rollback_entry.id = "rollback-when-stats-missing".to_string();
        assert!(
            store.append_egress_audit(&rollback_entry).is_err(),
            "zero-affected-row stats update during append MUST return Err"
        );
        {
            let conn = store.conn.lock().unwrap();
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM egress_audit WHERE id = 'rollback-when-stats-missing'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 0, "failed append MUST roll back egress_audit insert atomically");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_egress_audit_enforces_exact_single_row_and_transactional_rollback() {
        let dir = std::env::temp_dir().join(format!("hive-append-tx-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("append_tx.db");
        let store = HiveStore::open(&db).unwrap();

        let mk = |id: &str, bytes: usize| EgressAuditEntry {
            id: id.to_string(),
            timestamp: 1_700_000_001,
            direction: "outbound".to_string(),
            kind: "peer_recall".to_string(),
            target_peer: "peer-x".to_string(),
            endpoint: "http://peer-x/v1/federation/auction".to_string(),
            bytes_sent: bytes,
            fields_sent: vec!["query_text".to_string()],
            payload_preview: "test".to_string(),
            metadata_stripped: true,
            allowed: true,
            outcome: "pending".to_string(),
            http_status: None,
            reason: None,
            tenant_id: None,
        };

        // 1. Normal single-row append increments stats exactly once
        store.append_egress_audit(&mk("evt-1", 120)).unwrap();
        let s1 = store.load_egress_lifetime_stats().unwrap();
        assert_eq!((s1.total_events, s1.allowed_events, s1.total_bytes_sent), (1, 1, 120));

        // 2. Duplicate ID MUST fail (cannot silently replace & double-count lifetime stats!)
        let dup_err = store.append_egress_audit(&mk("evt-1", 120)).unwrap_err();
        assert!(
            dup_err.to_string().contains("UNIQUE") || dup_err.to_string().contains("constraint"),
            "duplicate audit ID must fail loudly: {dup_err}"
        );
        let s2 = store.load_egress_lifetime_stats().unwrap();
        assert_eq!(s2, s1, "duplicate audit append failure MUST leave lifetime stats unchanged");

        // 3. Abnormal SQLite BEFORE INSERT trigger causing 0 affected rows MUST fail and roll back stats!
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch(
                "CREATE TRIGGER swallow_insert BEFORE INSERT ON egress_audit
                 WHEN NEW.id = 'swallowed-zero-rows'
                 BEGIN SELECT RAISE(IGNORE); END;",
            )
            .unwrap();
        }
        let zero_err = store
            .append_egress_audit(&mk("swallowed-zero-rows", 500))
            .unwrap_err();
        assert!(
            zero_err.to_string().contains("inserted 0 rows") && zero_err.to_string().contains("expected 1"),
            "zero-row insert MUST fail with exact affected-row error: {zero_err}"
        );
        let s3 = store.load_egress_lifetime_stats().unwrap();
        assert_eq!(
            s3, s1,
            "zero-row insert rollback MUST leave egress_lifetime_stats completely unchanged"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_migration_enforces_exact_rows_rolls_back_faults_and_recovers_idempotently() {
        let dir = std::env::temp_dir().join(format!("hive-mig-tx-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let legacy_blocked_json = serde_json::json!({
            "id": "legacy-blk-1",
            "timestamp": 1_700_000_010,
            "direction": "outbound",
            "kind": "peer_recall",
            "target_peer": "all_peers",
            "endpoint": "/v1/federation/auction",
            "bytes_sent": 0,
            "fields_sent": [],
            "payload_preview": "legacy query",
            "metadata_stripped": true,
            "allowed": false,
            "reason": "local_only"
        })
        .to_string();

        // Helper to seed a genuine legacy v1.1.0 egress_audit table (no `outcome`, no `egress_lifetime_stats`)
        let seed_legacy_db = |db_path: &Path| {
            let conn = Connection::open(db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE egress_audit (
                     id TEXT PRIMARY KEY,
                     timestamp INTEGER NOT NULL,
                     payload_json TEXT NOT NULL
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO egress_audit (id, timestamp, payload_json) VALUES (?1, ?2, ?3)",
                params!["legacy-blk-1", 1_700_000_010, legacy_blocked_json],
            )
            .unwrap();
        };

        // --- Fault A: Ignored normalization UPDATE via SQLite RAISE(IGNORE) MUST roll back completely ---
        let db_a = dir.join("fault_norm_ignore.db");
        seed_legacy_db(&db_a);
        {
            let conn = Connection::open(&db_a).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER swallow_norm_update BEFORE UPDATE ON egress_audit
                 BEGIN SELECT RAISE(IGNORE); END;",
            )
            .unwrap();
        }
        let err_a = HiveStore::open(&db_a)
            .err()
            .expect("zero-row migration normalization MUST fail");
        assert!(
            err_a.to_string().contains("updated 0 rows") && err_a.to_string().contains("expected 1"),
            "unexpected Fault A error: {err_a}"
        );
        // Verify ZERO inconsistent state committed: egress_lifetime_stats must have 0 rows (rolled back!)
        {
            let conn = Connection::open(&db_a).unwrap();
            let stats_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM egress_lifetime_stats", [], |r| r.get(0))
                .unwrap();
            assert_eq!(stats_cnt, 0, "rolled-back normalization fault must NOT commit lifetime stats");
            conn.execute("DROP TRIGGER swallow_norm_update", []).unwrap();
        }
        // Retry after removing fault -> succeeds cleanly & idempotently!
        let store_a = HiveStore::open(&db_a).expect("retry after dropping Fault A trigger must succeed");
        let stats_a = store_a.load_egress_lifetime_stats().unwrap();
        assert_eq!((stats_a.total_events, stats_a.blocked_events, stats_a.allowed_events), (1, 1, 0));
        let rows_a = store_a.load_recent_egress_audit(10).unwrap();
        assert_eq!(rows_a.len(), 1);
        assert_eq!(rows_a[0].outcome, "blocked");
        drop(store_a);
        // Repeated initialization MUST be idempotent
        let store_a2 = HiveStore::open(&db_a).expect("repeated open must be idempotent");
        assert_eq!(store_a2.load_egress_lifetime_stats().unwrap(), stats_a);
        drop(store_a2);

        // --- Fault B: Ignored singleton INSERT via SQLite RAISE(IGNORE) MUST roll back row normalization too ---
        let db_b = dir.join("fault_stats_ignore.db");
        seed_legacy_db(&db_b);
        {
            let conn = Connection::open(&db_b).unwrap();
            conn.execute_batch(
                "CREATE TABLE egress_lifetime_stats (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     total_events INTEGER NOT NULL DEFAULT 0,
                     allowed_events INTEGER NOT NULL DEFAULT 0,
                     blocked_events INTEGER NOT NULL DEFAULT 0,
                     total_bytes_sent INTEGER NOT NULL DEFAULT 0,
                     confirmed_bytes_sent INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TRIGGER swallow_stats_insert BEFORE INSERT ON egress_lifetime_stats
                 BEGIN SELECT RAISE(IGNORE); END;",
            )
            .unwrap();
        }
        let err_b = HiveStore::open(&db_b)
            .err()
            .expect("zero-row stats singleton insert MUST fail");
        assert!(
            err_b.to_string().contains("inserted 0 rows") && err_b.to_string().contains("expected 1"),
            "unexpected Fault B error: {err_b}"
        );
        // Verify row normalization ALSO rolled back (outcome column rolled back with DDL/DML tx!)
        {
            let conn = Connection::open(&db_b).unwrap();
            let raw_p: String = conn
                .query_row(
                    "SELECT payload_json FROM egress_audit WHERE id = 'legacy-blk-1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                !raw_p.contains("\"outcome\":\"blocked\""),
                "rolled-back stats fault must NOT leave partial normalized payload committed: {raw_p}"
            );
            conn.execute("DROP TRIGGER swallow_stats_insert", []).unwrap();
        }
        let store_b = HiveStore::open(&db_b).expect("retry after dropping Fault B trigger must succeed");
        assert_eq!(store_b.load_egress_lifetime_stats().unwrap().blocked_events, 1);
        assert_eq!(store_b.load_recent_egress_audit(10).unwrap()[0].outcome, "blocked");
        drop(store_b);

        // --- Case C: Preexisting historical lifetime counters exceeding retained subset MUST be preserved intact ---
        let db_c = dir.join("preserve_high_counters.db");
        seed_legacy_db(&db_c);
        {
            let conn = Connection::open(&db_c).unwrap();
            conn.execute_batch(
                "CREATE TABLE egress_lifetime_stats (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     total_events INTEGER NOT NULL DEFAULT 0,
                     allowed_events INTEGER NOT NULL DEFAULT 0,
                     blocked_events INTEGER NOT NULL DEFAULT 0,
                     total_bytes_sent INTEGER NOT NULL DEFAULT 0
                 );
                 INSERT INTO egress_lifetime_stats (id, total_events, allowed_events, blocked_events, total_bytes_sent)
                 VALUES (1, 99999, 87654, 12345, 555555);",
            )
            .unwrap();
        }
        let store_c = HiveStore::open(&db_c).expect("migration with preexisting counters must succeed");
        let stats_c = store_c.load_egress_lifetime_stats().unwrap();
        assert_eq!(
            (stats_c.total_events, stats_c.allowed_events, stats_c.blocked_events, stats_c.total_bytes_sent),
            (99999, 87654, 12345, 555555),
            "preexisting historical lifetime counters exceeding retained rows MUST stay intact"
        );
        assert_eq!(store_c.load_recent_egress_audit(10).unwrap()[0].outcome, "blocked");
        drop(store_c);

        // --- Fault D: Malformed historical payload JSON MUST fail closed and roll back ---
        let db_d = dir.join("corrupt_legacy_payload.db");
        {
            let conn = Connection::open(&db_d).unwrap();
            conn.execute_batch(
                "CREATE TABLE egress_audit (
                     id TEXT PRIMARY KEY,
                     timestamp INTEGER NOT NULL,
                     payload_json TEXT NOT NULL
                 );
                 INSERT INTO egress_audit (id, timestamp, payload_json)
                 VALUES ('bad-json-1', 1700000001, '{not-valid-json');",
            )
            .unwrap();
        }
        let err_d = HiveStore::open(&db_d)
            .err()
            .expect("corrupt legacy egress_audit JSON MUST fail closed rather than silently skipping");
        assert!(
            err_d.to_string().contains("corrupt/malformed historical egress_audit JSON"),
            "unexpected Fault D error: {err_d}"
        );

        // Helper to seed a pre-v1.1.7 DB that ALREADY has `egress_lifetime_stats` (elevated counters)
        // AND `outcome` column, without `schema_migrations` v2 recorded yet.
        let seed_existing_stats_db = |db_path: &Path| {
            let conn = Connection::open(db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE egress_audit (
                     id TEXT PRIMARY KEY,
                     timestamp INTEGER NOT NULL,
                     payload_json TEXT NOT NULL,
                     outcome TEXT NOT NULL DEFAULT 'sent'
                 );
                 CREATE TABLE egress_lifetime_stats (
                     id INTEGER PRIMARY KEY CHECK (id = 1),
                     total_events INTEGER NOT NULL DEFAULT 0,
                     allowed_events INTEGER NOT NULL DEFAULT 0,
                     blocked_events INTEGER NOT NULL DEFAULT 0,
                     total_bytes_sent INTEGER NOT NULL DEFAULT 0,
                     confirmed_bytes_sent INTEGER NOT NULL DEFAULT 0
                 );
                 INSERT INTO egress_lifetime_stats
                     (id, total_events, allowed_events, blocked_events, total_bytes_sent, confirmed_bytes_sent)
                 VALUES (1, 99999, 87654, 12345, 555555, 444444);",
            )
            .unwrap();
        };

        // --- Case E: Existing elevated stats + whitespace-formatted `"allowed": false` MUST NOT be skipped ---
        let db_e = dir.join("existing_stats_spaced_blocked.db");
        seed_existing_stats_db(&db_e);
        {
            let spaced_blocked_json = serde_json::to_string_pretty(&serde_json::json!({
                "id": "spaced-blk-1",
                "timestamp": 1_700_000_020,
                "direction": "outbound",
                "kind": "peer_recall",
                "target_peer": "all_peers",
                "endpoint": "/v1/federation/auction",
                "bytes_sent": 0,
                "fields_sent": [],
                "payload_preview": "spaced legacy query",
                "metadata_stripped": true,
                "allowed": false,
                "reason": "local_only"
            }))
            .unwrap();
            assert!(
                spaced_blocked_json.contains("\"allowed\": false"),
                "fixture must use JSON whitespace"
            );
            let conn = Connection::open(&db_e).unwrap();
            conn.execute(
                "INSERT INTO egress_audit (id, timestamp, payload_json, outcome) VALUES (?1, ?2, ?3, 'sent')",
                params!["spaced-blk-1", 1_700_000_020, spaced_blocked_json],
            )
            .unwrap();
        }
        let store_e = HiveStore::open(&db_e)
            .expect("migration with existing stats + spaced legacy blocked row must succeed");
        let stats_e = store_e.load_egress_lifetime_stats().unwrap();
        assert_eq!(
            (
                stats_e.total_events,
                stats_e.allowed_events,
                stats_e.blocked_events,
                stats_e.total_bytes_sent,
                stats_e.confirmed_bytes_sent,
            ),
            (99999, 87654, 12345, 555555, 444444),
            "existing elevated lifetime counters MUST stay intact after spaced-row normalization"
        );
        let rows_e = store_e.load_recent_egress_audit(10).unwrap();
        assert_eq!(rows_e.len(), 1);
        assert_eq!(
            rows_e[0].outcome, "blocked",
            "whitespace-formatted blocked row MUST be normalized even when egress_lifetime_stats already existed"
        );
        drop(store_e);
        // Verify SQL outcome column & schema_migrations v2 persisted + idempotent reopen!
        {
            let conn = Connection::open(&db_e).unwrap();
            let col_out: String = conn
                .query_row(
                    "SELECT outcome FROM egress_audit WHERE id = 'spaced-blk-1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(col_out, "blocked");
            let mig_ver: i64 = conn
                .query_row(
                    "SELECT version FROM schema_migrations WHERE name = 'egress_audit'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(mig_ver, 2);
        }
        let store_e2 = HiveStore::open(&db_e).expect("repeated reopen after v2 migration must be idempotent");
        assert_eq!(store_e2.load_egress_lifetime_stats().unwrap(), stats_e);
        drop(store_e2);

        // --- Fault F: Existing stats + malformed `{bad` JSON MUST fail closed and roll back ---
        let db_f = dir.join("existing_stats_malformed.db");
        seed_existing_stats_db(&db_f);
        {
            let conn = Connection::open(&db_f).unwrap();
            conn.execute(
                "INSERT INTO egress_audit (id, timestamp, payload_json, outcome) VALUES ('bad-f', 1700000030, '{bad', 'sent')",
                [],
            )
            .unwrap();
        }
        let err_f = HiveStore::open(&db_f)
            .err()
            .expect("malformed JSON with existing stats MUST fail closed");
        assert!(
            err_f.to_string().contains("corrupt/malformed historical egress_audit JSON"),
            "unexpected Fault F error: {err_f}"
        );
        {
            let conn = Connection::open(&db_f).unwrap();
            let mig_table_exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                mig_table_exists, 0,
                "rolled-back Fault F migration MUST NOT commit schema_migrations table"
            );
        }

        // --- Fault G: Existing stats + structurally incomplete `{}` JSON MUST fail closed and roll back ---
        let db_g = dir.join("existing_stats_incomplete.db");
        seed_existing_stats_db(&db_g);
        {
            let conn = Connection::open(&db_g).unwrap();
            conn.execute(
                "INSERT INTO egress_audit (id, timestamp, payload_json, outcome) VALUES ('empty-g', 1700000031, '{}', 'sent')",
                [],
            )
            .unwrap();
        }
        let err_g = HiveStore::open(&db_g)
            .err()
            .expect("incomplete `{}` JSON with existing stats MUST fail closed");
        assert!(
            err_g.to_string().contains("invalid historical EgressAuditEntry schema"),
            "unexpected Fault G error: {err_g}"
        );

        // --- Fault H: Existing stats + 600 historical rows with corruption older than the 512-row runtime window ---
        let db_h = dir.join("existing_stats_old_corruption_600.db");
        seed_existing_stats_db(&db_h);
        {
            let conn = Connection::open(&db_h).unwrap();
            let tx = conn.unchecked_transaction().unwrap();
            // Oldest row (timestamp 1700000000, well outside the newest 512 records!) is corrupt
            tx.execute(
                "INSERT INTO egress_audit (id, timestamp, payload_json, outcome) VALUES ('ancient-bad', 1700000000, '{corrupt-ancient', 'sent')",
                [],
            )
            .unwrap();
            for i in 1..=600i64 {
                let id = format!("valid-row-{i:04}");
                let ts = 1_700_000_000 + i;
                let row_json = serde_json::json!({
                    "id": id,
                    "timestamp": ts,
                    "direction": "outbound",
                    "kind": "peer_recall",
                    "target_peer": "peer-a",
                    "endpoint": "/v1/federation/auction",
                    "bytes_sent": 128,
                    "fields_sent": ["query_id"],
                    "payload_preview": "ok",
                    "metadata_stripped": true,
                    "allowed": true,
                    "outcome": "sent",
                    "reason": "explicit_opt_in"
                })
                .to_string();
                tx.execute(
                    "INSERT INTO egress_audit (id, timestamp, payload_json, outcome) VALUES (?1, ?2, ?3, 'sent')",
                    params![id, ts, row_json],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let err_h = HiveStore::open(&db_h)
            .err()
            .expect("corrupt row older than 512 recent records MUST fail migration before commit");
        assert!(
            err_h.to_string().contains("ancient-bad"),
            "unexpected Fault H error: {err_h}"
        );
        // After repairing/removing the ancient corrupt row, migration MUST succeed cleanly,
        // preserve preexisting elevated counters, and reopen idempotently!
        {
            let conn = Connection::open(&db_h).unwrap();
            conn.execute("DELETE FROM egress_audit WHERE id = 'ancient-bad'", [])
                .unwrap();
        }
        let store_h = HiveStore::open(&db_h)
            .expect("migration MUST succeed cleanly after removing ancient corrupt row");
        let stats_h = store_h.load_egress_lifetime_stats().unwrap();
        assert_eq!(
            (
                stats_h.total_events,
                stats_h.allowed_events,
                stats_h.blocked_events,
                stats_h.total_bytes_sent,
                stats_h.confirmed_bytes_sent,
            ),
            (99999, 87654, 12345, 555555, 444444),
            "repaired Scenario H migration MUST preserve preexisting elevated lifetime counters"
        );
        drop(store_h);
        let store_h2 = HiveStore::open(&db_h)
            .expect("subsequent reopen after Scenario H repair must be idempotent");
        assert_eq!(store_h2.load_egress_lifetime_stats().unwrap(), stats_h);
        drop(store_h2);

        // --- Fault I: Ignored schema_migrations upsert MUST roll back entire migration & recover after drop ---
        let db_i = dir.join("fault_schema_migrations_ignore.db");
        seed_legacy_db(&db_i);
        {
            let conn = Connection::open(&db_i).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, version INTEGER NOT NULL);
                 CREATE TRIGGER swallow_mig_insert BEFORE INSERT ON schema_migrations
                 BEGIN SELECT RAISE(IGNORE); END;",
            )
            .unwrap();
        }
        let err_i = HiveStore::open(&db_i)
            .err()
            .expect("zero-row schema_migrations upsert MUST fail and roll back");
        assert!(
            err_i.to_string().contains("schema_migrations upsert affected 0 rows"),
            "unexpected Fault I error: {err_i}"
        );
        {
            let conn = Connection::open(&db_i).unwrap();
            let stats_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM egress_lifetime_stats", [], |r| r.get(0))
                .unwrap();
            assert_eq!(stats_cnt, 0, "Fault I rollback must NOT commit egress_lifetime_stats");
            conn.execute("DROP TRIGGER swallow_mig_insert", []).unwrap();
        }
        let store_i = HiveStore::open(&db_i).expect("recovery after dropping Fault I trigger must succeed");
        assert_eq!(store_i.load_recent_egress_audit(10).unwrap()[0].outcome, "blocked");
        drop(store_i);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
