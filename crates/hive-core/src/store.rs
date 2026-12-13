use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

use crate::engram::EngramActor;
use crate::security::DefensiveAntibody;
use crate::stigmergy::StigmergyField;
use crate::types::{
    EgressAuditEntry, EgressLifetimeStats, FederationPolicy, HiveError, HiveResult, MemoryKind,
    MemoryTier, PrivacyTier, FEATURE_DIM,
};
use crate::vaccine::{VaccinePackage, VaccineRevocation};

/// Persistent SQLite storage (WAL mode) backing a sovereign `HiveNode`'s hot RAM arena.
pub struct HiveStore {
    conn: Mutex<Connection>,
}

impl HiveStore {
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
        Ok(())
    }

    pub fn upsert_engram(&self, actor: &EngramActor) -> HiveResult<()> {
        let json = serde_json::to_string(actor)?;
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO engrams (id, payload_json, tier, is_active, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                   payload_json = excluded.payload_json,
                   tier = excluded.tier,
                   is_active = excluded.is_active,
                   updated_at = excluded.updated_at",
            params![
                actor.id,
                json,
                actor.tier.as_str(),
                if actor.is_active { 1 } else { 0 },
                actor.last_activated_at
            ],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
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
                    "INSERT INTO engrams (id, payload_json, tier, is_active, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                       payload_json = excluded.payload_json,
                       tier = excluded.tier,
                       is_active = excluded.is_active,
                       updated_at = excluded.updated_at",
                )
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            for actor in actors {
                let json = serde_json::to_string(actor)?;
                stmt.execute(params![
                    actor.id,
                    json,
                    actor.tier.as_str(),
                    if actor.is_active { 1 } else { 0 },
                    actor.last_activated_at
                ])
                .map_err(|e| HiveError::Storage(e.to_string()))?;
            }
        }
        tx.commit().map_err(|e| HiveError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_all_engrams(&self) -> HiveResult<Vec<EngramActor>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT payload_json FROM engrams")
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| HiveError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r.map_err(|e| HiveError::Storage(e.to_string()))?;
            let actor: EngramActor = serde_json::from_str(&s)?;
            out.push(actor);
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
