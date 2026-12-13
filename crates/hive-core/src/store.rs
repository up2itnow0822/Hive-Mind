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
        let conn = self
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
                     payload_json TEXT NOT NULL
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
        // Safe idempotent migration for pre-v1.1.2 databases BEFORE inserting seed row
        let _ = conn.execute(
            "ALTER TABLE egress_lifetime_stats ADD COLUMN confirmed_bytes_sent INTEGER NOT NULL DEFAULT 0",
            [],
        );
        conn.execute(
            "INSERT OR IGNORE INTO egress_lifetime_stats (id, total_events, allowed_events, blocked_events, total_bytes_sent, confirmed_bytes_sent)
             VALUES (1, 0, 0, 0, 0, 0)",
            [],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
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
        tx.execute(
            "INSERT INTO egress_audit (id, timestamp, payload_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET timestamp = excluded.timestamp, payload_json = excluded.payload_json",
            params![entry.id, entry.timestamp, json],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        let inc_allowed: i64 = if entry.allowed { 1 } else { 0 };
        let inc_blocked: i64 = if entry.allowed { 0 } else { 1 };
        let inc_bytes: i64 = if entry.allowed { entry.bytes_sent as i64 } else { 0 };
        tx.execute(
            "UPDATE egress_lifetime_stats
             SET total_events = total_events + 1,
                 allowed_events = allowed_events + ?1,
                 blocked_events = blocked_events + ?2,
                 total_bytes_sent = total_bytes_sent + ?3
             WHERE id = 1",
            params![inc_allowed, inc_blocked, inc_bytes],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        // Retain latest 5,000 detail rows while preserving monotonic lifetime totals above
        tx.execute(
            "DELETE FROM egress_audit WHERE id NOT IN (
                 SELECT id FROM egress_audit ORDER BY timestamp DESC, rowid DESC LIMIT 5000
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
            return Ok(());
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
        tx.execute(
            "UPDATE egress_audit SET payload_json = ?1 WHERE id = ?2",
            params![updated, id],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
        if newly_confirmed_bytes > 0 {
            tx.execute(
                "UPDATE egress_lifetime_stats
                 SET confirmed_bytes_sent = confirmed_bytes_sent + ?1
                 WHERE id = 1",
                params![newly_confirmed_bytes],
            )
            .map_err(|e| HiveError::Storage(e.to_string()))?;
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
}
