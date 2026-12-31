use rusqlite::{Connection, OptionalExtension, Transaction};

use crate::types::{HiveError, HiveResult};

const SOTA_TABLES_DDL: &str = "
    CREATE TABLE IF NOT EXISTS cortex_core_memory (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        block TEXT NOT NULL,
        content TEXT NOT NULL,
        max_chars INTEGER NOT NULL,
        version INTEGER NOT NULL,
        read_only INTEGER NOT NULL DEFAULT 0,
        updated_by TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        content_sha256 TEXT NOT NULL,
        PRIMARY KEY (tenant_id, block)
    );

    CREATE TABLE IF NOT EXISTS cortex_core_memory_history (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        block TEXT NOT NULL,
        version INTEGER NOT NULL,
        content TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        reason TEXT NOT NULL,
        PRIMARY KEY (tenant_id, block, version)
    );
    CREATE INDEX IF NOT EXISTS idx_core_mem_hist_desc
        ON cortex_core_memory_history(tenant_id, block, version DESC);

    CREATE TABLE IF NOT EXISTS cortex_inventory_assets (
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

    CREATE TABLE IF NOT EXISTS cortex_preflight_sessions (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        session_id TEXT NOT NULL,
        turn_sha256 TEXT NOT NULL,
        prompt_redacted TEXT NOT NULL,
        prior_calls_json TEXT NOT NULL,
        approvals_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (tenant_id, session_id)
    );

    CREATE TABLE IF NOT EXISTS self_improve_undo_archives (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        id TEXT NOT NULL,
        cycle_id TEXT NOT NULL,
        target_kind TEXT NOT NULL,
        target_key TEXT NOT NULL,
        previous_payload_json TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        restored_at INTEGER,
        PRIMARY KEY (tenant_id, id)
    );
    CREATE INDEX IF NOT EXISTS idx_self_improve_undo_archives_ts
        ON self_improve_undo_archives(tenant_id, created_at DESC);
";

const ENGRAM_BITEMPORAL_ALTERS: &[(&str, &str)] = &[
    ("valid_from", "ALTER TABLE engrams ADD COLUMN valid_from INTEGER"),
    ("valid_to", "ALTER TABLE engrams ADD COLUMN valid_to INTEGER"),
    ("recorded_at", "ALTER TABLE engrams ADD COLUMN recorded_at INTEGER"),
    ("invalidated_at", "ALTER TABLE engrams ADD COLUMN invalidated_at INTEGER"),
    ("vault_rel_path", "ALTER TABLE engrams ADD COLUMN vault_rel_path TEXT"),
];

fn add_missing_engram_columns(tx: &Transaction<'_>) -> HiveResult<()> {
    let mut stmt = tx
        .prepare("PRAGMA table_info(engrams)")
        .map_err(|e| HiveError::Storage(e.to_string()))?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| HiveError::Storage(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| HiveError::Storage(e.to_string()))?;
    drop(stmt);

    for &(col_name, ddl) in ENGRAM_BITEMPORAL_ALTERS {
        if !cols.iter().any(|c| c == col_name) {
            tx.execute(ddl, []).map_err(|e| {
                HiveError::Storage(format!("v2.2.0_sota ALTER engrams ({col_name}) failed: {e}"))
            })?;
        }
    }
    Ok(())
}

/// Additive idempotent `v2.2.0_sota` SQLite WAL schema migration.
pub fn init_sota_schema(conn: &mut Connection) -> HiveResult<()> {
    let tx = conn
        .transaction()
        .map_err(|e| HiveError::Storage(e.to_string()))?;

    let sota_ver: i64 = tx
        .query_row(
            "SELECT version FROM schema_migrations WHERE name = 'v2.2.0_sota'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| HiveError::Storage(e.to_string()))?
        .unwrap_or(0);

    tx.execute_batch(SOTA_TABLES_DDL)
        .map_err(|e| HiveError::Storage(format!("v2.2.0_sota table creation failed: {e}")))?;

    add_missing_engram_columns(&tx)?;

    if sota_ver < 1 {
        tx.execute(
            "INSERT INTO schema_migrations (name, version) VALUES ('v2.2.0_sota', 1)
             ON CONFLICT(name) DO UPDATE SET version = excluded.version",
            [],
        )
        .map_err(|e| HiveError::Storage(e.to_string()))?;
    }

    tx.commit()
        .map_err(|e| HiveError::Storage(e.to_string()))?;
    crate::preflight::init_schema(conn)?;
    Ok(())
}
