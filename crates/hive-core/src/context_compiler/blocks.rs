use rusqlite::params;

use crate::credential_guard::contains_secret;
use crate::engram::sha256_hex_str;
use crate::node::HiveNode;
use crate::store::HiveStore;
use crate::types::{now_unix_secs, HiveResult};

use super::types::{
    CoreMemoryBlock, CoreMemoryError, CoreMemoryHistoryEntry, CoreMemoryHistoryResponse,
    CoreMemoryListResponse, CoreMemoryPutRequest, CANONICAL_CORE_BLOCKS,
    DEFAULT_CORE_BLOCK_MAX_CHARS, HARD_CORE_BLOCK_MAX_CHARS,
};

pub fn validate_block_name(raw: &str) -> Result<String, CoreMemoryError> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > 48 {
        return Err(CoreMemoryError::BadRequest(
            "block name must be 1..=48 characters".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err(CoreMemoryError::BadRequest(
            "block name may only contain [a-z0-9_-]".into(),
        ));
    }
    Ok(name)
}

fn seed_default_blocks_in_memory(node: &mut HiveNode, tenant_id: &str) {
    let now = now_unix_secs();
    let empty_hash = sha256_hex_str("");
    for &b in CANONICAL_CORE_BLOCKS {
        let key = (tenant_id.to_string(), b.to_string());
        node.core_memory.entry(key).or_insert_with(|| CoreMemoryBlock {
            tenant_id: tenant_id.to_string(),
            block: b.to_string(),
            content: String::new(),
            max_chars: DEFAULT_CORE_BLOCK_MAX_CHARS,
            version: 0,
            read_only: false,
            updated_by: "system".to_string(),
            updated_at: now,
            content_sha256: empty_hash.clone(),
        });
    }
}

pub fn load_core_memory_from_store(
    store: &HiveStore,
) -> HiveResult<(
    std::collections::HashMap<(String, String), CoreMemoryBlock>,
    std::collections::HashMap<(String, String), Vec<CoreMemoryHistoryEntry>>,
)> {
    store.with_conn(|conn| {
        let mut blocks = std::collections::HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT tenant_id, block, content, max_chars, version, read_only, updated_by, updated_at, content_sha256
                 FROM cortex_core_memory",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(CoreMemoryBlock {
                    tenant_id: r.get(0)?,
                    block: r.get(1)?,
                    content: r.get(2)?,
                    max_chars: r.get::<_, i64>(3)?.max(1) as usize,
                    version: r.get::<_, i64>(4)?.max(0) as u64,
                    read_only: r.get::<_, i64>(5)? != 0,
                    updated_by: r.get(6)?,
                    updated_at: r.get(7)?,
                    content_sha256: r.get(8)?,
                })
            })?;
            for row in rows {
                let blk = row?;
                blocks.insert((blk.tenant_id.clone(), blk.block.clone()), blk);
            }
        }
        let mut history: std::collections::HashMap<(String, String), Vec<CoreMemoryHistoryEntry>> =
            std::collections::HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT tenant_id, block, version, content, content_sha256, updated_by, updated_at, reason
                 FROM cortex_core_memory_history
                 ORDER BY version DESC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    CoreMemoryHistoryEntry {
                        version: r.get::<_, i64>(2)?.max(0) as u64,
                        content: r.get(3)?,
                        content_sha256: r.get(4)?,
                        updated_by: r.get(5)?,
                        updated_at: r.get(6)?,
                        reason: r.get(7)?,
                    },
                ))
            })?;
            for row in rows {
                let (tid, blk, entry) = row?;
                history.entry((tid, blk)).or_default().push(entry);
            }
        }
        Ok((blocks, history))
    })
}

fn persist_block_update(
    store: &HiveStore,
    blk: &CoreMemoryBlock,
    prior_hist: Option<&CoreMemoryHistoryEntry>,
) -> HiveResult<()> {
    store.with_conn(|conn| {
        let tx = conn.transaction()?;
        if let Some(h) = prior_hist {
            tx.execute(
                "INSERT OR REPLACE INTO cortex_core_memory_history
                 (tenant_id, block, version, content, content_sha256, updated_by, updated_at, reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    blk.tenant_id,
                    blk.block,
                    h.version as i64,
                    h.content,
                    h.content_sha256,
                    h.updated_by,
                    h.updated_at,
                    h.reason
                ],
            )?;
        }
        tx.execute(
            "INSERT INTO cortex_core_memory
             (tenant_id, block, content, max_chars, version, read_only, updated_by, updated_at, content_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(tenant_id, block) DO UPDATE SET
               content = excluded.content,
               max_chars = excluded.max_chars,
               version = excluded.version,
               read_only = excluded.read_only,
               updated_by = excluded.updated_by,
               updated_at = excluded.updated_at,
               content_sha256 = excluded.content_sha256",
            params![
                blk.tenant_id,
                blk.block,
                blk.content,
                blk.max_chars as i64,
                blk.version as i64,
                if blk.read_only { 1 } else { 0 },
                blk.updated_by,
                blk.updated_at,
                blk.content_sha256
            ],
        )?;
        tx.commit()?;
        Ok(())
    })
}

pub fn list_core_memory_blocks(node: &mut HiveNode, tenant_id: &str) -> CoreMemoryListResponse {
    seed_default_blocks_in_memory(node, tenant_id);
    let mut blocks: Vec<CoreMemoryBlock> = node
        .core_memory
        .values()
        .filter(|b| b.tenant_id == tenant_id)
        .cloned()
        .collect();
    blocks.sort_by(|a, b| a.block.cmp(&b.block));
    CoreMemoryListResponse {
        tenant_id: tenant_id.to_string(),
        blocks,
    }
}

pub fn get_core_memory_block(
    node: &mut HiveNode,
    tenant_id: &str,
    raw_block: &str,
) -> Result<CoreMemoryBlock, CoreMemoryError> {
    let block = validate_block_name(raw_block)?;
    seed_default_blocks_in_memory(node, tenant_id);
    node.core_memory
        .get(&(tenant_id.to_string(), block.clone()))
        .cloned()
        .ok_or_else(|| CoreMemoryError::NotFound(format!("core memory block '{block}' not found")))
}

pub fn put_core_memory_block(
    node: &mut HiveNode,
    tenant_id: &str,
    raw_block: &str,
    req: &CoreMemoryPutRequest,
    actor: &str,
) -> Result<CoreMemoryBlock, CoreMemoryError> {
    let block = validate_block_name(raw_block)?;
    if contains_secret(&req.content) {
        return Err(CoreMemoryError::BadRequest(
            "raw credentials or secrets are forbidden in core memory blocks (use vault key_ref instead)"
                .into(),
        ));
    }
    seed_default_blocks_in_memory(node, tenant_id);

    let key = (tenant_id.to_string(), block.clone());
    let existing = node.core_memory.get(&key).cloned();
    if let Some(ref cur) = existing {
        if cur.read_only {
            return Err(CoreMemoryError::Forbidden(format!(
                "core memory block '{block}' is read-only"
            )));
        }
        if let Some(exp) = req.expected_version {
            if cur.version != exp {
                return Err(CoreMemoryError::Conflict(format!(
                    "expected_version={exp} does not match current version={}",
                    cur.version
                )));
            }
        }
    } else if let Some(exp) = req.expected_version {
        if exp != 0 {
            return Err(CoreMemoryError::Conflict(format!(
                "expected_version={exp} does not match initial version=0"
            )));
        }
    }

    let max_chars = req
        .max_chars
        .or_else(|| existing.as_ref().map(|e| e.max_chars))
        .unwrap_or(DEFAULT_CORE_BLOCK_MAX_CHARS)
        .clamp(64, HARD_CORE_BLOCK_MAX_CHARS);
    if req.content.chars().count() > max_chars {
        return Err(CoreMemoryError::BadRequest(format!(
            "content length {} exceeds max_chars={max_chars}",
            req.content.chars().count()
        )));
    }

    let now = now_unix_secs();
    let prior_hist = existing.as_ref().filter(|e| e.version > 0).map(|prev| {
        CoreMemoryHistoryEntry {
            version: prev.version,
            content: prev.content.clone(),
            content_sha256: prev.content_sha256.clone(),
            updated_by: prev.updated_by.clone(),
            updated_at: prev.updated_at,
            reason: req
                .reason
                .clone()
                .unwrap_or_else(|| "superseded by update".into()),
        }
    });

    let next_version = existing.as_ref().map_or(1, |e| e.version + 1);
    let updated = CoreMemoryBlock {
        tenant_id: tenant_id.to_string(),
        block: block.clone(),
        content: req.content.clone(),
        max_chars,
        version: next_version,
        read_only: false,
        updated_by: actor.to_string(),
        updated_at: now,
        content_sha256: sha256_hex_str(&req.content),
    };

    if let Some(store) = &node.store {
        persist_block_update(store, &updated, prior_hist.as_ref())
            .map_err(|e| CoreMemoryError::Internal(e.to_string()))?;
    }
    if let Some(h) = prior_hist {
        let hist_vec = node.core_memory_history.entry(key.clone()).or_default();
        hist_vec.insert(0, h);
    }
    node.core_memory.insert(key, updated.clone());
    Ok(updated)
}

pub fn get_core_memory_history(
    node: &HiveNode,
    tenant_id: &str,
    raw_block: &str,
) -> Result<CoreMemoryHistoryResponse, CoreMemoryError> {
    let block = validate_block_name(raw_block)?;
    let key = (tenant_id.to_string(), block.clone());
    let mut history = node
        .core_memory_history
        .get(&key)
        .cloned()
        .unwrap_or_default();
    history.sort_by(|a, b| b.version.cmp(&a.version));
    Ok(CoreMemoryHistoryResponse {
        tenant_id: tenant_id.to_string(),
        block,
        history,
    })
}
