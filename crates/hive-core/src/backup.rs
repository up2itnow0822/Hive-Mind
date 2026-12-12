use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use chrono::Utc;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::node::HiveNode;
use crate::security::ProvenanceSigner;
use crate::types::{now_unix_secs, HiveError, HiveResult, QueryPacket, SlaBudget};

const BACKUP_FORMAT_VERSION: &str = "1.1.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecallProbe {
    pub query_text: String,
    pub expected_engram_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format_version: String,
    pub backup_id: String,
    pub node_id: String,
    pub created_at: i64,
    pub public_key_hex: String,
    pub db_sha256: String,
    pub db_bytes: u64,
    pub includes_identity_key: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_sha256: Option<String>,
    pub engram_count: usize,
    pub active_engram_count: usize,
    pub fl_round: u64,
    pub antibody_count: usize,
    pub vaccine_count: usize,
    pub revocation_count: usize,
    pub peer_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_recall_probe: Option<BackupRecallProbe>,
    pub manifest_signature_hex: String,
}

impl BackupManifest {
    pub fn canonical_signing_payload(&self) -> String {
        let probe_part = match &self.sample_recall_probe {
            Some(p) => format!("{}:{}", p.expected_engram_id, p.query_text),
            None => String::new(),
        };
        format!(
            "HIVE_BACKUP|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.format_version,
            self.backup_id,
            self.node_id,
            self.created_at,
            self.public_key_hex,
            self.db_sha256,
            self.db_bytes,
            self.includes_identity_key,
            self.key_sha256.as_deref().unwrap_or(""),
            self.engram_count,
            self.active_engram_count,
            self.fl_round,
            self.antibody_count,
            self.vaccine_count,
            self.revocation_count,
            self.peer_count,
            probe_part,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSummary {
    pub snapshot_name: String,
    pub snapshot_dir: String,
    pub backup_id: String,
    pub node_id: String,
    pub created_at: i64,
    pub db_bytes: u64,
    pub engram_count: usize,
    pub active_engram_count: usize,
    pub fl_round: u64,
    pub includes_identity_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupVerificationReport {
    pub passed: bool,
    pub snapshot_dir: String,
    pub backup_id: String,
    pub node_id: String,
    pub signature_valid: bool,
    pub db_sha256_valid: bool,
    pub key_sha256_valid: bool,
    pub sqlite_integrity_ok: bool,
    pub counts_match: bool,
    pub recall_probe_ok: bool,
    pub engram_count: usize,
    pub active_engram_count: usize,
    pub fl_round: u64,
    pub checks: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupCreateReport {
    pub snapshot_name: String,
    pub snapshot_dir: String,
    pub manifest: BackupManifest,
    pub verification: BackupVerificationReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRestoreReport {
    pub snapshot_dir: String,
    pub restored_db_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_key_path: Option<String>,
    pub verification: BackupVerificationReport,
    pub restored_engram_count: usize,
    pub restored_active_count: usize,
    pub restored_fl_round: u64,
}

fn sha256_file(path: &Path) -> HiveResult<(String, u64)> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn sanitize_node_segment(node_id: &str) -> String {
    let clean: String = node_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if clean.is_empty() {
        "hive-node".to_string()
    } else {
        clean
    }
}

#[cfg(unix)]
fn set_owner_only_perms(path: &Path) -> HiveResult<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_owner_only_perms(_path: &Path) -> HiveResult<()> {
    Ok(())
}

/// Creates a transactionally consistent online SQLite snapshot from a live `HiveNode`,
/// signs its manifest with the node's Ed25519 identity key, and immediately executes an
/// isolated restore-and-recall verification check before returning.
pub fn create_verified_backup_from_node(
    node: &HiveNode,
    out_root: impl AsRef<Path>,
    include_key: bool,
) -> HiveResult<BackupCreateReport> {
    let store = node.store_ref().ok_or_else(|| {
        HiveError::Storage(
            "cannot create snapshot from in-memory HiveNode (start hived with --db <PATH>)".into(),
        )
    })?;

    let out_root = out_root.as_ref();
    fs::create_dir_all(out_root)?;

    let backup_id = uuid::Uuid::new_v4().to_string();
    let ts_slug = Utc::now().format("%Y%m%dT%H%M%SZ");
    let safe_node = sanitize_node_segment(&node.node_id);
    let snapshot_name = format!("{safe_node}-{ts_slug}-{}", &backup_id[..8]);
    let snapshot_dir = out_root.join(&snapshot_name);
    fs::create_dir_all(&snapshot_dir)?;

    let snapshot_db = snapshot_dir.join("state.db");
    store.online_backup_to(&snapshot_db)?;
    let (db_sha256, db_bytes) = sha256_file(&snapshot_db)?;

    let mut includes_identity_key = false;
    let mut key_sha256 = None;
    if include_key {
        if let Some(kp) = &node.key_path {
            if kp.is_file() {
                let dest_key = snapshot_dir.join("identity.ed25519.key");
                fs::copy(kp, &dest_key)?;
                set_owner_only_perms(&dest_key)?;
                let (khash, _) = sha256_file(&dest_key)?;
                includes_identity_key = true;
                key_sha256 = Some(khash);
            }
        }
    }

    // Select a deterministic high-Q active engram for live restore recall verification
    let sample_recall_probe = node
        .engrams
        .values()
        .filter(|e| e.is_active && !e.quarantined && !e.content.trim().is_empty())
        .max_by(|a, b| {
            a.q_value
                .total_cmp(&b.q_value)
                .then_with(|| a.id.cmp(&b.id))
        })
        .map(|e| BackupRecallProbe {
            query_text: e.content.chars().take(120).collect(),
            expected_engram_id: e.id.clone(),
        });

    let mut manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION.to_string(),
        backup_id,
        node_id: node.node_id.clone(),
        created_at: now_unix_secs(),
        public_key_hex: node.signer.public_key_hex().to_string(),
        db_sha256,
        db_bytes,
        includes_identity_key,
        key_sha256,
        engram_count: node.engrams.len(),
        active_engram_count: node.active_count(),
        fl_round: node.fl_round,
        antibody_count: node.immune.antibodies.len(),
        vaccine_count: node.vaccines.len(),
        revocation_count: node.revocations.len(),
        peer_count: node.peer_reputation.len(),
        sample_recall_probe,
        manifest_signature_hex: String::new(),
    };
    manifest.manifest_signature_hex = node.signer.sign(&manifest.canonical_signing_payload());

    let manifest_path = snapshot_dir.join("manifest.json");
    let manifest_tmp = snapshot_dir.join("manifest.json.tmp");
    fs::write(&manifest_tmp, serde_json::to_vec_pretty(&manifest)?)?;
    fs::rename(&manifest_tmp, &manifest_path)?;

    let verification = verify_backup(&snapshot_dir)?;
    Ok(BackupCreateReport {
        snapshot_name,
        snapshot_dir: snapshot_dir.display().to_string(),
        manifest,
        verification,
    })
}

/// Creates a verified snapshot directly from an on-disk SQLite database path (safe even if `hived`
/// is running in WAL mode against the same database).
pub fn create_verified_backup_from_path(
    node_id: &str,
    db_path: impl AsRef<Path>,
    key_path: Option<&Path>,
    out_root: impl AsRef<Path>,
    include_key: bool,
) -> HiveResult<BackupCreateReport> {
    let db_path = db_path.as_ref();
    if !db_path.is_file() {
        return Err(HiveError::Storage(format!(
            "database path '{}' does not exist",
            db_path.display()
        )));
    }
    let node = HiveNode::open_persistent_full(
        node_id,
        db_path,
        key_path,
        std::sync::Arc::new(crate::LocalHashEmbedder::default()),
        std::sync::Arc::new(crate::HeuristicConsolidator),
    )?;
    create_verified_backup_from_node(&node, out_root, include_key)
}

/// Independently verifies a snapshot bundle by checking its Ed25519 signature, SHA-256 checksums,
/// SQLite `PRAGMA integrity_check`, isolated `HiveNode` restore parity, and live HNSW recall probe.
pub fn verify_backup(snapshot_dir: impl AsRef<Path>) -> HiveResult<BackupVerificationReport> {
    let snap = snapshot_dir.as_ref();
    let manifest_path = snap.join("manifest.json");
    let db_path = snap.join("state.db");
    let key_path = snap.join("identity.ed25519.key");

    let raw_manifest = fs::read_to_string(&manifest_path).map_err(|e| {
        HiveError::Storage(format!(
            "failed to read manifest at '{}': {e}",
            manifest_path.display()
        ))
    })?;
    let manifest: BackupManifest = serde_json::from_str(&raw_manifest)?;

    let mut checks = Vec::new();
    let mut errors = Vec::new();

    // 1. Ed25519 cryptographic signature check over canonical manifest payload
    let signature_valid = ProvenanceSigner::verify_with_public_key(
        &manifest.public_key_hex,
        &manifest.node_id,
        &manifest.canonical_signing_payload(),
        &manifest.manifest_signature_hex,
    );
    if signature_valid {
        checks.push("ed25519_manifest_signature: OK".into());
    } else {
        errors.push("Ed25519 manifest signature verification failed (possible tampering)".into());
    }

    // 2. SHA-256 integrity of state.db
    let db_sha256_valid = match sha256_file(&db_path) {
        Ok((digest, bytes)) => {
            if digest == manifest.db_sha256 && bytes == manifest.db_bytes {
                checks.push(format!("state_db_sha256: OK ({bytes} bytes)"));
                true
            } else {
                errors.push(format!(
                    "state.db digest/size mismatch (expected {} / {}B, got {} / {}B)",
                    manifest.db_sha256, manifest.db_bytes, digest, bytes
                ));
                false
            }
        }
        Err(e) => {
            errors.push(format!("state.db unreadable: {e}"));
            false
        }
    };

    // 3. Optional Ed25519 key checksum verification
    let key_sha256_valid = if manifest.includes_identity_key {
        match (&manifest.key_sha256, sha256_file(&key_path)) {
            (Some(expected), Ok((actual, _))) if actual == *expected => {
                checks.push("identity_key_sha256: OK".into());
                true
            }
            (Some(expected), Ok((actual, _))) => {
                errors.push(format!(
                    "identity.ed25519.key SHA-256 mismatch (expected {expected}, got {actual})"
                ));
                false
            }
            (_, Err(e)) => {
                errors.push(format!("identity.ed25519.key missing or unreadable: {e}"));
                false
            }
            (None, _) => {
                errors.push("manifest declares includes_identity_key=true without key_sha256".into());
                false
            }
        }
    } else {
        checks.push("identity_key: not bundled (db-only snapshot)".into());
        true
    };

    // 4. Isolated copy -> PRAGMA integrity_check -> live HiveNode restore + count & recall check
    let temp_dir = std::env::temp_dir().join(format!("hive_verify_{}", uuid::Uuid::new_v4()));
    let mut sqlite_integrity_ok = false;
    let mut counts_match = false;
    let mut recall_probe_ok = false;
    let mut restored_engrams = 0usize;
    let mut restored_active = 0usize;
    let mut restored_fl = 0u64;

    if db_path.is_file() {
        let _ = fs::create_dir_all(&temp_dir);
        let temp_db = temp_dir.join("verify.db");
        let temp_key = temp_dir.join("verify.ed25519.key");
        if fs::copy(&db_path, &temp_db).is_ok() {
            match Connection::open(&temp_db)
                .and_then(|c| c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)))
            {
                Ok(res) if res.trim().eq_ignore_ascii_case("ok") => {
                    sqlite_integrity_ok = true;
                    checks.push("sqlite_pragma_integrity_check: OK".into());
                }
                Ok(other) => {
                    errors.push(format!("SQLite integrity_check returned '{other}'"));
                }
                Err(e) => {
                    errors.push(format!("SQLite integrity_check error: {e}"));
                }
            }

            if sqlite_integrity_ok {
                match HiveNode::open_persistent_full(
                    &manifest.node_id,
                    &temp_db,
                    Some(&temp_key),
                    std::sync::Arc::new(crate::LocalHashEmbedder::default()),
                    std::sync::Arc::new(crate::HeuristicConsolidator),
                ) {
                    Ok(mut restored) => {
                        restored_engrams = restored.engrams.len();
                        restored_active = restored.active_count();
                        restored_fl = restored.fl_round;
                        let parity = restored_engrams == manifest.engram_count
                            && restored_active == manifest.active_engram_count
                            && restored_fl == manifest.fl_round
                            && restored.vaccines.len() == manifest.vaccine_count
                            && restored.revocations.len() == manifest.revocation_count
                            && restored.peer_reputation.len() == manifest.peer_count;
                        if parity {
                            counts_match = true;
                            checks.push(format!(
                                "isolated_restore_parity: OK (engrams={restored_engrams}, active={restored_active}, fl_round={restored_fl})"
                            ));
                        } else {
                            errors.push(format!(
                                "restored counts mismatch: engrams {restored_engrams} vs {}, active {restored_active} vs {}, fl_round {restored_fl} vs {}",
                                manifest.engram_count, manifest.active_engram_count, manifest.fl_round
                            ));
                        }

                        if let Some(probe) = &manifest.sample_recall_probe {
                            let mut q = QueryPacket::local(&probe.query_text, "backup-verify");
                            q.top_k = 10;
                            q.sla = SlaBudget::Deep;
                            let coalition = restored.local_auction(&q);
                            if coalition
                                .winners
                                .iter()
                                .any(|w| w.engram_id == probe.expected_engram_id)
                            {
                                recall_probe_ok = true;
                                checks.push(format!(
                                    "isolated_hnsw_recall_probe: OK (recalled {} in {:.2}ms)",
                                    &probe.expected_engram_id[..probe.expected_engram_id.len().min(8)],
                                    coalition.latency_ms
                                ));
                            } else {
                                errors.push(format!(
                                    "recall probe did not retrieve expected engram '{}'",
                                    probe.expected_engram_id
                                ));
                            }
                        } else {
                            recall_probe_ok = true;
                            checks.push("isolated_hnsw_recall_probe: SKIPPED (empty snapshot)".into());
                        }
                    }
                    Err(e) => {
                        errors.push(format!("isolated HiveNode open failed: {e}"));
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&temp_dir);
    }

    let passed = signature_valid
        && db_sha256_valid
        && key_sha256_valid
        && sqlite_integrity_ok
        && counts_match
        && recall_probe_ok;

    Ok(BackupVerificationReport {
        passed,
        snapshot_dir: snap.display().to_string(),
        backup_id: manifest.backup_id,
        node_id: manifest.node_id,
        signature_valid,
        db_sha256_valid,
        key_sha256_valid,
        sqlite_integrity_ok,
        counts_match,
        recall_probe_ok,
        engram_count: restored_engrams,
        active_engram_count: restored_active,
        fl_round: restored_fl,
        checks,
        errors,
    })
}

/// Restores a verified snapshot atomically onto `target_db_path` (and optional `target_key_path`).
/// Refuses to restore any snapshot that fails `verify_backup`, and refuses to overwrite an
/// existing database unless `force == true`.
pub fn restore_backup(
    snapshot_dir: impl AsRef<Path>,
    target_db_path: impl AsRef<Path>,
    target_key_path: Option<&Path>,
    force: bool,
) -> HiveResult<BackupRestoreReport> {
    let snap = snapshot_dir.as_ref();
    let verification = verify_backup(snap)?;
    if !verification.passed {
        return Err(HiveError::Security(format!(
            "refusing to restore unverified/corrupt backup '{}': {}",
            snap.display(),
            verification.errors.join("; ")
        )));
    }

    let target_db = target_db_path.as_ref();
    if target_db.exists() && !force {
        return Err(HiveError::InvalidTransition(format!(
            "target database '{}' already exists (pass --force to overwrite)",
            target_db.display()
        )));
    }
    if let Some(parent) = target_db.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_db = PathBuf::from(format!("{}.restore.tmp", target_db.display()));
    fs::copy(snap.join("state.db"), &tmp_db)?;
    // Remove stale WAL/SHM sidecar files before atomic swap so SQLite opens cleanly
    let _ = fs::remove_file(format!("{}-wal", target_db.display()));
    let _ = fs::remove_file(format!("{}-shm", target_db.display()));
    fs::rename(&tmp_db, target_db)?;

    let mut restored_key_path = None;
    let snap_key = snap.join("identity.ed25519.key");
    if snap_key.is_file() {
        let dest_key = match target_key_path {
            Some(p) => p.to_path_buf(),
            None => target_db.with_extension("ed25519.key"),
        };
        if let Some(parent) = dest_key.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp_key = PathBuf::from(format!("{}.restore.tmp", dest_key.display()));
        fs::copy(&snap_key, &tmp_key)?;
        set_owner_only_perms(&tmp_key)?;
        fs::rename(&tmp_key, &dest_key)?;
        restored_key_path = Some(dest_key.display().to_string());
    }

    // Final live open sanity check on the restored target path
    let live_check = HiveNode::open_persistent_full(
        &verification.node_id,
        target_db,
        restored_key_path.as_deref(),
        std::sync::Arc::new(crate::LocalHashEmbedder::default()),
        std::sync::Arc::new(crate::HeuristicConsolidator),
    )?;

    Ok(BackupRestoreReport {
        snapshot_dir: snap.display().to_string(),
        restored_db_path: target_db.display().to_string(),
        restored_key_path,
        verification,
        restored_engram_count: live_check.engrams.len(),
        restored_active_count: live_check.active_count(),
        restored_fl_round: live_check.fl_round,
    })
}

/// Lists valid backup snapshots inside `backup_root`, newest first.
pub fn list_backups(backup_root: impl AsRef<Path>) -> HiveResult<Vec<BackupSummary>> {
    let root = backup_root.as_ref();
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("manifest.json");
        if !manifest_path.is_file() {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&manifest_path) {
            if let Ok(m) = serde_json::from_str::<BackupManifest>(&raw) {
                let snap_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();
                out.push(BackupSummary {
                    snapshot_name: snap_name,
                    snapshot_dir: path.display().to_string(),
                    backup_id: m.backup_id,
                    node_id: m.node_id,
                    created_at: m.created_at,
                    db_bytes: m.db_bytes,
                    engram_count: m.engram_count,
                    active_engram_count: m.active_engram_count,
                    fl_round: m.fl_round,
                    includes_identity_key: m.includes_identity_key,
                });
            }
        }
    }
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::IngestRequest;
    use crate::types::{FederationPolicy, MemoryKind, MemoryTier, PrivacyTier};

    #[test]
    fn verified_backup_create_verify_and_restore_roundtrip() {
        let dir = std::env::temp_dir().join(format!("hive_backup_rt_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let src_db = dir.join("source.db");
        let backup_root = dir.join("backups");
        let restored_db = dir.join("recovered").join("restored.db");

        let original_pubkey;
        {
            let mut node = HiveNode::open_persistent("backup-node", &src_db).unwrap();
            original_pubkey = node.signer.public_key_hex().to_string();
            node.ingest(IngestRequest {
                content: "Always checkpoint SQLite WAL and verify SHA-256 digests after backup".into(),
                abstract_form: None,
                kind: MemoryKind::Procedural,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["ops".into(), "backup".into()],
                importance: 10,
                source_peer: None,
            })
            .unwrap();
            node.ingest(IngestRequest {
                content: "Switch connection pooler to transaction mode under bursty traffic".into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::AbstractOnly,
                tags: vec!["postgres".into()],
                importance: 8,
                source_peer: None,
            })
            .unwrap();
            node.set_federation_policy(FederationPolicy::explicit_opt_in())
                .unwrap();

            let created = create_verified_backup_from_node(&node, &backup_root, true).unwrap();
            assert!(created.verification.passed, "{:?}", created.verification.errors);
            assert!(created.verification.signature_valid);
            assert!(created.verification.db_sha256_valid);
            assert!(created.verification.key_sha256_valid);
            assert!(created.verification.sqlite_integrity_ok);
            assert!(created.verification.counts_match);
            assert!(created.verification.recall_probe_ok);

            let listed = list_backups(&backup_root).unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].engram_count, 2);

            let restored_rep =
                restore_backup(&created.snapshot_dir, &restored_db, None, false).unwrap();
            assert_eq!(restored_rep.restored_engram_count, 2);
            assert!(restored_rep.restored_key_path.is_some());
        }

        // Open restored DB and verify identity key, federation consent, and recall parity
        let mut recovered = HiveNode::open_persistent("backup-node", &restored_db).unwrap();
        assert_eq!(recovered.signer.public_key_hex(), original_pubkey);
        assert_eq!(recovered.engrams.len(), 2);
        assert!(recovered.federation_policy.allow_peer_recall);
        let q = QueryPacket::local("SQLite WAL verify SHA-256 backup", "dr-test");
        let res = recovered.local_auction(&q);
        assert!(!res.winners.is_empty());
        assert!(res.winners[0].content.contains("SHA-256"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_backup_is_rejected_by_verify_and_restore() {
        let dir = std::env::temp_dir().join(format!("hive_backup_tamper_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let src_db = dir.join("source.db");
        let backup_root = dir.join("backups");
        let target_db = dir.join("should_not_exist.db");

        let mut node = HiveNode::open_persistent("tamper-node", &src_db).unwrap();
        node.ingest(IngestRequest {
            content: "Critical runbook for certificate rotation".into(),
            abstract_form: None,
            kind: MemoryKind::Procedural,
            tier: MemoryTier::Perm,
            privacy_tier: PrivacyTier::LocalOnly,
            tags: vec!["tls".into()],
            importance: 10,
            source_peer: None,
        })
        .unwrap();

        let created = create_verified_backup_from_node(&node, &backup_root, false).unwrap();
        assert!(created.verification.passed);

        // Corrupt 1 byte of state.db
        let snap_db = PathBuf::from(&created.snapshot_dir).join("state.db");
        let mut raw = fs::read(&snap_db).unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0xFF;
        fs::write(&snap_db, raw).unwrap();

        let v = verify_backup(&created.snapshot_dir).unwrap();
        assert!(!v.passed);
        assert!(!v.db_sha256_valid);

        let restore_err = restore_backup(&created.snapshot_dir, &target_db, None, true);
        assert!(restore_err.is_err());
        assert!(!target_db.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
