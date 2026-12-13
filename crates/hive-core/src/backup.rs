use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use chrono::Utc;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::node::HiveNode;
use crate::security::ProvenanceSigner;
use crate::types::{now_unix_secs, HiveError, HiveResult, QueryPacket, SlaBudget};

const BACKUP_FORMAT_VERSION: &str = "1.1.1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRecallProbe {
    pub expected_engram_id: String,
    /// SHA-256 of the expected engram's UTF-8 content (zero plaintext excerpt stored in manifest.json).
    #[serde(default)]
    pub content_sha256: String,
    /// Legacy v1.1.0 compatibility field (never written in v1.1.1+).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_text: Option<String>,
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
            Some(p) => {
                if !p.content_sha256.is_empty() {
                    format!("{}:sha256:{}", p.expected_engram_id, p.content_sha256)
                } else {
                    format!("{}:{}", p.expected_engram_id, p.query_text.as_deref().unwrap_or(""))
                }
            }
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
    pub signer_pubkey_hex: String,
    pub signer_identity_anchored: bool,
    pub signature_valid: bool,
    pub undeclared_artifacts_clean: bool,
    pub db_sha256_valid: bool,
    pub key_sha256_valid: bool,
    pub sqlite_integrity_ok: bool,
    pub counts_match: bool,
    pub recall_probe_ok: bool,
    pub engram_count: usize,
    pub active_engram_count: usize,
    pub fl_round: u64,
    pub checks: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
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

/// Exclusive lockfile guard preventing concurrent restores onto the same target database.
struct RestoreLockGuard {
    lock_path: PathBuf,
    released: bool,
}

impl RestoreLockGuard {
    fn acquire(target_db: &Path) -> HiveResult<Self> {
        let lock_path = PathBuf::from(format!("{}.restore.lock", target_db.display()));
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .map_err(|e| {
                HiveError::Storage(format!(
                    "could not acquire exclusive restore lock '{}': {e}",
                    lock_path.display()
                ))
            })?;
        Ok(Self {
            lock_path,
            released: false,
        })
    }

    fn path(&self) -> &Path {
        &self.lock_path
    }

    /// Explicitly releases the lockfile and propagates any removal error (never silently discarded).
    fn release_with(
        mut self,
        remover: Option<&dyn Fn(&Path) -> std::io::Result<()>>,
    ) -> HiveResult<()> {
        self.released = true;
        let res = match remover {
            Some(f) => f(&self.lock_path),
            None => fs::remove_file(&self.lock_path),
        };
        match res {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(HiveError::Storage(format!(
                "failed to remove exclusive restore lock '{}': {e}",
                self.lock_path.display()
            ))),
        }
    }
}

impl Drop for RestoreLockGuard {
    fn drop(&mut self) {
        if !self.released {
            let _ = fs::remove_file(&self.lock_path);
        }
    }
}

/// Copies `src` into a brand-new file at `dst` created exclusively with `O_CREAT | O_EXCL`
/// (`create_new(true)`), guaranteeing a preexisting file at `dst` can NEVER be overwritten.
fn copy_to_new_exclusive_file(src: &Path, dst: &Path) -> HiveResult<u64> {
    let mut reader = fs::File::open(src).map_err(|e| {
        HiveError::Storage(format!(
            "failed to open source '{}' for exclusive copy: {e}",
            src.display()
        ))
    })?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| {
            HiveError::Storage(format!(
                "failed to create exclusive destination '{}': {e}",
                dst.display()
            ))
        })?;
    let bytes = std::io::copy(&mut reader, &mut writer).map_err(|e| {
        HiveError::Storage(format!(
            "failed while copying '{}' to '{}': {e}",
            src.display(),
            dst.display()
        ))
    })?;
    writer.sync_all().map_err(|e| {
        HiveError::Storage(format!(
            "failed to flush exclusive staged file '{}': {e}",
            dst.display()
        ))
    })?;
    Ok(bytes)
}

fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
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
/// signs its manifest (containing zero plaintext memory excerpts) with the node's Ed25519 key,
/// and immediately runs an anchored, isolated restore-and-recall verification check.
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
        let kp = node.key_path.as_ref().ok_or_else(|| {
            HiveError::Storage("include_key requested but node has no persistent key_path".into())
        })?;
        if !kp.is_file() {
            return Err(HiveError::Storage(format!(
                "include_key requested but key file '{}' does not exist",
                kp.display()
            )));
        }
        let dest_key = snapshot_dir.join("identity.ed25519.key");
        fs::copy(kp, &dest_key)?;
        set_owner_only_perms(&dest_key)?;
        let (khash, _) = sha256_file(&dest_key)?;
        includes_identity_key = true;
        key_sha256 = Some(khash);
    }

    // Store ONLY engram ID + content SHA-256 (zero plaintext excerpt leaked into manifest.json)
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
            expected_engram_id: e.id.clone(),
            content_sha256: sha256_bytes(e.content.as_bytes()),
            query_text: None,
        });

    let pubkey = node.signer.public_key_hex().to_string();
    let mut manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION.to_string(),
        backup_id,
        node_id: node.node_id.clone(),
        created_at: now_unix_secs(),
        public_key_hex: pubkey.clone(),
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

    // Anchor verification strictly to this node's own Ed25519 public key
    let verification = verify_backup_anchored(&snapshot_dir, Some(&pubkey))?;
    Ok(BackupCreateReport {
        snapshot_name,
        snapshot_dir: snapshot_dir.display().to_string(),
        manifest,
        verification,
    })
}

/// Creates a verified snapshot directly from an on-disk SQLite database path (safe even while `hived`
/// is actively running in WAL mode).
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

/// Convenience wrapper verifying snapshot integrity without external signer key anchoring.
/// Prefer `verify_backup_anchored(snapshot_dir, Some(expected_pubkey_hex))` whenever the expected
/// node public key is known.
pub fn verify_backup(snapshot_dir: impl AsRef<Path>) -> HiveResult<BackupVerificationReport> {
    verify_backup_anchored(snapshot_dir, None)
}

/// Independently verifies a snapshot bundle:
/// 1. Anchored Ed25519 signer check (when `expected_pubkey_hex` is supplied) + signature check.
/// 2. Strict undeclared-artifact rejection (fails if any unexpected or undeclared key file exists).
/// 3. SHA-256 verification of `state.db` and declared `identity.ed25519.key`.
/// 4. Isolated copy -> `PRAGMA integrity_check` -> live `HiveNode` restore parity + live HNSW recall probe.
pub fn verify_backup_anchored(
    snapshot_dir: impl AsRef<Path>,
    expected_pubkey_hex: Option<&str>,
) -> HiveResult<BackupVerificationReport> {
    let (report, _) = verify_backup_anchored_internal(snapshot_dir, expected_pubkey_hex)?;
    Ok(report)
}

fn verify_backup_anchored_internal(
    snapshot_dir: impl AsRef<Path>,
    expected_pubkey_hex: Option<&str>,
) -> HiveResult<(BackupVerificationReport, BackupManifest)> {
    verify_backup_anchored_with_hook(snapshot_dir, expected_pubkey_hex, None)
}

fn verify_backup_anchored_with_hook(
    snapshot_dir: impl AsRef<Path>,
    expected_pubkey_hex: Option<&str>,
    temp_remover: Option<&dyn Fn(&Path) -> std::io::Result<()>>,
) -> HiveResult<(BackupVerificationReport, BackupManifest)> {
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
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    // 1. Anchored signer identity + Ed25519 signature check
    let signer_identity_anchored = match expected_pubkey_hex {
        Some(expected) => {
            if manifest.public_key_hex.eq_ignore_ascii_case(expected.trim()) {
                checks.push(format!(
                    "signer_identity_anchored: OK ({}...)",
                    &manifest.public_key_hex[..manifest.public_key_hex.len().min(12)]
                ));
                true
            } else {
                errors.push(format!(
                    "signer public key mismatch: expected '{}', manifest declared '{}'",
                    expected.trim(),
                    manifest.public_key_hex
                ));
                false
            }
        }
        None => {
            warnings.push(
                "Manifest signature checked against self-contained public key only; supply --expected-pubkey to anchor signer identity."
                    .into(),
            );
            false
        }
    };

    let raw_sig_valid = ProvenanceSigner::verify_with_public_key(
        &manifest.public_key_hex,
        &manifest.node_id,
        &manifest.canonical_signing_payload(),
        &manifest.manifest_signature_hex,
    );
    let signature_valid = raw_sig_valid && (expected_pubkey_hex.is_none() || signer_identity_anchored);
    if raw_sig_valid {
        checks.push("ed25519_manifest_signature: OK".into());
    } else {
        errors.push("Ed25519 manifest signature verification failed (possible tampering)".into());
    }

    // 2. Strict undeclared-artifact scan (defeats injected undeclared keys or rogue files)
    let mut unexpected_files: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(snap) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let allowed = name == "manifest.json"
                || name == "state.db"
                || (manifest.includes_identity_key && name == "identity.ed25519.key");
            if !allowed {
                unexpected_files.push(name);
            }
        }
    }
    let undeclared_artifacts_clean = unexpected_files.is_empty();
    if undeclared_artifacts_clean {
        checks.push("snapshot_artifact_inventory: OK (zero undeclared files)".into());
    } else {
        errors.push(format!(
            "undeclared artifact(s) found in snapshot directory: {}",
            unexpected_files.join(", ")
        ));
    }

    // 3. SHA-256 integrity of state.db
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

    // 4. Optional declared Ed25519 key checksum verification
    let key_sha256_valid = if manifest.includes_identity_key {
        match (&manifest.key_sha256, sha256_file(&key_path)) {
            (Some(expected), Ok((actual, _))) if actual == *expected => {
                // Also verify that the bundled private key corresponds to manifest.public_key_hex!
                match ProvenanceSigner::load_or_generate(manifest.node_id.clone(), &key_path) {
                    Ok(loaded) if loaded.public_key_hex() == manifest.public_key_hex => {
                        checks.push("identity_key_sha256_and_pubkey_match: OK".into());
                        true
                    }
                    Ok(loaded) => {
                        errors.push(format!(
                            "identity.ed25519.key derives pubkey '{}' != manifest pubkey '{}'",
                            loaded.public_key_hex(),
                            manifest.public_key_hex
                        ));
                        false
                    }
                    Err(e) => {
                        errors.push(format!("identity.ed25519.key invalid: {e}"));
                        false
                    }
                }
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
        if key_path.exists() {
            errors.push("undeclared identity.ed25519.key present while includes_identity_key=false".into());
            false
        } else {
            checks.push("identity_key: not bundled (db-only snapshot)".into());
            true
        }
    };

    // 5. Isolated copy -> PRAGMA integrity_check -> live HiveNode restore + count & recall check
    // Strict I/O & sensitive-residue cleanup: temp_dir MUST be created, copied, closed, AND removed cleanly;
    // a failed recursive removal of sensitive verification DB copies causes `passed = false`!
    let temp_dir = std::env::temp_dir().join(format!("hive_verify_{}", uuid::Uuid::new_v4()));
    let mut sqlite_integrity_ok = false;
    let mut counts_match = false;
    let mut recall_probe_ok = false;
    let mut temp_cleanup_ok = true;
    let mut restored_engrams = 0usize;
    let mut restored_active = 0usize;
    let mut restored_fl = 0u64;

    match regular_file_exists_strict(&db_path) {
        Ok(true) => {
            let mut created_temp = false;
            let temp_db = temp_dir.join("verify.db");
            let temp_key = temp_dir.join("verify.ed25519.key");
            match fs::create_dir(&temp_dir) {
                Ok(()) => {
                    created_temp = true;
                    match copy_to_new_exclusive_file(&db_path, &temp_db) {
                        Ok(_) => {
                            {
                                match Connection::open(&temp_db).and_then(|c| {
                                    c.query_row("PRAGMA integrity_check", [], |r| {
                                        r.get::<_, String>(0)
                                    })
                                }) {
                                    Ok(res) if res.trim().eq_ignore_ascii_case("ok") => {
                                        sqlite_integrity_ok = true;
                                        checks.push("sqlite_pragma_integrity_check: OK".into());
                                    }
                                    Ok(other) => {
                                        errors.push(format!(
                                            "SQLite integrity_check returned '{other}'"
                                        ));
                                    }
                                    Err(e) => {
                                        errors.push(format!("SQLite integrity_check error: {e}"));
                                    }
                                }
                            }

                            if sqlite_integrity_ok {
                                // Scope restored HiveNode strictly so every SQLite handle closes BEFORE temp cleanup!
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
                                            && restored.immune.antibodies.len()
                                                == manifest.antibody_count
                                            && restored.vaccines.len() == manifest.vaccine_count
                                            && restored.revocations.len()
                                                == manifest.revocation_count
                                            && restored.peer_reputation.len()
                                                == manifest.peer_count;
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
                                            let target_actor = restored
                                                .engrams
                                                .get(&probe.expected_engram_id)
                                                .cloned();
                                            match target_actor {
                                                Some(actor) => {
                                                    let content_ok = if !probe
                                                        .content_sha256
                                                        .is_empty()
                                                    {
                                                        sha256_bytes(actor.content.as_bytes())
                                                            == probe.content_sha256
                                                    } else {
                                                        true
                                                    };
                                                    if !content_ok {
                                                        errors.push(format!(
                                                            "probe engram '{}' content SHA-256 mismatch",
                                                            probe.expected_engram_id
                                                        ));
                                                    } else {
                                                        let q_text: String = probe
                                                            .query_text
                                                            .clone()
                                                            .unwrap_or_else(|| {
                                                                actor
                                                                    .content
                                                                    .chars()
                                                                    .take(120)
                                                                    .collect()
                                                            });
                                                        let mut q = QueryPacket::local(
                                                            &q_text,
                                                            "backup-verify",
                                                        );
                                                        q.top_k = 10;
                                                        q.sla = SlaBudget::Deep;
                                                        let coalition = restored.local_auction(&q);
                                                        if coalition.winners.iter().any(|w| {
                                                            w.engram_id == probe.expected_engram_id
                                                        }) {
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
                                                    }
                                                }
                                                None => {
                                                    errors.push(format!(
                                                        "probe engram '{}' missing from restored DB",
                                                        probe.expected_engram_id
                                                    ));
                                                }
                                            }
                                        } else {
                                            recall_probe_ok = true;
                                            checks.push(
                                                "isolated_hnsw_recall_probe: SKIPPED (empty snapshot)"
                                                    .into(),
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        errors.push(format!("isolated HiveNode open failed: {e}"));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            errors.push(format!(
                                "failed to copy state.db into isolated verification dir '{}': {e}",
                                temp_dir.display()
                            ));
                        }
                    }
                }
                Err(e) => {
                    errors.push(format!(
                        "failed to create isolated verification dir '{}': {e}",
                        temp_dir.display()
                    ));
                }
            }
            if created_temp {
                let rm_res = match temp_remover {
                    Some(f) => f(&temp_dir),
                    None => fs::remove_dir_all(&temp_dir),
                };
                if let Err(e) = rm_res {
                    temp_cleanup_ok = false;
                    let mut residue_paths = Vec::new();
                    if let Ok(entries) = fs::read_dir(&temp_dir) {
                        for entry in entries.flatten() {
                            residue_paths.push(entry.path().display().to_string());
                        }
                    }
                    residue_paths.sort();
                    let residue_detail = if residue_paths.is_empty() {
                        temp_dir.display().to_string()
                    } else {
                        format!("{} (files: {})", temp_dir.display(), residue_paths.join(", "))
                    };
                    errors.push(format!(
                        "isolated verification temp cleanup failed (sensitive copy residue remains at {residue_detail}): {e}"
                    ));
                } else {
                    checks.push("isolated_verification_temp_cleanup: OK".into());
                }
            }
        }
        Ok(false) => {
            errors.push(format!(
                "backup snapshot missing state.db at '{}'",
                db_path.display()
            ));
        }
        Err(e) => {
            errors.push(format!("state.db metadata inspection failed: {e}"));
        }
    }

    let passed = signature_valid
        && undeclared_artifacts_clean
        && db_sha256_valid
        && key_sha256_valid
        && sqlite_integrity_ok
        && counts_match
        && recall_probe_ok
        && temp_cleanup_ok;

    let report = BackupVerificationReport {
        passed,
        snapshot_dir: snap.display().to_string(),
        backup_id: manifest.backup_id.clone(),
        node_id: manifest.node_id.clone(),
        signer_pubkey_hex: manifest.public_key_hex.clone(),
        signer_identity_anchored,
        signature_valid,
        undeclared_artifacts_clean,
        db_sha256_valid,
        key_sha256_valid,
        sqlite_integrity_ok,
        counts_match,
        recall_probe_ok,
        engram_count: restored_engrams,
        active_engram_count: restored_active,
        fl_round: restored_fl,
        checks,
        warnings,
        errors,
    };
    Ok((report, manifest))
}

pub fn restore_backup(
    snapshot_dir: impl AsRef<Path>,
    target_db_path: impl AsRef<Path>,
    target_key_path: Option<&Path>,
    force: bool,
) -> HiveResult<BackupRestoreReport> {
    restore_backup_anchored(snapshot_dir, target_db_path, target_key_path, None, force)
}

/// Restores a verified snapshot with exclusive locking, single-manifest authentication,
/// staged SHA-256 verification, strict declared-key-only recovery, existing-key overwrite
/// protection, and independently verified rollback (preserving recovery copies if rollback fails).
pub fn restore_backup_anchored(
    snapshot_dir: impl AsRef<Path>,
    target_db_path: impl AsRef<Path>,
    target_key_path: Option<&Path>,
    expected_pubkey_hex: Option<&str>,
    force: bool,
) -> HiveResult<BackupRestoreReport> {
    restore_backup_anchored_with_hooks(
        snapshot_dir,
        target_db_path,
        target_key_path,
        expected_pubkey_hex,
        force,
        RestoreFaultHooks::default(),
    )
}

#[derive(Default)]
struct RestoreFaultHooks<'a> {
    before_sidecar_cleanup: Option<&'a dyn Fn(&Path, &Path)>,
    after_db_swap: Option<&'a dyn Fn(&Path, Option<&Path>)>,
    after_swap_before_verify: Option<&'a dyn Fn(&Path)>,
    before_rollback: Option<&'a dyn Fn(&Path, &Path)>,
    stage_dir_remover: Option<&'a dyn Fn(&Path) -> std::io::Result<()>>,
    lock_remover: Option<&'a dyn Fn(&Path) -> std::io::Result<()>>,
}

/// Strictly distinguishes `NotFound` from permission/I/O errors and rejects non-regular entries.
fn regular_file_exists_strict(path: &Path) -> HiveResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(HiveError::Storage(format!(
            "expected regular file at '{}' (found directory or non-regular entry)",
            path.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(HiveError::Storage(format!(
            "metadata lookup failed for '{}': {e}",
            path.display()
        ))),
    }
}

/// Removes a file if present; ignores ONLY `NotFound` and propagates all permission/I/O errors.
fn remove_file_if_exists_strict(path: &Path) -> HiveResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(HiveError::Storage(format!(
            "failed to remove '{}': {e}",
            path.display()
        ))),
    }
}

/// Computes a deterministic SHA-256 logical digest over every user table & row visible to SQLite
/// (including WAL-resident committed transactions when opened read-write).
fn compute_sqlite_logical_digest(db_path: &Path, read_only: bool) -> HiveResult<String> {
    let conn = if read_only {
        Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
    } else {
        Connection::open(db_path)
    }
    .map_err(|e| HiveError::Storage(format!("failed to open '{}' for logical digest: {e}", db_path.display())))?;

    let mut hasher = Sha256::new();
    let mut tbl_stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'engrams_fts_%' ORDER BY name",
        )
        .map_err(|e| HiveError::Storage(format!("failed to enumerate tables in '{}': {e}", db_path.display())))?;
    let tables: Vec<String> = tbl_stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| HiveError::Storage(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| HiveError::Storage(e.to_string()))?;
    drop(tbl_stmt);

    for table in tables {
        let escaped = table.replace('"', "\"\"");
        hasher.update(b"TABLE:");
        hasher.update(table.as_bytes());
        hasher.update(b"\n");
        let sql = format!("SELECT * FROM \"{escaped}\" ORDER BY rowid");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| HiveError::Storage(format!("failed to scan table '{table}': {e}")))?;
        let col_count = stmt.column_count();
        let mut rows = stmt
            .query([])
            .map_err(|e| HiveError::Storage(format!("failed to query table '{table}': {e}")))?;
        while let Some(row) = rows.next().map_err(|e| HiveError::Storage(e.to_string()))? {
            hasher.update(b"ROW:");
            for i in 0..col_count {
                let val = row
                    .get_ref(i)
                    .map_err(|e| HiveError::Storage(e.to_string()))?;
                match val {
                    rusqlite::types::ValueRef::Null => hasher.update(b"N;"),
                    rusqlite::types::ValueRef::Integer(v) => {
                        hasher.update(b"I:");
                        hasher.update(v.to_le_bytes());
                        hasher.update(b";");
                    }
                    rusqlite::types::ValueRef::Real(v) => {
                        hasher.update(b"R:");
                        hasher.update(v.to_bits().to_le_bytes());
                        hasher.update(b";");
                    }
                    rusqlite::types::ValueRef::Text(b) => {
                        hasher.update(b"T:");
                        hasher.update((b.len() as u64).to_le_bytes());
                        hasher.update(b);
                        hasher.update(b";");
                    }
                    rusqlite::types::ValueRef::Blob(b) => {
                        hasher.update(b"B:");
                        hasher.update((b.len() as u64).to_le_bytes());
                        hasher.update(b);
                        hasher.update(b";");
                    }
                }
            }
            hasher.update(b"\n");
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Snapshots an existing SQLite DB (including ALL WAL-resident committed transactions) into a
/// self-contained rollback SQLite file via SQLite's Online Backup API.
fn snapshot_live_db_with_wal(src_db: &Path, dest_db: &Path) -> HiveResult<()> {
    let src = Connection::open(src_db)
        .map_err(|e| HiveError::Storage(format!("failed to open live DB '{}' for rollback snapshot: {e}", src_db.display())))?;
    let mut dst = Connection::open(dest_db)
        .map_err(|e| HiveError::Storage(format!("failed to create rollback snapshot '{}': {e}", dest_db.display())))?;
    {
        let backup = rusqlite::backup::Backup::new(&src, &mut dst)
            .map_err(|e| HiveError::Storage(format!("failed to init SQLite rollback backup: {e}")))?;
        backup
            .run_to_completion(128, std::time::Duration::from_millis(5), None)
            .map_err(|e| HiveError::Storage(format!("SQLite rollback backup failed: {e}")))?;
    }
    let integ: String = dst
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .map_err(|e| HiveError::Storage(format!("rollback snapshot integrity_check failed: {e}")))?;
    if integ.trim().to_ascii_lowercase() != "ok" {
        return Err(HiveError::Storage(format!(
            "rollback snapshot failed PRAGMA integrity_check: {integ}"
        )));
    }
    Ok(())
}

fn restore_backup_anchored_with_hooks(
    snapshot_dir: impl AsRef<Path>,
    target_db_path: impl AsRef<Path>,
    target_key_path: Option<&Path>,
    expected_pubkey_hex: Option<&str>,
    force: bool,
    hooks: RestoreFaultHooks<'_>,
) -> HiveResult<BackupRestoreReport> {
    let snap = snapshot_dir.as_ref();
    // Consume the EXACT authenticated BackupManifest produced during verification (zero TOCTOU re-read)
    let (verification, manifest) = verify_backup_anchored_internal(snap, expected_pubkey_hex)?;
    if !verification.passed {
        return Err(HiveError::Security(format!(
            "refusing to restore unverified/corrupt backup '{}': {}",
            snap.display(),
            verification.errors.join("; ")
        )));
    }

    let target_db = target_db_path.as_ref();
    let dest_key_opt: Option<PathBuf> = if manifest.includes_identity_key {
        Some(match target_key_path {
            Some(p) => p.to_path_buf(),
            None => target_db.with_extension("ed25519.key"),
        })
    } else {
        None
    };

    // Acquire exclusive target lock BEFORE checking or modifying targets, and release explicitly
    // before returning so lockfile removal errors are NEVER silently discarded.
    let lock = RestoreLockGuard::acquire(target_db)?;
    let lock_path_display = lock.path().display().to_string();
    let restore_res = (|| -> HiveResult<BackupRestoreReport> {
        // Strict metadata lookups distinguish NotFound from permission/I/O errors and reject non-regular targets
        let had_db = regular_file_exists_strict(target_db)?;
        let had_key = match &dest_key_opt {
            Some(dk) => regular_file_exists_strict(dk)?,
            None => false,
        };

        if had_db && !force {
            return Err(HiveError::InvalidTransition(format!(
                "target database '{}' already exists (pass --force to overwrite)",
                target_db.display()
            )));
        }
        if had_key && !force {
            return Err(HiveError::InvalidTransition(format!(
                "target identity key '{}' already exists (pass --force to overwrite)",
                dest_key_opt.as_ref().unwrap().display()
            )));
        }

        let target_parent = target_db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(target_parent)?;

        let mut key_parent_distinct: Option<PathBuf> = None;
        if let Some(ref dk) = dest_key_opt {
            let kp = dk
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            fs::create_dir_all(kp)?;
            if kp != target_parent {
                key_parent_distinct = Some(kp.to_path_buf());
            }
        }

        // 1. Establish EXCLUSIVE ownership of unique per-invocation staging and rollback directories
        // via atomic `fs::create_dir` (O_EXCL semantics). Preexisting sibling scratch files (such as
        // `<db>.restore.tmp`) are NEVER overwritten and NEVER deleted!
        let run_nonce = uuid::Uuid::new_v4();
        let stage_dir = target_parent.join(format!(".hive-restore-stage-{run_nonce}"));
        let key_stage_dir_opt = key_parent_distinct
            .as_ref()
            .map(|kp| kp.join(format!(".hive-restore-keystage-{run_nonce}")));
        let rollback_dir = target_parent.join(format!(".hive-restore-rollback-{run_nonce}"));
        let tmp_db = stage_dir.join("state.db");
        let tmp_key_path_opt = dest_key_opt.as_ref().map(|_| {
            key_stage_dir_opt
                .as_ref()
                .unwrap_or(&stage_dir)
                .join("identity.ed25519.key")
        });
        let wal_path = PathBuf::from(format!("{}-wal", target_db.display()));
        let shm_path = PathBuf::from(format!("{}-shm", target_db.display()));

        let mut created_stage_dir = false;
        let mut created_key_stage_dir = false;
        let mut created_rollback_dir = false;

        let remove_owned_dir = |dir: &Path, label: &str| -> Result<(), String> {
            let rm_res = match hooks.stage_dir_remover {
                Some(f) => f(dir),
                None => fs::remove_dir_all(dir),
            };
            rm_res.map_err(|e| {
                format!(
                    "failed to remove {label} '{}' (residue may remain): {e}",
                    dir.display()
                )
            })
        };

        let cleanup_owned_pre_swap =
            |stage_created: bool, key_stage_created: bool, rb_created: bool| -> Result<(), String> {
                let mut errs = Vec::new();
                if stage_created {
                    if let Err(e) = remove_owned_dir(&stage_dir, "exclusive staging dir") {
                        errs.push(e);
                    }
                }
                if key_stage_created {
                    if let Some(ref ksd) = key_stage_dir_opt {
                        if let Err(e) = remove_owned_dir(ksd, "exclusive key staging dir") {
                            errs.push(e);
                        }
                    }
                }
                if rb_created {
                    if let Err(e) = remove_owned_dir(&rollback_dir, "pre-swap rollback dir") {
                        errs.push(e);
                    }
                }
                if errs.is_empty() {
                    Ok(())
                } else {
                    Err(errs.join("; "))
                }
            };

        let stage_result: HiveResult<(Option<PathBuf>, Option<String>, Option<String>, Option<String>)> =
            (|| {
                fs::create_dir(&stage_dir).map_err(|e| {
                    HiveError::Storage(format!(
                        "failed to create exclusive restore staging dir '{}': {e}",
                        stage_dir.display()
                    ))
                })?;
                created_stage_dir = true;
                if let Some(ref ksd) = key_stage_dir_opt {
                    fs::create_dir(ksd).map_err(|e| {
                        HiveError::Storage(format!(
                            "failed to create exclusive key staging dir '{}': {e}",
                            ksd.display()
                        ))
                    })?;
                    created_key_stage_dir = true;
                }

                copy_to_new_exclusive_file(&snap.join("state.db"), &tmp_db)?;
                let (staged_db_hash, staged_db_bytes) = sha256_file(&tmp_db)?;
                if staged_db_hash != manifest.db_sha256 || staged_db_bytes != manifest.db_bytes {
                    return Err(HiveError::Security(
                        "staged state.db failed SHA-256 re-verification before swap".into(),
                    ));
                }

                let tmp_key_opt = if let Some(ref tk) = tmp_key_path_opt {
                    copy_to_new_exclusive_file(&snap.join("identity.ed25519.key"), tk)?;
                    set_owner_only_perms(tk)?;
                    let (staged_key_hash, _) = sha256_file(tk)?;
                    if Some(staged_key_hash) != manifest.key_sha256 {
                        return Err(HiveError::Security(
                            "staged identity.ed25519.key failed SHA-256 re-verification before swap"
                                .into(),
                        ));
                    }
                    Some(tk.clone())
                } else {
                    None
                };

                fs::create_dir(&rollback_dir).map_err(|e| {
                    HiveError::Storage(format!(
                        "failed to create exclusive rollback dir '{}': {e}",
                        rollback_dir.display()
                    ))
                })?;
                created_rollback_dir = true;

                let had_wal = regular_file_exists_strict(&wal_path)?;
                let had_shm = regular_file_exists_strict(&shm_path)?;

                let mut orig_db_sha256: Option<String> = None;
                let mut orig_logical_digest: Option<String> = None;
                let mut orig_key_sha256: Option<String> = None;
                if had_db {
                    let dst = rollback_dir.join("orig.db");
                    let live_logical = compute_sqlite_logical_digest(target_db, false)?;
                    snapshot_live_db_with_wal(target_db, &dst)?;
                    let snap_logical = compute_sqlite_logical_digest(&dst, true)?;
                    if snap_logical != live_logical {
                        return Err(HiveError::Storage(
                            "rollback snapshot logical digest diverged from live WAL-inclusive state; aborting before modifying live DB".into(),
                        ));
                    }
                    orig_db_sha256 = Some(sha256_file(&dst)?.0);
                    orig_logical_digest = Some(live_logical);
                }
                if had_wal {
                    copy_to_new_exclusive_file(&wal_path, &rollback_dir.join("orig.db-wal.raw"))?;
                }
                if had_shm {
                    copy_to_new_exclusive_file(&shm_path, &rollback_dir.join("orig.db-shm.raw"))?;
                }
                if let (true, Some(ref dk)) = (had_key, &dest_key_opt) {
                    let dst = rollback_dir.join("orig.key");
                    copy_to_new_exclusive_file(dk, &dst)?;
                    set_owner_only_perms(&dst)?;
                    orig_key_sha256 = Some(sha256_file(&dst)?.0);
                }
                Ok((
                    tmp_key_opt,
                    orig_db_sha256,
                    orig_logical_digest,
                    orig_key_sha256,
                ))
            })();

        let (tmp_key_opt, orig_db_sha256, orig_logical_digest, orig_key_sha256) = match stage_result {
            Ok(vals) => vals,
            Err(primary_err) => {
                match cleanup_owned_pre_swap(
                    created_stage_dir,
                    created_key_stage_dir,
                    created_rollback_dir,
                ) {
                    Ok(()) => return Err(primary_err),
                    Err(cleanup_err) => {
                        return Err(HiveError::Storage(format!(
                            "{primary_err}; WARNING: pre-swap staging cleanup failed (residue may remain): {cleanup_err}"
                        )));
                    }
                }
            }
        };

        // Verified rollback: checks EVERY I/O error strictly, validates recovered DB SHA-256 +
        // SQLite integrity_check + WAL-inclusive logical digest + key SHA-256, and PRESERVES
        // `rollback_dir` intact on disk whenever ANY recovery or verification step fails!
        let execute_verified_rollback = || -> Result<(), String> {
            if let Some(hook) = hooks.before_rollback {
                hook(target_db, &rollback_dir);
            }
            remove_file_if_exists_strict(&wal_path)
                .map_err(|e| format!("failed to clean WAL during rollback: {e}"))?;
            remove_file_if_exists_strict(&shm_path)
                .map_err(|e| format!("failed to clean SHM during rollback: {e}"))?;

            if had_db {
                fs::copy(rollback_dir.join("orig.db"), target_db)
                    .map_err(|e| format!("failed to copy orig.db back to '{}': {e}", target_db.display()))?;
            } else if regular_file_exists_strict(target_db)
                .map_err(|e| format!("target_db metadata check during rollback failed: {e}"))?
            {
                fs::remove_file(target_db)
                    .map_err(|e| format!("failed to remove staged target_db '{}': {e}", target_db.display()))?;
            }

            if let Some(ref dk) = dest_key_opt {
                if had_key {
                    fs::copy(rollback_dir.join("orig.key"), dk)
                        .map_err(|e| format!("failed to restore identity key '{}': {e}", dk.display()))?;
                    set_owner_only_perms(dk)
                        .map_err(|e| format!("failed to set 0600 on restored key '{}': {e}", dk.display()))?;
                } else if regular_file_exists_strict(dk)
                    .map_err(|e| format!("identity key metadata check during rollback failed: {e}"))?
                {
                    fs::remove_file(dk)
                        .map_err(|e| format!("failed to remove newly-written key '{}': {e}", dk.display()))?;
                }
            }

            if let Some(ref expected_db_hash) = orig_db_sha256 {
                let (actual_hash, _) = sha256_file(target_db)
                    .map_err(|e| format!("failed to hash rolled-back DB: {e}"))?;
                if &actual_hash != expected_db_hash {
                    return Err(format!(
                        "rolled-back DB SHA-256 mismatch (expected {expected_db_hash}, got {actual_hash})"
                    ));
                }
                {
                    let conn = Connection::open_with_flags(target_db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                        .map_err(|e| format!("failed to reopen rolled-back DB: {e}"))?;
                    let integ: String = conn
                        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
                        .map_err(|e| format!("PRAGMA integrity_check failed on rolled-back DB: {e}"))?;
                    if integ.trim().to_ascii_lowercase() != "ok" {
                        return Err(format!("rolled-back DB failed SQLite integrity_check: {integ}"));
                    }
                }
                if let Some(ref expected_logical) = orig_logical_digest {
                    let actual_logical = compute_sqlite_logical_digest(target_db, true)
                        .map_err(|e| format!("failed to compute rolled-back logical digest: {e}"))?;
                    if &actual_logical != expected_logical {
                        return Err(format!(
                            "rolled-back DB logical state digest mismatch (expected {expected_logical}, got {actual_logical})"
                        ));
                    }
                }
            }
            if let (Some(ref expected_key_hash), Some(ref dk)) = (&orig_key_sha256, &dest_key_opt) {
                let (actual_key_hash, _) = sha256_file(dk)
                    .map_err(|e| format!("failed to hash rolled-back identity key: {e}"))?;
                if &actual_key_hash != expected_key_hash {
                    return Err("rolled-back identity key SHA-256 mismatch".into());
                }
            }
            Ok(())
        };

        let cleanup_stage_dirs = || -> Result<(), String> {
            let mut errs = Vec::new();
            if let Err(e) = remove_owned_dir(&stage_dir, "exclusive staging dir") {
                errs.push(e);
            }
            if let Some(ref ksd) = key_stage_dir_opt {
                if let Err(e) = remove_owned_dir(ksd, "exclusive key staging dir") {
                    errs.push(e);
                }
            }
            if errs.is_empty() {
                Ok(())
            } else {
                Err(errs.join("; "))
            }
        };

        let fail_with_rollback = |primary_err: String| -> HiveError {
            match execute_verified_rollback() {
                Ok(()) => {
                    let mut cleanup_errs = Vec::new();
                    if let Err(e) = cleanup_stage_dirs() {
                        cleanup_errs.push(e);
                    }
                    if let Err(e) = remove_owned_dir(&rollback_dir, "rollback dir") {
                        cleanup_errs.push(e);
                    }
                    if cleanup_errs.is_empty() {
                        HiveError::Storage(format!(
                            "{primary_err}; automatic rollback verified (original WAL-inclusive state restored)"
                        ))
                    } else {
                        HiveError::Storage(format!(
                            "{primary_err}; automatic rollback verified (original WAL-inclusive state restored), but post-rollback cleanup failed: {}",
                            cleanup_errs.join("; ")
                        ))
                    }
                }
                Err(rb_err) => {
                    let stage_note = match cleanup_stage_dirs() {
                        Ok(()) => String::new(),
                        Err(e) => format!("; staging cleanup also failed: {e}"),
                    };
                    HiveError::Storage(format!(
                        "{primary_err}; CRITICAL: automatic rollback ALSO failed ({rb_err}). Recovery copies have been PRESERVED intact at '{}'{stage_note}",
                        rollback_dir.display()
                    ))
                }
            }
        };

        // 3. Coordinated sidecar cleanup + swap + closed-scope live verification (verified rollback on any failure)
        if let Some(hook) = hooks.before_sidecar_cleanup {
            hook(&wal_path, &shm_path);
        }
        if let Err(e) = remove_file_if_exists_strict(&wal_path) {
            return Err(fail_with_rollback(format!("pre-swap WAL sidecar removal failed: {e}")));
        }
        if let Err(e) = remove_file_if_exists_strict(&shm_path) {
            return Err(fail_with_rollback(format!("pre-swap SHM sidecar removal failed: {e}")));
        }
        if let Err(e) = fs::rename(&tmp_db, target_db) {
            return Err(fail_with_rollback(format!("state.db swap failed: {e}")));
        }
        if let Some(hook) = hooks.after_db_swap {
            hook(target_db, dest_key_opt.as_deref());
        }

        let mut restored_key_path = None;
        if let (Some(ref tk), Some(ref dk)) = (&tmp_key_opt, &dest_key_opt) {
            if let Err(e) = fs::rename(tk, dk) {
                return Err(fail_with_rollback(format!(
                    "identity key swap failed for '{}': {e}",
                    dk.display()
                )));
            }
            restored_key_path = Some(dk.display().to_string());
        }

        if let Some(hook) = hooks.after_swap_before_verify {
            hook(target_db);
        }

        // Scope verification handle strictly inside this block so SQLite Connection is GUARANTEED closed
        // and dropped BEFORE any rollback branch executes!
        let live_verify_result: Result<(usize, usize, u64), String> = (|| {
            let live_check = HiveNode::open_persistent_full(
                &manifest.node_id,
                target_db,
                restored_key_path.as_deref(),
                std::sync::Arc::new(crate::LocalHashEmbedder::default()),
                std::sync::Arc::new(crate::HeuristicConsolidator),
            )
            .map_err(|e| format!("post-restore live HiveNode open failed: {e}"))?;

            let pubkey_ok = !manifest.includes_identity_key
                || live_check.signer.public_key_hex() == manifest.public_key_hex;
            if live_check.engrams.len() != manifest.engram_count
                || live_check.active_count() != manifest.active_engram_count
                || live_check.fl_round != manifest.fl_round
                || !pubkey_ok
            {
                return Err("post-restore live verification failed parity check".into());
            }
            Ok((
                live_check.engrams.len(),
                live_check.active_count(),
                live_check.fl_round,
            ))
        })();

        let (restored_engram_count, restored_active_count, restored_fl_round) =
            match live_verify_result {
                Ok(counts) => counts,
                Err(msg) => return Err(fail_with_rollback(msg)),
            };

        let mut post_errs = Vec::new();
        if let Err(e) = cleanup_stage_dirs() {
            post_errs.push(e);
        }
        if let Err(e) = remove_owned_dir(&rollback_dir, "rollback directory") {
            post_errs.push(e);
        }
        if !post_errs.is_empty() {
            return Err(HiveError::Storage(format!(
                "restore succeeded and verified, but post-restore cleanup failed: {}",
                post_errs.join("; ")
            )));
        }

        Ok(BackupRestoreReport {
            snapshot_dir: snap.display().to_string(),
            restored_db_path: target_db.display().to_string(),
            restored_key_path,
            verification,
            restored_engram_count,
            restored_active_count,
            restored_fl_round,
        })
    })();

    let lock_res = lock.release_with(hooks.lock_remover);
    match (restore_res, lock_res) {
        (Ok(report), Ok(())) => Ok(report),
        (Ok(_), Err(le)) => Err(HiveError::Storage(format!(
            "restore succeeded and verified, but lock cleanup failed (residue at '{lock_path_display}'): {le}"
        ))),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(le)) => Err(HiveError::Storage(format!(
            "{e}; additionally lock cleanup failed (residue at '{lock_path_display}'): {le}"
        ))),
    }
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
        let snap_dir;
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
                ..Default::default()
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
                ..Default::default()
            })
            .unwrap();
            node.set_federation_policy(FederationPolicy::explicit_opt_in())
                .unwrap();

            let created = create_verified_backup_from_node(&node, &backup_root, true).unwrap();
            assert!(created.verification.passed, "{:?}", created.verification.errors);
            assert!(created.verification.signer_identity_anchored);
            assert!(created.verification.undeclared_artifacts_clean);
            assert!(created.verification.signature_valid);
            assert!(created.verification.db_sha256_valid);
            assert!(created.verification.key_sha256_valid);
            assert!(created.verification.sqlite_integrity_ok);
            assert!(created.verification.counts_match);
            assert!(created.verification.recall_probe_ok);

            // Confirm ZERO plaintext memory content leaked into manifest.json!
            let manifest_raw = fs::read_to_string(PathBuf::from(&created.snapshot_dir).join("manifest.json")).unwrap();
            assert!(!manifest_raw.contains("Always checkpoint SQLite WAL"));

            snap_dir = created.snapshot_dir.clone();

            // Wrong expected pubkey MUST fail verification & restore
            let wrong_v = verify_backup_anchored(&snap_dir, Some("0000deadbeef")).unwrap();
            assert!(!wrong_v.passed);
            assert!(!wrong_v.signer_identity_anchored);
            assert!(restore_backup_anchored(&snap_dir, &restored_db, None, Some("0000deadbeef"), false).is_err());

            // Correct anchored pubkey succeeds
            let restored_rep =
                restore_backup_anchored(&snap_dir, &restored_db, None, Some(&original_pubkey), false).unwrap();
            assert_eq!(restored_rep.restored_engram_count, 2);
            assert!(restored_rep.restored_key_path.is_some());

            // Refuses overwriting existing target key without --force
            let second_db = dir.join("recovered").join("second.db");
            let existing_key = restored_db.with_extension("ed25519.key");
            assert!(restore_backup_anchored(
                &snap_dir,
                &second_db,
                Some(&existing_key),
                Some(&original_pubkey),
                false
            )
            .is_err());
        }

        let mut recovered = HiveNode::open_persistent("backup-node", &restored_db).unwrap();
        assert_eq!(recovered.signer.public_key_hex(), original_pubkey);
        assert_eq!(recovered.engrams.len(), 2);
        assert!(recovered.federation_policy.allow_peer_recall);
        assert!(!recovered.federation_policy.allow_fl_updates);
        let q = QueryPacket::local("SQLite WAL verify SHA-256 backup", "dr-test");
        let res = recovered.local_auction(&q);
        assert!(!res.winners.is_empty());
        assert!(res.winners[0].content.contains("SHA-256"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_and_undeclared_artifact_backups_are_rejected() {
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
            ..Default::default()
        })
        .unwrap();

        let created = create_verified_backup_from_node(&node, &backup_root, false).unwrap();
        assert!(created.verification.passed);

        // 1. Dropping an undeclared identity.ed25519.key into a db-only snapshot MUST fail verification & restore
        let injected_key = PathBuf::from(&created.snapshot_dir).join("identity.ed25519.key");
        fs::write(&injected_key, "0000000000000000000000000000000000000000000000000000000000000000").unwrap();
        let v_undeclared = verify_backup(&created.snapshot_dir).unwrap();
        assert!(!v_undeclared.passed);
        assert!(!v_undeclared.undeclared_artifacts_clean);
        assert!(restore_backup(&created.snapshot_dir, &target_db, None, true).is_err());
        assert!(!target_db.exists());
        let _ = fs::remove_file(&injected_key);

        // 2. Corrupting 1 byte of state.db MUST fail verification & restore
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

    #[test]
    fn restore_exclusive_lock_and_automatic_rollback_on_swap_failure() {
        let dir = std::env::temp_dir().join(format!("hive_backup_rb_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let src_db = dir.join("source.db");
        let live_db = dir.join("live.db");
        let backup_root = dir.join("backups");

        let pubkey;
        let snap_dir;
        {
            let mut src = HiveNode::open_persistent("rb-src", &src_db).unwrap();
            pubkey = src.signer.public_key_hex().to_string();
            src.ingest(IngestRequest {
                content: "Backup snapshot state ALPHA".into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["alpha".into()],
                importance: 8,
                source_peer: None,
                ..Default::default()
            })
            .unwrap();
            let created = create_verified_backup_from_node(&src, &backup_root, true).unwrap();
            assert!(created.verification.passed);
            snap_dir = created.snapshot_dir;
        }

        // Seed an existing live DB with distinct data that MUST survive if restore fails mid-swap
        {
            let mut live = HiveNode::open_persistent("rb-live", &live_db).unwrap();
            live.ingest(IngestRequest {
                content: "Pre-existing live state ORIGINAL_PRESERVED".into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["original".into()],
                importance: 10,
                source_peer: None,
                ..Default::default()
            })
            .unwrap();
        }

        // 1. Exclusive lock contention must reject concurrent restore without touching live_db
        {
            let _held_lock = RestoreLockGuard::acquire(&live_db).unwrap();
            let err = restore_backup_anchored(&snap_dir, &live_db, None, Some(&pubkey), true);
            assert!(err.is_err(), "concurrent restore must fail while lock is held");
        }

        // 2a. Pre-swap metadata check rejects a non-regular directory target BEFORE touching live_db
        let bad_key_dir = dir.join("blocking_key_dir");
        fs::create_dir_all(&bad_key_dir).unwrap();
        fs::write(bad_key_dir.join("sentinel.txt"), "non-empty").unwrap();
        let meta_err = restore_backup_anchored(
            &snap_dir,
            &live_db,
            Some(&bad_key_dir),
            Some(&pubkey),
            true,
        )
        .unwrap_err();
        assert!(
            meta_err.to_string().contains("expected regular file"),
            "non-regular key target must be rejected strictly before swap: {meta_err}"
        );

        // 2b. Simulate mid-swap failure AFTER state.db swap by creating a non-empty directory at
        // dest_key inside after_db_swap so fs::rename(tmp_key, dest_key) fails mid-swap.
        let mid_swap_key = dir.join("mid_swap_key.ed25519.key");
        let after_db_swap = |_db: &Path, key_opt: Option<&Path>| {
            let dk = key_opt.unwrap();
            let _ = fs::remove_file(dk);
            fs::create_dir_all(dk).unwrap();
            fs::write(dk.join("blocker.txt"), "mid-swap fault").unwrap();
        };
        let swap_err = restore_backup_anchored_with_hooks(
            &snap_dir,
            &live_db,
            Some(&mid_swap_key),
            Some(&pubkey),
            true,
            RestoreFaultHooks {
                after_db_swap: Some(&after_db_swap),
                ..Default::default()
            },
        );
        assert!(swap_err.is_err(), "expected mid-swap key rename failure");
        let _ = fs::remove_dir_all(&mid_swap_key);

        // 3. Verify live_db was automatically rolled back to ORIGINAL_PRESERVED!
        let recovered_live = HiveNode::open_persistent("rb-live", &live_db).unwrap();
        assert_eq!(recovered_live.engrams.len(), 1);
        assert!(
            recovered_live
                .engrams
                .values()
                .any(|e| e.content.contains("ORIGINAL_PRESERVED")),
            "automatic rollback must preserve original live DB content after swap failure"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_preserves_rollback_artifacts_when_rollback_itself_fails() {
        let dir = std::env::temp_dir().join(format!("hive_backup_rb2_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let src_db = dir.join("source.db");
        let live_db = dir.join("live.db");
        let backup_root = dir.join("backups");

        let pubkey;
        let snap_dir;
        {
            let mut src = HiveNode::open_persistent("rb2-src", &src_db).unwrap();
            pubkey = src.signer.public_key_hex().to_string();
            src.ingest(IngestRequest {
                content: "Snapshot state BETA".into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["beta".into()],
                importance: 8,
                source_peer: None,
                ..Default::default()
            })
            .unwrap();
            let created = create_verified_backup_from_node(&src, &backup_root, true).unwrap();
            assert!(created.verification.passed);
            snap_dir = created.snapshot_dir;
        }

        let orig_logical;
        {
            let mut live = HiveNode::open_persistent("rb2-live", &live_db).unwrap();
            live.ingest(IngestRequest {
                content: "Original live state MUST_BE_PRESERVED_IN_ROLLBACK_DIR".into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["orig".into()],
                importance: 10,
                source_peer: None,
                ..Default::default()
            })
            .unwrap();
        }
        orig_logical = compute_sqlite_logical_digest(&live_db, false).unwrap();

        // Primary fault: non-empty dir created right after DB swap blocks key swap.
        let key_target = dir.join("rb2_key.ed25519.key");
        let after_db_swap = |_db: &Path, key_opt: Option<&Path>| {
            let dk = key_opt.unwrap();
            let _ = fs::remove_file(dk);
            fs::create_dir_all(dk).unwrap();
            fs::write(dk.join("sentinel.txt"), "non-empty").unwrap();
        };

        // Secondary fault: right before rollback runs, replace target_db with a directory so
        // fs::copy(orig.db, target_db) fails during rollback!
        let observed_rb_dir = std::sync::Mutex::new(None::<PathBuf>);
        let before_rollback = |t_db: &Path, rb_dir: &Path| {
            *observed_rb_dir.lock().unwrap() = Some(rb_dir.to_path_buf());
            let _ = fs::remove_file(t_db);
            let _ = fs::create_dir_all(t_db);
        };

        let err = restore_backup_anchored_with_hooks(
            &snap_dir,
            &live_db,
            Some(&key_target),
            Some(&pubkey),
            true,
            RestoreFaultHooks {
                after_db_swap: Some(&after_db_swap),
                before_rollback: Some(&before_rollback),
                ..Default::default()
            },
        )
        .unwrap_err();

        let msg = err.to_string();
        assert!(
            msg.contains("CRITICAL: automatic rollback ALSO failed") && msg.contains("PRESERVED intact"),
            "unexpected error message: {msg}"
        );

        let rb_dir = observed_rb_dir.lock().unwrap().clone().expect("hook ran");
        let saved_orig = rb_dir.join("orig.db");
        assert!(saved_orig.is_file(), "orig.db MUST remain preserved when rollback fails");
        assert_eq!(
            compute_sqlite_logical_digest(&saved_orig, true).unwrap(),
            orig_logical
        );

        // Verify the preserved orig.db is intact and recovers the original live state!
        let check_db = dir.join("manual_recovery.db");
        fs::copy(&saved_orig, &check_db).unwrap();
        let recovered = HiveNode::open_persistent("rb2-live", &check_db).unwrap();
        assert!(recovered
            .engrams
            .values()
            .any(|e| e.content.contains("MUST_BE_PRESERVED_IN_ROLLBACK_DIR")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v113_restore_fault_matrix_metadata_wal_sidecar_and_closed_handle_rollback() {
        let dir = std::env::temp_dir().join(format!("hive_backup_v113_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let src_db = dir.join("src.db");
        let backup_root = dir.join("backups");

        let pubkey;
        let snap_dir;
        {
            let mut src = HiveNode::open_persistent("v113-src", &src_db).unwrap();
            pubkey = src.signer.public_key_hex().to_string();
            src.ingest(IngestRequest {
                content: "Snapshot payload V113".into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["snap".into()],
                importance: 7,
                source_peer: None,
                ..Default::default()
            })
            .unwrap();
            let created = create_verified_backup_from_node(&src, &backup_root, true).unwrap();
            assert!(created.verification.passed);
            snap_dir = created.snapshot_dir;
        }

        // --- Fault 1: WAL-resident committed transactions MUST survive failed restore + rollback ---
        let wal_live_db = dir.join("wal_live.db");
        let wal_file = PathBuf::from(format!("{}-wal", wal_live_db.display()));
        {
            // Seed baseline DB
            let mut live = HiveNode::open_persistent("v113-wal", &wal_live_db).unwrap();
            live.ingest(IngestRequest {
                content: "Base row before WAL tx".into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Long,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["base".into()],
                importance: 7,
                source_peer: None,
                ..Default::default()
            })
            .unwrap();
            drop(live);

            // Disable auto-checkpoint and hold a concurrent WAL reader while writing a committed row
            // so the committed row stays strictly in `-wal` rather than the main `.db` file!
            let writer = Connection::open(&wal_live_db).unwrap();
            writer.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;").unwrap();
            let reader = Connection::open(&wal_live_db).unwrap();
            reader.execute_batch("BEGIN DEFERRED; SELECT count(*) FROM engrams;").unwrap();
            let wal_actor = crate::EngramActor::new(
                uuid::Uuid::new_v4().to_string(),
                "v113-wal".into(),
                MemoryKind::Fact,
                MemoryTier::Perm,
                PrivacyTier::LocalOnly,
                "WAL_RESIDENT_COMMITTED_TX_999".into(),
                None,
                vec!["wal".into()],
                10,
                vec![0.1; 16],
                "test-sig".into(),
            );
            let wal_json = serde_json::to_string(&wal_actor).unwrap();
            writer
                .execute(
                    "INSERT INTO engrams (id, payload_json, tier, is_active, updated_at) VALUES (?1, ?2, 'perm', 1, 1700000000)",
                    rusqlite::params![wal_actor.id, wal_json],
                )
                .unwrap();
            assert!(
                wal_file.is_file() && fs::metadata(&wal_file).unwrap().len() > 0,
                "expected non-empty SQLite -wal containing uncommitted-to-main-file transaction"
            );
            let raw_main_bytes = fs::read(&wal_live_db).unwrap();
            assert!(
                !String::from_utf8_lossy(&raw_main_bytes).contains("WAL_RESIDENT_COMMITTED_TX_999"),
                "committed row should still live in -wal, proving raw file copy alone would lose it"
            );

            // Inject post-swap parity failure while WAL holds committed transaction
            let corrupt_parity = |t_db: &Path| {
                let c = Connection::open(t_db).unwrap();
                c.execute_batch("DELETE FROM engrams;").unwrap();
            };
            let rb_err = restore_backup_anchored_with_hooks(
                &snap_dir,
                &wal_live_db,
                None,
                Some(&pubkey),
                true,
                RestoreFaultHooks {
                    after_swap_before_verify: Some(&corrupt_parity),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(
                rb_err.to_string().contains("automatic rollback verified"),
                "expected verified rollback after parity failure: {rb_err}"
            );
            drop(reader);
            drop(writer);
        }
        // Reopen rolled-back DB and verify WAL-resident committed row survived 100%!
        let recovered_wal = HiveNode::open_persistent("v113-wal", &wal_live_db).unwrap();
        assert!(
            recovered_wal
                .engrams
                .values()
                .any(|e| e.content.contains("WAL_RESIDENT_COMMITTED_TX_999")),
            "verified rollback MUST recover WAL-resident committed transactions!"
        );

        // --- Fault 2: Sidecar (-wal) removal failure MUST fail loudly (never ignored via let _) ---
        let sidecar_db = dir.join("sidecar_fault.db");
        {
            let mut live = HiveNode::open_persistent("v113-sidecar", &sidecar_db).unwrap();
            live.ingest(IngestRequest {
                content: "SIDECAR_ORIGINAL_ROW".into(),
                abstract_form: None,
                kind: MemoryKind::Fact,
                tier: MemoryTier::Perm,
                privacy_tier: PrivacyTier::LocalOnly,
                tags: vec!["sidecar".into()],
                importance: 9,
                source_peer: None,
                ..Default::default()
            })
            .unwrap();
        }
        let sidecar_blocker = |wal_p: &Path, _shm_p: &Path| {
            let _ = fs::remove_file(wal_p);
            fs::create_dir_all(wal_p).unwrap();
            fs::write(wal_p.join("lock"), "block remove_file").unwrap();
        };
        let sc_err = restore_backup_anchored_with_hooks(
            &snap_dir,
            &sidecar_db,
            None,
            Some(&pubkey),
            true,
            RestoreFaultHooks {
                before_sidecar_cleanup: Some(&sidecar_blocker),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            sc_err.to_string().contains("pre-swap WAL sidecar removal failed"),
            "sidecar removal error must fail loudly: {sc_err}"
        );
        let _ = fs::remove_dir_all(format!("{}-wal", sidecar_db.display()));

        // --- Fault 3: Unconditional non-NotFound metadata error (ENOTDIR works even as root/UID 0!) ---
        let file_as_parent = dir.join("regular_file_not_a_dir");
        fs::write(&file_as_parent, b"not a directory").unwrap();
        let impossible_child = file_as_parent.join("child.db");
        let enotdir_res = regular_file_exists_strict(&impossible_child);
        assert!(
            enotdir_res.is_err(),
            "non-NotFound metadata error (ENOTDIR) MUST return Err, never Ok(false)"
        );

        // --- Fault 4: Root-proof verification temp-dir cleanup failure MUST fail verification and report exact residue paths! ---
        {
            let captured_dir = std::sync::Mutex::new(None::<PathBuf>);
            let fail_rm = |tmp_d: &Path| -> std::io::Result<()> {
                *captured_dir.lock().unwrap() = Some(tmp_d.to_path_buf());
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected root-proof temp cleanup failure",
                ))
            };
            let (rep, _) =
                verify_backup_anchored_with_hook(&snap_dir, Some(&pubkey), Some(&fail_rm)).unwrap();
            let residue_dir = captured_dir
                .lock()
                .unwrap()
                .take()
                .expect("temp remover hook must be invoked");
            let residue_db = residue_dir.join("verify.db");
            assert!(
                !rep.passed,
                "verification MUST fail (passed=false) when sensitive temp cleanup fails (works as root and non-root)"
            );
            assert!(
                rep.errors.iter().any(|e| {
                    e.contains("temp cleanup failed")
                        && e.contains(&residue_dir.display().to_string())
                        && e.contains(&residue_db.display().to_string())
                }),
                "expected exact residue dir + verify.db paths in error, got: {:?}",
                rep.errors
            );
            fs::remove_dir_all(&residue_dir).unwrap();
        }

        // --- Fault 5: Exclusive staging ownership preserves preexisting sibling scratch files untouched AND cleans owned staging/rollback dirs ---
        let stage_dir = dir.join("stage_fault_sub");
        fs::create_dir_all(&stage_dir).unwrap();
        let stage_fail_db = stage_dir.join("stage_fail.db");
        fs::write(&stage_fail_db, b"not valid sqlite content").unwrap();
        // Plant preexisting sibling scratch files that an unowned `.restore.tmp` scheme would overwrite/delete!
        let preexisting_tmp = PathBuf::from(format!("{}.restore.tmp", stage_fail_db.display()));
        let preexisting_marker = b"PREEXISTING_USER_SCRATCH_DO_NOT_OVERWRITE_OR_DELETE";
        fs::write(&preexisting_tmp, preexisting_marker).unwrap();

        let stage_err =
            restore_backup_anchored(&snap_dir, &stage_fail_db, None, Some(&pubkey), true)
                .unwrap_err();
        assert!(
            !stage_err.to_string().is_empty(),
            "invalid live DB during rollback capture must fail pre-swap"
        );
        assert_eq!(
            fs::read(&preexisting_tmp).unwrap(),
            preexisting_marker,
            "preexisting sibling .restore.tmp file MUST survive completely untouched"
        );
        let leftover_owned: Vec<_> = fs::read_dir(&stage_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.starts_with(".hive-restore-rollback-") || n.starts_with(".hive-restore-stage-")
            })
            .collect();
        assert!(
            leftover_owned.is_empty(),
            "pre-swap failure MUST clean up exclusively owned stage/rollback dirs, found: {leftover_owned:?}"
        );

        // --- Fault 6: Root-proof pre-swap staging cleanup failure & lock cleanup failure MUST report exact residue paths! ---
        {
            let failed_dirs: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
            let fail_stage_rm = |p: &Path| -> std::io::Result<()> {
                failed_dirs.lock().unwrap().push(p.to_path_buf());
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected pre-swap dir cleanup failure",
                ))
            };
            let fail_lock_rm = |_p: &Path| -> std::io::Result<()> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected lock cleanup failure",
                ))
            };
            let err = restore_backup_anchored_with_hooks(
                &snap_dir,
                &stage_fail_db,
                None,
                Some(&pubkey),
                true,
                RestoreFaultHooks {
                    stage_dir_remover: Some(&fail_stage_rm),
                    lock_remover: Some(&fail_lock_rm),
                    ..Default::default()
                },
            )
            .unwrap_err();
            let err_s = err.to_string();
            let recorded = failed_dirs.lock().unwrap().clone();
            assert!(
                recorded.len() >= 2,
                "expected both staging and rollback dirs attempted in cleanup: {recorded:?}"
            );
            for p in &recorded {
                assert!(
                    err_s.contains(&p.display().to_string()),
                    "cleanup error MUST report exact residue path '{}', got: {err_s}",
                    p.display()
                );
                fs::remove_dir_all(p).unwrap();
            }
            let lock_path = PathBuf::from(format!("{}.restore.lock", stage_fail_db.display()));
            assert!(
                err_s.contains(&lock_path.display().to_string()) && err_s.contains("lock cleanup failed"),
                "lock cleanup error MUST report exact lock path '{}', got: {err_s}",
                lock_path.display()
            );
            fs::remove_file(&lock_path).unwrap();
            assert_eq!(
                fs::read(&preexisting_tmp).unwrap(),
                preexisting_marker,
                "preexisting sibling scratch file MUST remain untouched even across cleanup faults"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
