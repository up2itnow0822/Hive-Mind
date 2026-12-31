use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::types::{HiveError, HiveResult};

use super::types::{VAULT_INDEX_FILENAME, VAULT_SCHEMA_FILENAME};

fn canonicalize_missing_tail(candidate: &Path) -> PathBuf {
    let mut ancestor = candidate.to_path_buf();
    let mut tail = Vec::new();
    while !ancestor.exists() {
        if let Some(name) = ancestor.file_name() {
            tail.push(name.to_os_string());
        }
        if !ancestor.pop() {
            break;
        }
    }
    let mut base = ancestor.canonicalize().unwrap_or(ancestor);
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    base
}

fn check_relative_symlinks(root: &Path, canonical_root: &Path, candidate: &Path) -> HiveResult<()> {
    let Ok(rel_under_root) = candidate.strip_prefix(root) else {
        return Ok(());
    };
    let mut cur = canonical_root.to_path_buf();
    for comp in rel_under_root.components() {
        cur.push(comp);
        if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(HiveError::Security(format!(
                "symlink path rejected in vault_path: {}",
                cur.display()
            )));
        }
    }
    Ok(())
}

/// Validates and confines `raw_vault_path` strictly under `allowed_root` (when configured),
/// rejecting `..` traversal components, symlinks, and hardlinked reserved files.
pub fn resolve_safe_vault_root(
    raw_vault_path: &str,
    allowed_root: Option<&Path>,
    require_allowed_root: bool,
) -> HiveResult<PathBuf> {
    let trimmed = raw_vault_path.trim();
    if trimmed.is_empty() {
        return Err(HiveError::Security("vault_path cannot be empty".into()));
    }
    let raw = Path::new(trimmed);
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(HiveError::Security(
            "vault_path must not contain parent directory traversal ('..')".into(),
        ));
    }
    if require_allowed_root && allowed_root.is_none() {
        return Err(HiveError::Security(
            "vault sync denied fail-closed: --import-dir must be configured when enterprise auth is enabled".into(),
        ));
    }

    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else if let Some(root) = allowed_root {
        root.join(raw)
    } else {
        std::env::current_dir().map_err(|e| HiveError::Storage(e.to_string()))?.join(raw)
    };

    if fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(HiveError::Security(format!(
            "symlink path rejected in vault_path: {}",
            candidate.display()
        )));
    }

    let Some(root) = allowed_root else {
        return Ok(candidate);
    };
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let resolved = if candidate.exists() {
        candidate
            .canonicalize()
            .map_err(|e| HiveError::Security(format!("failed to canonicalize vault_path: {e}")))?
    } else {
        canonicalize_missing_tail(&candidate)
    };
    if !resolved.starts_with(&canonical_root) {
        return Err(HiveError::Security(format!(
            "vault_path '{}' escapes allowed --import-dir '{}'",
            resolved.display(),
            canonical_root.display()
        )));
    }
    check_relative_symlinks(root, &canonical_root, &candidate)?;
    Ok(resolved)
}

pub(crate) fn assert_safe_regular_or_missing(path: &Path, check_hardlink: bool) -> HiveResult<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(HiveError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(HiveError::Security(format!("refusing to touch symlink '{}'", path.display())));
    }
    #[cfg(unix)]
    if check_hardlink && meta.is_file() {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(HiveError::Security(format!(
                "refusing to write hardlinked reserved file '{}' (nlink={})",
                path.display(),
                meta.nlink()
            )));
        }
    }
    Ok(())
}

pub(crate) fn assert_safe_dir_or_create(path: &Path, dry_run: bool) -> HiveResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(HiveError::Security(format!(
            "vault directory '{}' is a symlink (rejected)",
            path.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(HiveError::Security(format!(
            "vault path '{}' is not a directory",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !dry_run {
                fs::create_dir_all(path)?;
            }
            Ok(())
        }
        Err(e) => Err(HiveError::Io(e)),
    }
}

fn is_syncable_markdown(root: &Path, p: &Path) -> bool {
    if p.extension().and_then(|e| e.to_str()) != Some("md") {
        return false;
    }
    let rel = p.strip_prefix(root).unwrap_or(p).to_string_lossy();
    rel != VAULT_SCHEMA_FILENAME && rel != VAULT_INDEX_FILENAME
}

pub(crate) fn collect_markdown_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> HiveResult<()> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(HiveError::Io(e)),
    };
    let mut paths: Vec<PathBuf> = entries.collect::<Result<Vec<_>, _>>()?.into_iter().map(|e| e.path()).collect();
    paths.sort();

    for p in paths {
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(HiveError::Security(format!("symlink encountered inside vault: {}", p.display())));
        }
        if p.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.starts_with('.')) {
            continue;
        }
        if meta.is_dir() {
            collect_markdown_files(root, &p, out)?;
        } else if meta.is_file() && is_syncable_markdown(root, &p) {
            out.push(p);
        }
    }
    Ok(())
}
