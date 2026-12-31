use std::path::PathBuf;
use std::time::Duration;

use hive_core::{sync_vault, VaultSyncRequest};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::api::AppState;

/// Spawns a lightweight debounced filesystem watcher syncing `.md` edits in `vault_dir`
/// into the live `HiveNode` (respecting `import_dir` confinement & `PrivacyTier::LocalOnly`).
pub fn spawn_vault_watcher(state: AppState, vault_dir: PathBuf) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(16);
    let watch_path = vault_dir.clone();

    let watcher_res = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        let Ok(ev) = res else { return };
        let relevant = matches!(
            ev.kind,
            EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
        ) && ev.paths.iter().any(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        });
        if relevant {
            let _ = tx.try_send(());
        }
    });

    let mut watcher: RecommendedWatcher = match watcher_res {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(path = %vault_dir.display(), error = %e, "failed to create vault watcher");
            return;
        }
    };
    if let Err(e) = watcher.watch(&watch_path, RecursiveMode::Recursive) {
        tracing::warn!(path = %watch_path.display(), error = %e, "failed to watch vault directory");
        return;
    }

    tracing::info!(path = %watch_path.display(), "live vault filesystem watcher active");
    tokio::spawn(async move {
        let _keep_watcher_alive = watcher;
        while rx.recv().await.is_some() {
            tokio::time::sleep(Duration::from_millis(300)).await;
            while rx.try_recv().is_ok() {}
            let req = VaultSyncRequest {
                vault_path: watch_path.to_string_lossy().to_string(),
                direction: "import".to_string(),
                tenant_id: Some("default".to_string()),
                dry_run: false,
                default_privacy_tier: "local_only".to_string(),
                preserve_foreign_frontmatter: true,
                mirror_typed_edges_as_wikilinks: true,
                emit_canvas: false,
                emit_bases: false,
            };
            let mut node = state.node.write().await;
            match sync_vault(&mut node, "default", Some(&watch_path), true, &req) {
                Ok(rep) => {
                    tracing::info!(
                        imported = rep.imported_notes,
                        updated = rep.updated_notes,
                        resolved_links = rep.wikilinks_resolved,
                        "live vault watcher synced changes"
                    );
                }
                Err(e) => {
                    tracing::warn!(error = %e, "live vault watcher sync failed");
                }
            }
        }
    });
}
