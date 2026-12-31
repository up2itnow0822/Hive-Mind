pub mod bases;
pub mod canvas;
pub mod markdown;
pub mod security;
pub mod sync;
pub mod types;
pub mod wikilink_resolver;

pub use bases::{generate_obsidian_bases, parse_and_evaluate_base};
pub use canvas::{deterministic_canvas_hex_id, export_json_canvas, validate_and_import_json_canvas};
pub use markdown::{canonical_engram_vault_rel_path, engram_vault_rel_path, parse_wikilinks};
pub use security::resolve_safe_vault_root;
pub use sync::sync_vault;
pub use types::*;
pub use wikilink_resolver::{
    engram_match_keys, link_wikilinks_on_ingest, normalize_wikilink_key, resolve_wikilink_target,
};
